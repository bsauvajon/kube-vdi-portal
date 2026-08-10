package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

var (
	stateMu          sync.RWMutex
	dynamicClient    dynamic.Interface
	getMockSession   func(namespace, name string) (map[string]interface{}, bool)
	crossClusterMode bool
)

// sharedVncTransport is reused across all same-cluster VNC proxy requests so
// that HTTP keep-alive connections to a given VMI's KasmVNC port are pooled
// instead of each request opening a brand-new TCP+TLS connection per asset.
var sharedVncTransport = &http.Transport{
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}

func SetDynamicClient(c dynamic.Interface) {
	stateMu.Lock()
	defer stateMu.Unlock()
	dynamicClient = c
}

func SetGetMockSession(f func(namespace, name string) (map[string]interface{}, bool)) {
	stateMu.Lock()
	defer stateMu.Unlock()
	getMockSession = f
}

// SetCrossClusterMode toggles whether HijackVncConnection dials the VM
// through the reverse tunnel (DialSession) instead of directly — set once
// at startup from cmd/server/main.go, mirroring api.CrossClusterModeEnabled()
// so both packages agree on whether cross-cluster mode is active (Task 7
// keeps the NetworkPolicy ingress selector in sync with the same source).
func SetCrossClusterMode(enabled bool) {
	stateMu.Lock()
	defer stateMu.Unlock()
	crossClusterMode = enabled
}

func getDynamicClient() dynamic.Interface {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return dynamicClient
}

func getMockSessionFunc() func(namespace, name string) (map[string]interface{}, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return getMockSession
}

func getCrossClusterMode() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return crossClusterMode
}

func newTunnelSessionID(name string) string {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		slog.Error("failed to read cryptographically secure random bytes, falling back to timestamp suffix", "error", err)
		now := time.Now().UnixNano()
		return fmt.Sprintf("%s-%x", name, now)
	}
	return fmt.Sprintf("%s-%s", name, hex.EncodeToString(suffix[:]))
}

// tunnelNetConn adapts the io.ReadWriteCloser returned by DialSession into a
// net.Conn so a tunneled session can be used as the transport for both the
// reverse-proxy's http.Transport.DialContext and the websocket dialer's
// NetDialContext — letting both branches TLS-handshake and speak to KasmVNC
// exactly as they would over a direct dial.
//
// Deadline methods are deliberately no-ops: the underlying tunnel stream has
// no per-operation timeout support (a documented, accepted trade-off — see
// this story's Completion Notes — matching the pre-existing direct-dial
// code's own lack of read-deadline enforcement).
type tunnelNetConn struct {
	io.ReadWriteCloser
}

func (tunnelNetConn) LocalAddr() net.Addr                { return tunnelAddr{} }
func (tunnelNetConn) RemoteAddr() net.Addr               { return tunnelAddr{} }
func (tunnelNetConn) SetDeadline(t time.Time) error      { return nil }
func (tunnelNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (tunnelNetConn) SetWriteDeadline(t time.Time) error { return nil }

type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "tunnel" }
func (tunnelAddr) String() string  { return "tunnel" }

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

// HijackVncConnection handles WebSocket upgrading and raw proxying to VM KasmVNC.
func HijackVncConnection(c *gin.Context) {
	userIdVal, exists := c.Get("userId")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": gin.H{
				"code":    "UNAUTHORIZED",
				"message": "User context is missing.",
			},
		})
		return
	}
	userId, ok := userIdVal.(string)
	if !ok || userId == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": gin.H{
				"code":    "UNAUTHORIZED",
				"message": "User ID is missing or invalid.",
			},
		})
		return
	}

	name := c.Param("id")
	namespace := security.HashUserNamespace(userId)

	var ipAddress string
	var vncPort int64 = 8443
	var vncToken string

	liveClient := getDynamicClient()

	if liveClient != nil {
		// Live Kubernetes Mode
		ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		defer cancel()

		session, err := liveClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{
					"error": gin.H{
						"code":    "SESSION_NOT_FOUND",
						"message": fmt.Sprintf("The VDI session '%s' does not exist.", name),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Error retrieving the session.",
					},
				})
			}
			return
		}

		// Verify ownership: spec.user == userId
		specUser, found, _ := unstructured.NestedString(session.Object, "spec", "user")
		if !found || specUser != userId {
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "You are not authorized to access this VDI session.",
				},
			})
			return
		}

		// Verify session status: status.status == v1alpha1.VdiSessionStatusRunning
		statusStr, found, _ := unstructured.NestedString(session.Object, "status", "status")
		if !found || statusStr != v1alpha1.VdiSessionStatusRunning {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_RUNNING",
					"message": "The VDI session is not currently running.",
				},
			})
			return
		}

		// Verify IP: status.ip exists
		ipAddress, found, _ = unstructured.NestedString(session.Object, "status", "ip")
		if !found || ipAddress == "" {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "VM_IP_NOT_FOUND",
					"message": "The VDI session VM IP address has not been resolved yet.",
				},
			})
			return
		}

		// Verify Port: status.vncPort exists (fallback to 8443)
		if port, found, _ := unstructured.NestedInt64(session.Object, "status", "vncPort"); found && port != 0 {
			vncPort = port
		}

		// Verify Token: status.vncToken exists
		vncToken, found, _ = unstructured.NestedString(session.Object, "status", "vncToken")
		if !found || vncToken == "" {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "VNC_TOKEN_NOT_FOUND",
					"message": "VNC session token is not configured.",
				},
			})
			return
		}
	} else {
		// Mock Mode
		mockSessionFunc := getMockSessionFunc()
		if mockSessionFunc == nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "MOCK_STORE_NOT_INITIALIZED",
					"message": "Mock store callback is not initialized.",
				},
			})
			return
		}

		sess, exists := mockSessionFunc(namespace, name)
		if !exists {
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_FOUND",
					"message": fmt.Sprintf("The VDI session '%s' does not exist.", name),
				},
			})
			return
		}

		sessUser, _ := sess["user"].(string)
		if sessUser != userId {
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "You are not authorized to access this VDI session.",
				},
			})
			return
		}

		statusStr, _ := sess["status"].(string)
		if statusStr != v1alpha1.VdiSessionStatusRunning {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_RUNNING",
					"message": "The VDI session is not currently running.",
				},
			})
			return
		}

		ipAddress, _ = sess["ip"].(string)
		if ipAddress == "" {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "VM_IP_NOT_FOUND",
					"message": "The VDI session VM IP address has not been resolved yet.",
				},
			})
			return
		}

		if port, ok := sess["vncPort"].(int64); ok && port != 0 {
			vncPort = port
		} else if portInt, ok := sess["vncPort"].(int); ok && portInt != 0 {
			vncPort = int64(portInt)
		}

		vncToken, _ = sess["vncToken"].(string)
		if vncToken == "" {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "VNC_TOKEN_NOT_FOUND",
					"message": "VNC session token is not configured.",
				},
			})
			return
		}
	}

	// Validate VNC Port ranges
	if vncPort < 1 || vncPort > 65535 {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": gin.H{
				"code":    "INVALID_VNC_PORT",
				"message": fmt.Sprintf("VDI VNC port is out of range: %d.", vncPort),
			},
		})
		return
	}

	// If it is a standard HTTP request (not a WebSocket upgrade), act as a secure reverse proxy
	if !c.IsWebsocket() {
		targetURLStr := fmt.Sprintf("https://%s:%d", ipAddress, vncPort)
		target, err := url.Parse(targetURLStr)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "PROXY_ERROR",
					"message": "Failed to parse target VNC URL.",
				},
			})
			return
		}

		prefix := fmt.Sprintf("/api/v1/vdi-sessions/%s/vnc", name)
		originalPath := c.Request.URL.Path

		// Redirect to path with trailing slash if requested without one to ensure correct relative path resolution of assets.
		// Use StatusFound (302) instead of StatusMovedPermanently (301) to prevent the browser from caching the redirect URL,
		// and preserve the full raw query parameter string.
		if originalPath == prefix {
			queryStr := c.Request.URL.RawQuery
			if queryStr != "" {
				queryStr = "?" + queryStr
			}
			c.Redirect(http.StatusFound, prefix+"/"+queryStr)
			return
		}

		proxy := httputil.NewSingleHostReverseProxy(target)
		if liveClient != nil && getCrossClusterMode() {
			// Cross-cluster mode (AD-1..AD-3): the portal backend has no
			// network route to the workload cluster, so dial through the
			// kube-vdi-workload-agent's reverse tunnel instead of a direct
			// TCP connection. Certificate verification is still skipped:
			// KasmVNC presents the same self-signed certificate regardless
			// of which network path reaches it.
			tunnelSessionID := newTunnelSessionID(name)
			proxy.Transport = &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					stream, err := DialSession(tunnelSessionID, ipAddress, vncPort)
					if err != nil {
						return nil, err
					}
					return tunnelNetConn{stream}, nil
				},
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			}
		} else {
			// Same-cluster mode: this proxy dials the VM's cluster-internal
			// IP directly. Certificate verification is skipped because
			// trust here comes from NetworkPolicy-enforced network position
			// (only this namespace's own pods can reach the VM's IP at
			// all), not from the TLS chain. Reuse the shared, pooled
			// transport rather than a fresh one per request.
			proxy.Transport = sharedVncTransport
		}

		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Error("kasmvnc-proxy: dial/transport error", "error", err, "path", r.URL.Path)
			w.WriteHeader(http.StatusBadGateway)
		}

		// Adjust the request URL to match the target and add Authorization headers
		c.Request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("kasm-user:%s", vncToken))))
		c.Request.Host = target.Host

		// KasmVNC rejects (401) any request whose Referer path isn't its own
		// root: the browser's Referer on asset sub-requests is the portal's
		// own /api/v1/vdi-sessions/{id}/vnc page, which KasmVNC treats as
		// untrusted. Drop it so KasmVNC sees no Referer at all, matching the
		// direct-navigation request (no Referer) that already succeeds.
		c.Request.Header.Del("Referer")

		// Strip the /api/v1/vdi-sessions/{name}/vnc prefix so KasmVNC receives clean paths.
		if originalPath == prefix+"/" {
			c.Request.URL.Path = "/"
		} else if strings.HasPrefix(originalPath, prefix+"/") {
			c.Request.URL.Path = strings.TrimPrefix(originalPath, prefix)
		}

		// Serve using the reverse proxy, wrapping c.Writer to avoid Gin's CloseNotify panic in unit tests
		type plainResponseWriter struct {
			http.ResponseWriter
		}
		proxy.ServeHTTP(plainResponseWriter{c.Writer}, c.Request)
		return
	}

	// Upgrade the browser connection to WebSocket
	upgrader.Subprotocols = websocket.Subprotocols(c.Request)
	wsClient, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		slog.Error("VNC Proxy upgrade failed", "error", err)
		return
	}
	defer wsClient.Close()

	// Dial the target VM KasmVNC server; forward the original path so /websockify etc. reach the right endpoint
	wsPath := strings.TrimPrefix(c.Request.URL.Path, fmt.Sprintf("/api/v1/vdi-sessions/%s/vnc", name))
	if wsPath == "" {
		wsPath = "/"
	}
	targetURL := fmt.Sprintf("wss://%s:%d%s", ipAddress, vncPort, wsPath)
	dialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout: 5 * time.Second,
	}

	// Prepare basic authorization header for KasmVNC user authentication
	auth := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("kasm-user:%s", vncToken)))
	headers := http.Header{}
	headers.Set("Authorization", "Basic "+auth)
	// KasmVNC requires Sec-WebSocket-Origin to pass its websocket validation checks
	headers.Set("Origin", fmt.Sprintf("https://%s:%d", ipAddress, vncPort))
	if len(upgrader.Subprotocols) > 0 {
		headers.Set("Sec-WebSocket-Protocol", strings.Join(upgrader.Subprotocols, ", "))
	}

	if liveClient != nil && getCrossClusterMode() {
		// Cross-cluster mode: route the websocket dial through the tunnel
		// (AD-1..AD-3). NetDialContext lets gorilla/websocket still perform
		// its own TLS handshake and websocket upgrade exactly as it would
		// over a direct dial, just over the tunneled net.Conn.
		tunnelSessionID := newTunnelSessionID(name)
		dialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			stream, err := DialSession(tunnelSessionID, ipAddress, vncPort)
			if err != nil {
				return nil, err
			}
			return tunnelNetConn{stream}, nil
		}
	}

	wsTarget, _, err := dialer.Dial(targetURL, headers)
	if err != nil {
		slog.Error("Failed to dial KasmVNC target", "url", targetURL, "error", err)
		// Send error to client before closing connection
		_ = wsClient.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "Failed to dial KasmVNC target"), time.Now().Add(1*time.Second))
		return
	}
	defer wsTarget.Close()

	// Proxy traffic bidirectionally
	var wg sync.WaitGroup
	wg.Add(2)

	var closeOnce sync.Once
	closeConns := func() {
		closeOnce.Do(func() {
			_ = wsClient.Close()
			_ = wsTarget.Close()
		})
	}

	// Browser -> VM KasmVNC
	go func() {
		defer wg.Done()
		defer closeConns()
		for {
			mt, message, err := wsClient.ReadMessage()
			if err != nil {
				return
			}
			_ = wsTarget.SetWriteDeadline(time.Now().Add(10 * time.Second))
			err = wsTarget.WriteMessage(mt, message)
			if err != nil {
				return
			}
		}
	}()

	// VM KasmVNC -> Browser
	go func() {
		defer wg.Done()
		defer closeConns()
		for {
			mt, message, err := wsTarget.ReadMessage()
			if err != nil {
				return
			}
			_ = wsClient.SetWriteDeadline(time.Now().Add(10 * time.Second))
			err = wsClient.WriteMessage(mt, message)
			if err != nil {
				return
			}
		}
	}()

	wg.Wait()
}
