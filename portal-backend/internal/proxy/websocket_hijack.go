package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/client-go/dynamic"
)

var (
	stateMu          sync.RWMutex
	dynamicClient    dynamic.Interface
	getMockSession   func(namespace, name string) (map[string]interface{}, bool)
	crossClusterMode bool
)

// sharedVncTransport is reused across all same-cluster desktop proxy requests
// so that HTTP keep-alive connections to a given VMI's Selkies port are pooled
// instead of each request opening a brand-new TCP+TLS connection per asset.
var sharedVncTransport = &http.Transport{
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	// Never negotiate compression on the proxy's own behalf: Selkies streams
	// WebCodecs/JSON that must pass through byte-for-byte.
	DisableCompression: true,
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

// SetCrossClusterMode toggles whether the desktop proxy dials the VM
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
// NetDialContext — letting the Selkies proxy TLS-handshake and talk to the
// guest exactly as it would over a direct dial.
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

// HijackVncConnection handles the browser console requests (HTTP assets and
// WebSocket) by proxying them to the VM's Selkies server. Selkies is the only
// desktop stack: authentication is carried by the browser's selkies_token
// cookie, which the Selkies proxy forwards untouched.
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

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	target, err := resolveSessionTarget(ctx, userId, name)
	if err != nil {
		switch {
		case errors.Is(err, errSessionNotFound):
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_FOUND",
					"message": fmt.Sprintf("The VDI session '%s' does not exist.", name),
				},
			})
		case errors.Is(err, errSessionForbidden):
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "You are not authorized to access this VDI session.",
				},
			})
		case errors.Is(err, errSessionNotRunning):
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_RUNNING",
					"message": "The VDI session is not currently running.",
				},
			})
		case errors.Is(err, errSessionNoIP):
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "VM_IP_NOT_FOUND",
					"message": "The VDI session VM IP address has not been resolved yet.",
				},
			})
		case errors.Is(err, errMockStoreMissing):
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "MOCK_STORE_NOT_INITIALIZED",
					"message": "Mock store callback is not initialized.",
				},
			})
		case errors.Is(err, errKubernetesAPI):
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Error retrieving the session.",
				},
			})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "INTERNAL_ERROR",
					"message": "Unexpected error while resolving the session.",
				},
			})
		}
		return
	}

	hijackSelkiesConnection(c, target)
}
