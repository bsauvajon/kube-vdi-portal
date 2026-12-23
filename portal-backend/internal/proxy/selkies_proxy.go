package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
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
)

// selkiesResponseWriter wraps Gin's ResponseWriter so httputil.ReverseProxy can
// drive it without tripping over Gin's CloseNotify behaviour in unit tests,
// matching the wrapper used by the KasmVNC branch.
type selkiesResponseWriter struct {
	http.ResponseWriter
}

// writeDesktopNotReady writes the shared 502 payload used whenever the
// Selkies guest cannot be reached. It is deliberately written directly to the
// ResponseWriter so both the reverse proxy's ErrorHandler and the WebSocket
// dial-failure path emit exactly the same body.
func writeDesktopNotReady(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte(`{"error":{"code":"DESKTOP_NOT_READY"}}`))
}

// hijackSelkiesConnection proxies a browser request to the Selkies guest.
// Unlike the KasmVNC branch it never requires (or injects) status.vncToken:
// authentication is carried by the browser's selkies_token cookie, which is
// forwarded untouched. The full request path is passed through unchanged
// because Selkies runs with --subfolder=/api/v1/vdi-sessions/<name>/vnc.
func hijackSelkiesConnection(c *gin.Context, target sessionTarget) {
	if target.IP == "" || target.VncPort < 1 || target.VncPort > 65535 {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": gin.H{
				"code":    "INVALID_VNC_PORT",
				"message": fmt.Sprintf("VDI desktop port is out of range: %d.", target.VncPort),
			},
		})
		return
	}

	if !c.IsWebsocket() {
		hijackSelkiesHTTP(c, target)
		return
	}
	hijackSelkiesWebSocket(c, target)
}

// hijackSelkiesHTTP reverse-proxies plain HTTP (assets, JSON APIs, WebCodecs
// streams) to the Selkies guest. The path is left untouched, sensitive
// browser headers are stripped, and the Cookie header (selkies_token) is
// forwarded as-is.
func hijackSelkiesHTTP(c *gin.Context, target sessionTarget) {
	targetURL, err := url.Parse(fmt.Sprintf("https://%s:%d", target.IP, target.VncPort))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "PROXY_ERROR",
				"message": "Failed to parse target desktop URL.",
			},
		})
		return
	}

	rp := httputil.NewSingleHostReverseProxy(targetURL)
	liveClient := getDynamicClient()
	if liveClient != nil && getCrossClusterMode() {
		tunnelTransport := NewTunnelTransport(5 * time.Second)
		tunnelTransport.DisableCompression = true
		rp.Transport = tunnelTransport
	} else {
		rp.Transport = sharedVncTransport
	}

	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		slog.Error("selkies-proxy: dial/transport error", "error", err, "path", r.URL.Path)
		writeDesktopNotReady(w)
	}

	c.Request.Host = targetURL.Host
	c.Request.Header.Del("Authorization")
	c.Request.Header.Del("Referer")
	c.Request.Header.Del("Origin")
	// Never let the guest/proxy negotiate compression: WebCodecs and JSON
	// streams must pass through byte-for-byte.
	c.Request.Header.Del("Accept-Encoding")

	// Full URL path is intentionally NOT rewritten: Selkies' --subfolder
	// matches the browser-visible /api/v1/vdi-sessions/<name>/vnc path.
	rp.ServeHTTP(selkiesResponseWriter{c.Writer}, c.Request)
}

// hijackSelkiesWebSocket dials the Selkies guest first (forwarding the
// browser's requested subprotocols and stripping auth headers), then upgrades
// the browser connection, relaying whichever subprotocol the guest selected.
func hijackSelkiesWebSocket(c *gin.Context, target sessionTarget) {
	dialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout: 5 * time.Second,
	}

	liveClient := getDynamicClient()
	if liveClient != nil && getCrossClusterMode() {
		tunnelSessionID := newTunnelSessionID(target.Name)
		dialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			stream, err := DialSession(tunnelSessionID, target.IP, target.VncPort)
			if err != nil {
				return nil, err
			}
			return tunnelNetConn{stream}, nil
		}
	}

	headers := http.Header{}
	if protocols := websocket.Subprotocols(c.Request); len(protocols) > 0 {
		headers.Set("Sec-WebSocket-Protocol", strings.Join(protocols, ", "))
	}
	// The browser's selkies_token cookie authenticates the WebSocket leg too;
	// never forward Authorization/Origin/Referer upstream.
	if cookie := c.Request.Header.Get("Cookie"); cookie != "" {
		headers.Set("Cookie", cookie)
	}

	targetURL := fmt.Sprintf("wss://%s:%d%s", target.IP, target.VncPort, c.Request.URL.RequestURI())
	wsTarget, resp, err := dialer.Dial(targetURL, headers)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		slog.Error("selkies-proxy: failed to dial upstream websocket", "path", c.Request.URL.Path, "error", err)
		// Must be written before any browser upgrade happens.
		writeDesktopNotReady(c.Writer)
		return
	}
	defer wsTarget.Close()

	selected := wsTarget.Subprotocol()

	// Construct a fresh upgrader instead of copying the package-level one:
	// the KasmVNC branch mutates that shared global's Subprotocols field, so
	// reading it here would be a data race. Leave Subprotocols nil so gorilla
	// takes the selected subprotocol from responseHeader instead of
	// re-negotiating against the browser request.
	selkiesUpgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     func(*http.Request) bool { return true },
	}
	var responseHeader http.Header
	if selected != "" {
		responseHeader = http.Header{}
		responseHeader.Set("Sec-WebSocket-Protocol", selected)
	}

	wsClient, err := selkiesUpgrader.Upgrade(c.Writer, c.Request, responseHeader)
	if err != nil {
		slog.Error("Selkies proxy upgrade failed", "error", err)
		return
	}
	defer wsClient.Close()

	// Proxy traffic bidirectionally (same lifetime/deadline handling as the
	// KasmVNC branch).
	var wg sync.WaitGroup
	wg.Add(2)

	var closeOnce sync.Once
	closeConns := func() {
		closeOnce.Do(func() {
			_ = wsClient.Close()
			_ = wsTarget.Close()
		})
	}

	// Browser -> Selkies guest
	go func() {
		defer wg.Done()
		defer closeConns()
		for {
			mt, message, err := wsClient.ReadMessage()
			if err != nil {
				return
			}
			_ = wsTarget.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := wsTarget.WriteMessage(mt, message); err != nil {
				return
			}
		}
	}()

	// Selkies guest -> Browser
	go func() {
		defer wg.Done()
		defer closeConns()
		for {
			mt, message, err := wsTarget.ReadMessage()
			if err != nil {
				return
			}
			_ = wsClient.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := wsClient.WriteMessage(mt, message); err != nil {
				return
			}
		}
	}()

	wg.Wait()
}
