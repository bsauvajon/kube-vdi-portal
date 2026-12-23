package proxy

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
)

const vdiSessionRunning = v1alpha1.VdiSessionStatusRunning

func serverPort(t *testing.T, serverURL string) int64 {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split host/port %q: %v", u.Host, err)
	}
	port, err := strconv.ParseInt(portStr, 10, 64)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return port
}

func newSelkiesRouter(userID string) *gin.Engine {
	r := gin.New()
	auth := func(c *gin.Context) {
		c.Set("userId", userID)
		c.Next()
	}
	r.GET("/api/v1/vdi-sessions/:id/vnc", auth, HijackVncConnection)
	r.GET("/api/v1/vdi-sessions/:id/vnc/*any", auth, HijackVncConnection)
	return r
}

func TestSelkiesProxy_HTTPKeepsFullPathAndStripsAuth(t *testing.T) {
	var gotPath, gotAuth, gotCookie, gotReferer, gotOrigin, gotAcceptEncoding, gotHost string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotReferer = r.Header.Get("Referer")
		gotOrigin = r.Header.Get("Origin")
		gotAcceptEncoding = r.Header.Get("Accept-Encoding")
		gotHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()

	userID := "brice"
	namespace := security.HashUserNamespace(userID)
	sess := newFakeSession(namespace, "s1", userID, vdiSessionRunning, "127.0.0.1", serverPort(t, up.URL), "")
	status := sess.Object["status"].(map[string]interface{})
	status["desktopStack"] = desktop.StackSelkies

	SetDynamicClient(newFakeSessionClient(sess))
	defer SetDynamicClient(nil)

	backend := httptest.NewServer(newSelkiesRouter(userID))
	defer backend.Close()

	req, err := http.NewRequest(http.MethodGet, backend.URL+"/api/v1/vdi-sessions/s1/vnc/api/files/?x=1", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Cookie", "selkies_token=abc")
	req.Header.Set("Authorization", "Bearer supersecret")
	req.Header.Set("Referer", "https://portal.example/api/v1/vdi-sessions/s1/vnc/")
	req.Header.Set("Origin", "https://portal.example")
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if gotPath != "/api/v1/vdi-sessions/s1/vnc/api/files/?x=1" {
		t.Errorf("upstream path = %q, want full path unchanged", gotPath)
	}
	if gotAuth != "" {
		t.Errorf("upstream Authorization = %q, want empty", gotAuth)
	}
	if !strings.Contains(gotCookie, "selkies_token=abc") {
		t.Errorf("upstream Cookie = %q, want selkies_token=abc", gotCookie)
	}
	if gotReferer != "" {
		t.Errorf("upstream Referer = %q, want empty", gotReferer)
	}
	if gotOrigin != "" {
		t.Errorf("upstream Origin = %q, want empty", gotOrigin)
	}
	if gotAcceptEncoding != "" {
		t.Errorf("upstream Accept-Encoding = %q, want empty", gotAcceptEncoding)
	}
	u, _ := url.Parse(up.URL)
	if gotHost != u.Host {
		t.Errorf("upstream Host = %q, want target host %q", gotHost, u.Host)
	}
}

func TestSelkiesProxy_WebSocketRelaysSelectedSubprotocol(t *testing.T) {
	upgraderMock := websocket.Upgrader{
		CheckOrigin:  func(r *http.Request) bool { return true },
		Subprotocols: []string{"selkies", "selkies.token.tok"},
	}
	receivedAuth := make(chan string, 1)
	receivedCookie := make(chan string, 1)
	receivedOrigin := make(chan string, 1)
	receivedReferer := make(chan string, 1)
	upstreamPath := make(chan string, 1)

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth <- r.Header.Get("Authorization")
		receivedCookie <- r.Header.Get("Cookie")
		receivedOrigin <- r.Header.Get("Origin")
		receivedReferer <- r.Header.Get("Referer")
		upstreamPath <- r.URL.RequestURI()
		conn, err := upgraderMock.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		mt, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.WriteMessage(mt, append([]byte("echo: "), msg...))
	}))
	defer up.Close()

	userID := "brice"
	namespace := security.HashUserNamespace(userID)
	sess := newFakeSession(namespace, "s1", userID, vdiSessionRunning, "127.0.0.1", serverPort(t, up.URL), "")
	sess.Object["status"].(map[string]interface{})["desktopStack"] = desktop.StackSelkies
	SetDynamicClient(newFakeSessionClient(sess))
	defer SetDynamicClient(nil)

	backend := httptest.NewServer(newSelkiesRouter(userID))
	defer backend.Close()

	wsURL := "ws" + strings.TrimPrefix(backend.URL, "http") + "/api/v1/vdi-sessions/s1/vnc/websockets"
	dialer := websocket.Dialer{
		Subprotocols:     []string{"selkies", "selkies.token.tok"},
		HandshakeTimeout: 5 * time.Second,
	}
	headers := http.Header{}
	headers.Set("Authorization", "Bearer supersecret")
	headers.Set("Origin", "https://portal.example")
	headers.Set("Referer", "https://portal.example/api/v1/vdi-sessions/s1/vnc/")
	headers.Set("Cookie", "selkies_token=abc")

	clientConn, resp, err := dialer.Dial(wsURL, headers)
	if err != nil {
		t.Fatalf("dial proxy websocket: %v", err)
	}
	defer clientConn.Close()

	if resp == nil {
		t.Fatal("nil handshake response")
	}
	if got := resp.Header.Get("Sec-WebSocket-Protocol"); got != "selkies" {
		t.Errorf("browser sees Sec-WebSocket-Protocol = %q, want %q", got, "selkies")
	}

	if got := <-receivedAuth; got != "" {
		t.Errorf("upstream Authorization = %q, want empty", got)
	}
	if got := <-receivedCookie; !strings.Contains(got, "selkies_token=abc") {
		t.Errorf("upstream Cookie = %q, want selkies_token=abc", got)
	}
	if got := <-receivedOrigin; got != "" {
		t.Errorf("upstream Origin = %q, want empty", got)
	}
	if got := <-receivedReferer; got != "" {
		t.Errorf("upstream Referer = %q, want empty", got)
	}
	if got := <-upstreamPath; got != "/api/v1/vdi-sessions/s1/vnc/websockets" {
		t.Errorf("upstream path = %q, want full path unchanged", got)
	}

	msg := "hello selkies"
	if err := clientConn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	mt, got, err := clientConn.ReadMessage()
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if mt != websocket.TextMessage || string(got) != "echo: "+msg {
		t.Errorf("echo = (%d, %q), want (text, %q)", mt, got, "echo: "+msg)
	}
}

func TestSelkiesProxy_DoesNotRequireVncToken(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	userID := "brice"
	namespace := security.HashUserNamespace(userID)
	// Selkies session with an EMPTY status.vncToken.
	sess := newFakeSession(namespace, "s1", userID, vdiSessionRunning, "127.0.0.1", serverPort(t, up.URL), "")
	sess.Object["status"].(map[string]interface{})["desktopStack"] = desktop.StackSelkies
	SetDynamicClient(newFakeSessionClient(sess))
	defer SetDynamicClient(nil)

	backend := httptest.NewServer(newSelkiesRouter(userID))
	defer backend.Close()

	resp, err := http.Get(backend.URL + "/api/v1/vdi-sessions/s1/vnc/")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusServiceUnavailable {
		t.Fatalf("selkies session refused with 503 despite empty vncToken: %s", body)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}
}

func TestSelkiesProxy_UpstreamErrorReturns502JSON(t *testing.T) {
	// Grab a free port and close it so dialing the guest fails.
	tmp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadPort := serverPort(t, tmp.URL)
	tmp.Close()

	userID := "brice"
	namespace := security.HashUserNamespace(userID)
	sess := newFakeSession(namespace, "s1", userID, vdiSessionRunning, "127.0.0.1", deadPort, "")
	sess.Object["status"].(map[string]interface{})["desktopStack"] = desktop.StackSelkies
	SetDynamicClient(newFakeSessionClient(sess))
	defer SetDynamicClient(nil)

	backend := httptest.NewServer(newSelkiesRouter(userID))
	defer backend.Close()

	t.Run("http", func(t *testing.T) {
		resp, err := http.Get(backend.URL + "/api/v1/vdi-sessions/s1/vnc/index.html")
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)

		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%s", resp.StatusCode, body)
		}
		var payload struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("response is not JSON: %q (%v)", body, err)
		}
		if payload.Error.Code != "DESKTOP_NOT_READY" {
			t.Errorf("error.code = %q, want DESKTOP_NOT_READY", payload.Error.Code)
		}
	})

	t.Run("websocket fails before upgrade", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, backend.URL+"/api/v1/vdi-sessions/s1/vnc/websockets", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)

		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502 (no upgrade); body=%s", resp.StatusCode, body)
		}
		if resp.Header.Get("Upgrade") != "" {
			t.Errorf("unexpected Upgrade header %q on failed dial", resp.Header.Get("Upgrade"))
		}
		var payload struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("response is not JSON: %q (%v)", body, err)
		}
		if payload.Error.Code != "DESKTOP_NOT_READY" {
			t.Errorf("error.code = %q, want DESKTOP_NOT_READY", payload.Error.Code)
		}
	})
}
