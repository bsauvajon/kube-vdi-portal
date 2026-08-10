package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

func init() {
	gin.SetMode(gin.TestMode)
	SetDynamicClient(nil)
}

func TestHijackVncConnection_Integration(t *testing.T) {
	// 1. Setup mock VNC WebSocket server (KasmVNC stub)
	upgraderMock := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}

	targetReceivedMsg := make(chan string, 1)
	vncServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify Basic Auth
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Basic ") {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		conn, err := upgraderMock.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		// Read message and echo back with prefix
		mt, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		targetReceivedMsg <- string(msg)

		err = conn.WriteMessage(mt, []byte("echo: "+string(msg)))
		if err != nil {
			t.Errorf("Failed to write back to connection: %v", err)
		}
	}))
	defer vncServer.Close()

	// Parse TLS server URL
	u, err := url.Parse(vncServer.URL)
	if err != nil {
		t.Fatalf("Failed to parse TLS server URL: %v", err)
	}
	// Extract host and port
	hostParts := strings.Split(u.Host, ":")
	ip := hostParts[0]
	var port int = 443
	if len(hostParts) > 1 {
		fmt.Sscanf(hostParts[1], "%d", &port)
	}

	// 2. Setup Gin Router representing the Gateway/Portal Backend
	r := gin.New()

	// Mock OIDC Auth Middleware (similar to jwt_verifier's middleware)
	mockAuthMiddleware := func(c *gin.Context) {
		token := c.Query("token")
		if token == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			c.Abort()
			return
		}
		username := strings.TrimPrefix(token, "mock-token-")
		c.Set("userId", username)
		c.Next()
	}

	r.GET("/api/v1/vdi-sessions/:id/vnc", mockAuthMiddleware, HijackVncConnection)

	// 3. Configure mock store and callbacks
	sessions := make(map[string]map[string]interface{})
	ns := security.HashUserNamespace("brice")
	sessions[ns+"/test-session"] = map[string]interface{}{
		"id":       "test-session",
		"user":     "brice",
		"status":   v1alpha1.VdiSessionStatusRunning,
		"ip":       ip,
		"vncPort":  int64(port),
		"vncToken": "secrettoken123",
	}

	SetGetMockSession(func(namespace, name string) (map[string]interface{}, bool) {
		sess, ok := sessions[namespace+"/"+name]
		return sess, ok
	})

	// Start test backend server
	backendServer := httptest.NewServer(r)
	defer backendServer.Close()

	// Convert HTTP URL to WebSocket URL
	wsURLStr := "ws" + strings.TrimPrefix(backendServer.URL, "http") + "/api/v1/vdi-sessions/test-session/vnc?token=mock-token-brice"

	// 4. Dial proxy with client WebSocket
	dialer := websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
	}

	clientConn, _, err := dialer.Dial(wsURLStr, nil)
	if err != nil {
		t.Fatalf("Failed to connect to proxy WebSocket: %v", err)
	}
	defer clientConn.Close()

	// 5. Send message from Client -> Proxy -> VNC Target
	testMsg := "hello vnc visual desktop"
	err = clientConn.WriteMessage(websocket.TextMessage, []byte(testMsg))
	if err != nil {
		t.Fatalf("Failed to write message from client: %v", err)
	}

	// Verify Target received the message
	select {
	case rec := <-targetReceivedMsg:
		if rec != testMsg {
			t.Errorf("Expected target to receive %q, got %q", testMsg, rec)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Timeout waiting for message to reach target VNC server")
	}

	// Verify response proxied back VNC Target -> Proxy -> Client
	mt, resp, err := clientConn.ReadMessage()
	if err != nil {
		t.Fatalf("Failed to read response on client: %v", err)
	}

	if mt != websocket.TextMessage {
		t.Errorf("Expected TextMessage, got %d", mt)
	}

	expectedResp := "echo: " + testMsg
	if string(resp) != expectedResp {
		t.Errorf("Expected response %q, got %q", expectedResp, string(resp))
	}
}

// sendPacketRaw/receivePacketRaw mirror writePacket/readPacket (from
// tunnel_server_test.go) but return errors instead of calling t.Fatalf,
// since they're used by goroutines that may still be running after their
// test has returned and its t.Cleanup has torn down the connection.
func sendPacketRaw(conn *websocket.Conn, p Packet) error {
	w, err := conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}
	if err := Encode(w, p); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func receivePacketRaw(conn *websocket.Conn) (Packet, error) {
	_, r, err := conn.NextReader()
	if err != nil {
		return Packet{}, err
	}
	return Decode(r)
}

// TestHijackVncConnection_CrossClusterTunnelMode exercises the live-mode +
// cross-cluster-mode-enabled branch (Task 4): the reverse proxy/websocket
// dial must go through DialSession's tunnel instead of a direct TCP dial. A
// fake workload-agent (mirroring cmd/workload-agent/main.go's runConnection)
// is wired up via the real tunnel_server.go machinery (newTestTunnelServer/
// dialFakeAgent from tunnel_server_test.go) so this test proves the whole
// path end-to-end, not just DialSession in isolation.
func TestHijackVncConnection_CrossClusterTunnelMode(t *testing.T) {
	upgraderMock := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	targetReceivedMsg := make(chan string, 1)
	vncServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Basic ") {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		conn, err := upgraderMock.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		mt, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		targetReceivedMsg <- string(msg)

		if err := conn.WriteMessage(mt, []byte("echo: "+string(msg))); err != nil {
			t.Errorf("Failed to write back to connection: %v", err)
		}
	}))
	defer vncServer.Close()

	u, err := url.Parse(vncServer.URL)
	if err != nil {
		t.Fatalf("Failed to parse TLS server URL: %v", err)
	}
	hostParts := strings.Split(u.Host, ":")
	ip := hostParts[0]
	var port int = 443
	if len(hostParts) > 1 {
		fmt.Sscanf(hostParts[1], "%d", &port)
	}

	SetCrossClusterMode(true)
	defer SetCrossClusterMode(false)

	tunnelSrv := newTestTunnelServer(t)
	agent := dialFakeAgent(t, tunnelSrv)
	time.Sleep(50 * time.Millisecond)

	// Fake workload-agent: on DIAL_REQ, dial the real VNC-like TLS server
	// above and relay DATA/CLOSE Packets bidirectionally, exactly as
	// cmd/workload-agent/main.go's runConnection does in production. The
	// dial is plain TCP, not TLS: the agent is a pure byte relay, and TLS
	// terminates end-to-end between the backend's dialer and the VNC
	// server, tunneled as opaque bytes over the Packet protocol.
	go func() {
		req := readPacket(t, agent)
		if req.Type != PacketDialReq {
			t.Errorf("agent got %+v, want DIAL_REQ", req)
			return
		}

		targetConn, dialErr := net.Dial("tcp", string(req.Payload))
		if dialErr != nil {
			writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId, Payload: []byte(dialErr.Error())})
			return
		}
		defer targetConn.Close()
		writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId})

		// From here on the tunnel/test connections may be torn down
		// asynchronously by t.Cleanup once the test body returns, so these
		// loops must exit silently on any error rather than call t.Fatalf/
		// t.Errorf from a goroutine that can outlive the test.
		go func() {
			buf := make([]byte, 4096)
			for {
				n, readErr := targetConn.Read(buf)
				if n > 0 {
					payload := make([]byte, n)
					copy(payload, buf[:n])
					if sendErr := sendPacketRaw(agent, Packet{Type: PacketData, SessionId: req.SessionId, Payload: payload}); sendErr != nil {
						return
					}
				}
				if readErr != nil {
					_ = sendPacketRaw(agent, Packet{Type: PacketClose, SessionId: req.SessionId})
					return
				}
			}
		}()

		for {
			p, recvErr := receivePacketRaw(agent)
			if recvErr != nil {
				return
			}
			switch p.Type {
			case PacketData:
				if _, writeErr := targetConn.Write(p.Payload); writeErr != nil {
					return
				}
			case PacketClose:
				return
			}
		}
	}()

	userId := "brice"
	namespace := security.HashUserNamespace(userId)
	sessionName := "tunnel-session"

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{gvr.Session: "VdiSessionList"}
	sess := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vdi.corp.internal/v1alpha1",
		"kind":       "VdiSession",
		"metadata": map[string]interface{}{
			"name":      sessionName,
			"namespace": namespace,
		},
		"spec": map[string]interface{}{"user": userId},
		"status": map[string]interface{}{
			"status":   v1alpha1.VdiSessionStatusRunning,
			"ip":       ip,
			"vncPort":  int64(port),
			"vncToken": "secrettoken123",
		},
	}}
	fakeClient := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, sess)
	SetDynamicClient(fakeClient)
	defer SetDynamicClient(nil)

	r := gin.New()
	mockAuthMiddleware := func(c *gin.Context) {
		token := c.Query("token")
		if token == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			c.Abort()
			return
		}
		c.Set("userId", strings.TrimPrefix(token, "mock-token-"))
		c.Next()
	}
	r.GET("/api/v1/vdi-sessions/:id/vnc", mockAuthMiddleware, HijackVncConnection)

	backendServer := httptest.NewServer(r)
	defer backendServer.Close()

	wsURLStr := "ws" + strings.TrimPrefix(backendServer.URL, "http") + "/api/v1/vdi-sessions/" + sessionName + "/vnc?token=mock-token-" + userId
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}

	clientConn, _, err := dialer.Dial(wsURLStr, nil)
	if err != nil {
		t.Fatalf("Failed to connect to proxy WebSocket: %v", err)
	}
	defer clientConn.Close()

	testMsg := "hello via tunnel"
	if err := clientConn.WriteMessage(websocket.TextMessage, []byte(testMsg)); err != nil {
		t.Fatalf("Failed to write message from client: %v", err)
	}

	select {
	case rec := <-targetReceivedMsg:
		if rec != testMsg {
			t.Errorf("Expected target to receive %q, got %q", testMsg, rec)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Timeout waiting for message to reach target VNC server via tunnel")
	}

	mt, resp, err := clientConn.ReadMessage()
	if err != nil {
		t.Fatalf("Failed to read response on client: %v", err)
	}
	if mt != websocket.TextMessage {
		t.Errorf("Expected TextMessage, got %d", mt)
	}
	expectedResp := "echo: " + testMsg
	if string(resp) != expectedResp {
		t.Errorf("Expected response %q, got %q", expectedResp, string(resp))
	}
}
