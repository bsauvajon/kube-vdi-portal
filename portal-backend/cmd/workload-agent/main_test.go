package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"kube-vdi/backend/internal/agent/logstream"
	"kube-vdi/backend/internal/proxy"
)

var testUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// startFakeBackendAndAgent stands up a fake "portal backend" tunnel-connect
// endpoint, dials the real agent code (runConnection) into it exactly as
// the production websocket.Dialer would, and returns the backend-side
// *websocket.Conn for the test to drive the protocol from the backend's
// perspective.
func startFakeBackendAndAgent(t *testing.T) *websocket.Conn {
	t.Helper()
	if os.Getenv("TUNNEL_ALLOWED_PORTS") == "" {
		t.Setenv("TUNNEL_ALLOWED_PORTS", "*")
	}

	connCh := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := testUpgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		connCh <- conn
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	agentConn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}
	t.Cleanup(func() { agentConn.Close() })

	backendConn := <-connCh
	t.Cleanup(func() { backendConn.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go runConnection(ctx, agentConn)

	return backendConn
}

func writeBackendPacket(t *testing.T, conn *websocket.Conn, p proxy.Packet) {
	t.Helper()
	w, err := conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		t.Fatalf("NextWriter: %v", err)
	}
	if err := proxy.Encode(w, p); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("writer Close: %v", err)
	}
}

func readBackendPacket(t *testing.T, conn *websocket.Conn) proxy.Packet {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, r, err := conn.NextReader()
	if err != nil {
		t.Fatalf("NextReader: %v", err)
	}
	p, err := proxy.Decode(r)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return p
}

func TestRunConnection_DialReqPumpsDataAndClose(t *testing.T) {
	backendConn := startFakeBackendAndAgent(t)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	targetAcceptedCh := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			targetAcceptedCh <- conn
		}
	}()

	sessionId := "sess-1"
	writeBackendPacket(t, backendConn, proxy.Packet{
		Type:      proxy.PacketDialReq,
		SessionId: sessionId,
		Payload:   []byte(listener.Addr().String()),
	})

	resp := readBackendPacket(t, backendConn)
	if resp.Type != proxy.PacketDialResp {
		t.Fatalf("expected DIAL_RESP, got %v", resp.Type)
	}
	if len(resp.Payload) != 0 {
		t.Fatalf("expected success (empty payload), got error: %s", resp.Payload)
	}

	var targetConn net.Conn
	select {
	case targetConn = <-targetAcceptedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for agent to dial local target")
	}
	defer targetConn.Close()

	// Backend -> agent -> local target
	writeBackendPacket(t, backendConn, proxy.Packet{
		Type:      proxy.PacketData,
		SessionId: sessionId,
		Payload:   []byte("hello target"),
	})
	buf := make([]byte, 64)
	targetConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := targetConn.Read(buf)
	if err != nil {
		t.Fatalf("target read: %v", err)
	}
	if got := string(buf[:n]); got != "hello target" {
		t.Fatalf("target got %q, want %q", got, "hello target")
	}

	// Local target -> agent -> backend
	if _, err := targetConn.Write([]byte("hello agent")); err != nil {
		t.Fatalf("target write: %v", err)
	}
	dataResp := readBackendPacket(t, backendConn)
	if dataResp.Type != proxy.PacketData {
		t.Fatalf("expected DATA, got %v", dataResp.Type)
	}
	if string(dataResp.Payload) != "hello agent" {
		t.Fatalf("backend got %q, want %q", dataResp.Payload, "hello agent")
	}

	// Closing the local target should propagate a CLOSE to the backend.
	targetConn.Close()
	closePacket := readBackendPacket(t, backendConn)
	if closePacket.Type != proxy.PacketClose {
		t.Fatalf("expected CLOSE, got %v", closePacket.Type)
	}
}

func TestRunConnection_DialReqFailurePropagatesError(t *testing.T) {
	backendConn := startFakeBackendAndAgent(t)

	// Bind and immediately close a listener to get a local address nothing
	// is listening on, guaranteeing net.DialTimeout fails quickly.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := listener.Addr().String()
	listener.Close()

	writeBackendPacket(t, backendConn, proxy.Packet{
		Type:      proxy.PacketDialReq,
		SessionId: "sess-fail",
		Payload:   []byte(deadAddr),
	})

	resp := readBackendPacket(t, backendConn)
	if resp.Type != proxy.PacketDialResp {
		t.Fatalf("expected DIAL_RESP, got %v", resp.Type)
	}
	if len(resp.Payload) == 0 {
		t.Fatalf("expected non-empty error payload for failed dial")
	}
}

func TestRunConnection_DuplicateDialReqClosesOld(t *testing.T) {
	backendConn := startFakeBackendAndAgent(t)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	targetCh := make(chan net.Conn, 2)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			targetCh <- conn
		}
	}()

	sessionId := "duplicate-sess"

	// First dial request
	writeBackendPacket(t, backendConn, proxy.Packet{
		Type:      proxy.PacketDialReq,
		SessionId: sessionId,
		Payload:   []byte(listener.Addr().String()),
	})
	resp1 := readBackendPacket(t, backendConn)
	if resp1.Type != proxy.PacketDialResp || len(resp1.Payload) > 0 {
		t.Fatalf("first dial failed: %+v", resp1)
	}

	var conn1 net.Conn
	select {
	case conn1 = <-targetCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for first dial")
	}

	// Second dial request with same sessionId
	writeBackendPacket(t, backendConn, proxy.Packet{
		Type:      proxy.PacketDialReq,
		SessionId: sessionId,
		Payload:   []byte(listener.Addr().String()),
	})
	resp2 := readBackendPacket(t, backendConn)
	if resp2.Type != proxy.PacketDialResp || len(resp2.Payload) > 0 {
		t.Fatalf("second dial failed: %+v", resp2)
	}

	var conn2 net.Conn
	select {
	case conn2 = <-targetCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for second dial")
	}
	defer conn2.Close()

	// The first connection must be closed automatically by the agent
	conn1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn1.Read(buf); err == nil {
		t.Fatal("expected first connection to be closed, but Read succeeded")
	}
}

func TestIsAllowedPort_DefaultAllowlistIncludesVncAndBatchLogPorts(t *testing.T) {
	t.Setenv("TUNNEL_ALLOWED_PORTS", "")

	for _, port := range []string{"6901", "8443", strconv.Itoa(logstream.DefaultPort)} {
		if !isAllowedPort(port) {
			t.Errorf("expected default allowlist to include port %s", port)
		}
	}
	if isAllowedPort("22") {
		t.Error("expected default allowlist to reject port 22")
	}
}

func TestRunConnection_BlockedPortRejected(t *testing.T) {
	t.Setenv("TUNNEL_ALLOWED_PORTS", "6901,8443")
	backendConn := startFakeBackendAndAgent(t)

	// Dial request to an unauthorized port (e.g. 22 or 3389)
	writeBackendPacket(t, backendConn, proxy.Packet{
		Type:      proxy.PacketDialReq,
		SessionId: "sess-blocked-port",
		Payload:   []byte("127.0.0.1:22"),
	})

	resp := readBackendPacket(t, backendConn)
	if resp.Type != proxy.PacketDialResp {
		t.Fatalf("expected DIAL_RESP, got %v", resp.Type)
	}
	if !strings.Contains(string(resp.Payload), "port not allowed") {
		t.Fatalf("expected port not allowed error, got: %s", resp.Payload)
	}
}


