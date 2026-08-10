package proxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

type stubCredentialIssuer struct{}

var errStubInvalidToken = errors.New("stub: invalid token")

func (stubCredentialIssuer) IssueToken() (string, error) { return "stub-token", nil }

func (stubCredentialIssuer) ValidateToken(token string) error {
	if token == "" {
		return errStubInvalidToken
	}
	return nil
}

// newTestTunnelServer starts an httptest server exposing HandleTunnelConnect
// and resets all tunnel package state on cleanup so tests don't leak state
// into each other (this package's tunnel state is process-global, matching
// the existing dynamicClient/getMockSessionFunc package-level DI pattern).
func newTestTunnelServer(t *testing.T) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)

	SetTunnelCredentialIssuer(stubCredentialIssuer{})
	t.Cleanup(func() {
		SetTunnelCredentialIssuer(nil)
		tunnelMu.Lock()
		agentConn = nil
		streams = map[string]*tunnelStream{}
		pendingDials = map[string]chan Packet{}
		tunnelMu.Unlock()
	})

	r := gin.New()
	r.GET("/connect", HandleTunnelConnect)
	r.POST("/token", HandleTunnelToken)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

func dialFakeAgent(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/connect?token=stub"
	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("fake agent dial error = %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readPacket(t *testing.T, conn *websocket.Conn) Packet {
	t.Helper()
	_, r, err := conn.NextReader()
	if err != nil {
		t.Fatalf("NextReader() error = %v", err)
	}
	p, err := Decode(r)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	return p
}

func writePacket(t *testing.T, conn *websocket.Conn, p Packet) {
	t.Helper()
	w, err := conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		t.Fatalf("NextWriter() error = %v", err)
	}
	if err := Encode(w, p); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("writer Close() error = %v", err)
	}
}

func TestDialSession_NoAgentConnected(t *testing.T) {
	newTestTunnelServer(t)

	_, err := DialSession("sess-none", "10.0.0.1", 5900)
	if !errors.Is(err, ErrNoAgentConnected) {
		t.Fatalf("DialSession() error = %v, want ErrNoAgentConnected", err)
	}
}

func TestDialSession_SuccessRoundTripsData(t *testing.T) {
	srv := newTestTunnelServer(t)
	agent := dialFakeAgent(t, srv)

	// Give HandleTunnelConnect a moment to adopt the connection before we
	// call DialSession from the "backend side" of this same process.
	time.Sleep(50 * time.Millisecond)

	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		req := readPacket(t, agent)
		if req.Type != PacketDialReq || req.SessionId != "sess1" {
			t.Errorf("agent got %+v, want DIAL_REQ for sess1", req)
			return
		}
		writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: "sess1"})

		data := readPacket(t, agent)
		if data.Type != PacketData || string(data.Payload) != "hello" {
			t.Errorf("agent got %+v, want DATA \"hello\"", data)
			return
		}
		writePacket(t, agent, Packet{Type: PacketData, SessionId: "sess1", Payload: []byte("world")})

		closep := readPacket(t, agent)
		if closep.Type != PacketClose {
			t.Errorf("agent got %+v, want CLOSE", closep)
		}
	}()

	stream, err := DialSession("sess1", "10.0.0.5", 5900)
	if err != nil {
		t.Fatalf("DialSession() error = %v", err)
	}

	if _, err := stream.Write([]byte("hello")); err != nil {
		t.Fatalf("stream.Write() error = %v", err)
	}

	buf := make([]byte, 64)
	n, err := stream.Read(buf)
	if err != nil {
		t.Fatalf("stream.Read() error = %v", err)
	}
	if string(buf[:n]) != "world" {
		t.Fatalf("stream.Read() = %q, want %q", buf[:n], "world")
	}

	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close() error = %v", err)
	}

	select {
	case <-agentDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fake agent goroutine")
	}
}

func TestDialSession_AgentDialFailurePropagatesError(t *testing.T) {
	srv := newTestTunnelServer(t)
	agent := dialFakeAgent(t, srv)
	time.Sleep(50 * time.Millisecond)

	go func() {
		req := readPacket(t, agent)
		writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId, Payload: []byte("connection refused")})
	}()

	_, err := DialSession("sess2", "10.0.0.6", 5900)
	if !errors.Is(err, ErrDialFailed) {
		t.Fatalf("DialSession() error = %v, want ErrDialFailed", err)
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("DialSession() error = %v, want it to contain agent's failure reason", err)
	}
}

func TestAgentDisconnect_PropagatesCloseToInFlightStreams(t *testing.T) {
	srv := newTestTunnelServer(t)
	agent := dialFakeAgent(t, srv)
	time.Sleep(50 * time.Millisecond)

	go func() {
		req := readPacket(t, agent)
		writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId})
	}()

	stream, err := DialSession("sess3", "10.0.0.7", 5900)
	if err != nil {
		t.Fatalf("DialSession() error = %v", err)
	}

	// Simulate the agent vanishing.
	_ = agent.Close()

	buf := make([]byte, 16)
	done := make(chan error, 1)
	go func() {
		_, readErr := stream.Read(buf)
		done <- readErr
	}()

	select {
	case readErr := <-done:
		if readErr == nil {
			t.Fatal("stream.Read() error = nil, want io.EOF after agent disconnect")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for disconnect to propagate as CLOSE")
	}
}

func TestSecondConcurrentAgentConnection_ReplacesFirst(t *testing.T) {
	srv := newTestTunnelServer(t)
	agent1 := dialFakeAgent(t, srv)
	time.Sleep(50 * time.Millisecond)

	agent1ReadErr := make(chan error, 1)
	go func() {
		_, _, err := agent1.ReadMessage()
		agent1ReadErr <- err
	}()

	agent2 := dialFakeAgent(t, srv)
	time.Sleep(50 * time.Millisecond)

	select {
	case err := <-agent1ReadErr:
		if err == nil {
			t.Fatal("agent1.ReadMessage() error = nil, want an error after being replaced")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first agent connection to be closed")
	}

	agent2Done := make(chan struct{})
	go func() {
		defer close(agent2Done)
		req := readPacket(t, agent2)
		if req.Type != PacketDialReq || req.SessionId != "sess4" {
			t.Errorf("agent2 got %+v, want DIAL_REQ for sess4", req)
			return
		}
		writePacket(t, agent2, Packet{Type: PacketDialResp, SessionId: "sess4"})
	}()

	if _, err := DialSession("sess4", "10.0.0.8", 5900); err != nil {
		t.Fatalf("DialSession() error = %v, want it routed through the replacement agent", err)
	}

	select {
	case <-agent2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for replacement agent to receive DIAL_REQ")
	}
}

func TestHandleTunnelToken_BootstrapAuth(t *testing.T) {
	t.Setenv("TUNNEL_BOOTSTRAP_TOKEN", "my-super-secret-token")
	srv := newTestTunnelServer(t)

	// Case 1: Unauthenticated request
	resp, err := http.Post(srv.URL+"/token", "application/json", nil)
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Case 2: Request with invalid token
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/token", nil)
	req.Header.Set("Authorization", "Bearer invalid-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Case 3: Request with valid token
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/token", nil)
	req.Header.Set("Authorization", "Bearer my-super-secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 OK, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

