// tunnel_server.go implements the backend side of the cross-cluster VNC
// tunnel (ARCHITECTURE-SPINE.md AD-1, AD-4): the kube-vdi-workload-agent
// dials in to /api/v1/internal/tunnel/connect and this file multiplexes
// per-session virtual streams (DialSession) over that single connection
// using the Packet wire format from tunnel_protocol.go.
package proxy

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// dialResponseTimeout bounds how long DialSession waits for the agent's
// DIAL_RESP before giving up.
const dialResponseTimeout = 10 * time.Second

var (
	ErrNoAgentConnected = errors.New("tunnel: no workload-agent connected")
	ErrDialFailed       = errors.New("tunnel: agent failed to dial target")
)

var tunnelUpgrader = websocket.Upgrader{
	// The workload-agent is a trusted internal component, not a browser;
	// Origin checking exists for browser CSRF-style protections and doesn't
	// apply here (mirrors the VNC websocket_hijack proxy's own dialer, which
	// talks to a similarly trusted internal target).
	CheckOrigin: func(r *http.Request) bool { return true },
}

// tunnelCredentialIssuer is the subset of security.TunnelCredentialIssuer
// this package depends on, kept as a small local interface (matching the
// existing SetDynamicClient/getMockSessionFunc DI pattern in this package)
// so proxy does not need to import security's concrete type.
type tunnelCredentialIssuer interface {
	IssueToken() (string, error)
	ValidateToken(token string) error
}

var (
	tunnelMu     sync.Mutex
	agentConn    *websocket.Conn
	agentWriteMu sync.Mutex
	streams      = map[string]*tunnelStream{}
	pendingDials = map[string]chan Packet{}
	credIssuer   tunnelCredentialIssuer
)

// SetTunnelCredentialIssuer wires the credential issuer/validator used to
// mint tokens for /tunnel/token and authenticate incoming agent connections
// on /tunnel/connect (Task 3).
func SetTunnelCredentialIssuer(issuer tunnelCredentialIssuer) {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	credIssuer = issuer
}

// tunnelStream implements io.ReadWriteCloser over the shared tunnel
// connection for a single VNC session, keyed by SessionId. DialSession
// returns one of these in place of a direct net.Conn.
type tunnelStream struct {
	sessionId string
	conn      *websocket.Conn

	readMu  sync.Mutex
	readBuf []byte
	dataCh  chan []byte

	closeOnce sync.Once
	closeCh   chan struct{}
}

func newTunnelStream(sessionId string, conn *websocket.Conn) *tunnelStream {
	return &tunnelStream{
		sessionId: sessionId,
		conn:      conn,
		dataCh:    make(chan []byte, 16),
		closeCh:   make(chan struct{}),
	}
}

func (s *tunnelStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for len(s.readBuf) == 0 {
		// Prefer draining any already-buffered data over honoring a close
		// signal: dataCh and closeCh can both be ready at once (a CLOSE
		// packet dispatched right after a DATA packet), and a plain select
		// would pick between them at random, sometimes discarding the last
		// chunk of data in favor of an early EOF.
		select {
		case chunk, ok := <-s.dataCh:
			if !ok {
				return 0, io.EOF
			}
			s.readBuf = chunk
			continue
		default:
		}

		select {
		case chunk, ok := <-s.dataCh:
			if !ok {
				return 0, io.EOF
			}
			s.readBuf = chunk
		case <-s.closeCh:
			// One final check: if there is a chunk ready in dataCh, consume it
			select {
			case chunk, ok := <-s.dataCh:
				if ok {
					s.readBuf = chunk
					continue
				}
			default:
			}
			return 0, io.EOF
		}
	}

	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

func (s *tunnelStream) Write(p []byte) (int, error) {
	select {
	case <-s.closeCh:
		return 0, io.ErrClosedPipe
	default:
	}

	if err := sendPacket(Packet{Type: PacketData, SessionId: s.sessionId, Payload: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close is the caller-initiated close path: it notifies the agent with a
// CLOSE packet so it can tear down its local leg too.
func (s *tunnelStream) Close() error {
	s.teardown(true)
	return nil
}

// deliverRemoteClose tears the stream down in response to a CLOSE packet
// from the agent, or a full agent disconnect — the agent already knows in
// both cases, so it is not notified again (AD-7: symmetric close, no
// resume, no double-notify).
func (s *tunnelStream) deliverRemoteClose() {
	s.teardown(false)
}

// teardown is guarded by sync.Once so the two independent close triggers
// (local Close() and remote/disconnect-driven deliverRemoteClose()) can
// never race to close closeCh twice.
func (s *tunnelStream) teardown(notifyAgent bool) {
	s.closeOnce.Do(func() {
		if notifyAgent {
			_ = sendPacket(Packet{Type: PacketClose, SessionId: s.sessionId})
		}
		unregisterStream(s.sessionId)
		close(s.closeCh)
	})
}

func (s *tunnelStream) deliverData(payload []byte) {
	select {
	case s.dataCh <- payload:
	case <-s.closeCh:
	}
}

func registerStream(s *tunnelStream) {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	streams[s.sessionId] = s
}

func unregisterStream(sessionId string) {
	tunnelMu.Lock()
	defer tunnelMu.Unlock()
	delete(streams, sessionId)
}

// sendPacket serializes p onto the single active agent connection. Writes
// are serialized by agentWriteMu since gorilla/websocket connections do not
// support concurrent writers.
func sendPacket(p Packet) error {
	tunnelMu.Lock()
	conn := agentConn
	tunnelMu.Unlock()

	if conn == nil {
		return ErrNoAgentConnected
	}

	agentWriteMu.Lock()
	defer agentWriteMu.Unlock()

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

// DialSession asks the connected workload-agent to open a local TCP
// connection to targetIP:targetPort and returns a virtual stream that maps
// Read/Write/Close onto DATA/CLOSE Packets tagged with sessionId.
func DialSession(sessionId, targetIP string, targetPort int64) (io.ReadWriteCloser, error) {
	tunnelMu.Lock()
	conn := agentConn
	tunnelMu.Unlock()
	if conn == nil {
		return nil, ErrNoAgentConnected
	}

	stream := newTunnelStream(sessionId, conn)
	registerStream(stream)

	respCh := make(chan Packet, 1)
	tunnelMu.Lock()
	pendingDials[sessionId] = respCh
	tunnelMu.Unlock()
	defer func() {
		tunnelMu.Lock()
		delete(pendingDials, sessionId)
		tunnelMu.Unlock()
	}()

	target := fmt.Sprintf("%s:%d", targetIP, targetPort)
	if err := sendPacket(Packet{Type: PacketDialReq, SessionId: sessionId, Payload: []byte(target)}); err != nil {
		unregisterStream(sessionId)
		return nil, err
	}

	select {
	case resp, ok := <-respCh:
		if !ok {
			unregisterStream(sessionId)
			return nil, ErrNoAgentConnected
		}
		if len(resp.Payload) > 0 {
			unregisterStream(sessionId)
			return nil, fmt.Errorf("%w: %s", ErrDialFailed, string(resp.Payload))
		}
		return stream, nil
	case <-time.After(dialResponseTimeout):
		unregisterStream(sessionId)
		return nil, errors.New("tunnel: timed out waiting for DIAL_RESP")
	}
}

// DialBatchLog reaches a headless batch VMI's passive log listener
// (internal/agent/logstream) the same way the console path reaches Selkies
// (websocket_hijack.go): straight through the pod network in same-cluster
// mode, through the DIAL_REQ tunnel when the workload cluster is remote.
// Without this, dialing unconditionally through DialSession fails with
// ErrNoAgentConnected in the common same-cluster deployment (no
// kube-vdi-workload-agent ever connects), which would make batch job logs
// unreachable in k3d/k3s local dev.
func DialBatchLog(sessionId, targetIP string, targetPort int64) (io.ReadWriteCloser, error) {
	if getCrossClusterMode() {
		return DialSession(sessionId, targetIP, targetPort)
	}
	return net.DialTimeout("tcp", net.JoinHostPort(targetIP, strconv.FormatInt(targetPort, 10)), dialResponseTimeout)
}

// HandleTunnelToken issues a fresh short-lived credential for the
// workload-agent (Task 3). Trusted by network position, matching the
// existing unauthenticated-internal-route precedent (router.go's
// heartbeat/download-token routes) rather than requiring its own bootstrap
// secret, which the story does not call for.
func HandleTunnelToken(c *gin.Context) {
	bootstrapToken := os.Getenv("TUNNEL_BOOTSTRAP_TOKEN")
	if bootstrapToken != "" {
		auth := c.GetHeader("Authorization")
		expected := "Bearer " + bootstrapToken
		if subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) != 1 {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
	}

	tunnelMu.Lock()
	issuer := credIssuer
	tunnelMu.Unlock()

	if issuer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "tunnel credential issuer not configured"})
		return
	}

	token, err := issuer.IssueToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue tunnel token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"newToken": token})
}

// HandleTunnelConnect upgrades the workload-agent's inbound HTTP request to
// a websocket and adopts it as the single active agent connection (AD-4). A
// second concurrent connection replaces the first rather than being
// rejected: the agent's own reconnect-with-backoff (AD-1) makes a fresh
// connection after any drop the normal case, and replacing is more robust
// than permanently locking out a legitimate reconnecting agent.
func HandleTunnelConnect(c *gin.Context) {
	token := c.Query("token")
	if token == "" {
		token = strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
	}

	tunnelMu.Lock()
	issuer := credIssuer
	tunnelMu.Unlock()

	if issuer == nil || token == "" || issuer.ValidateToken(token) != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}

	conn, err := tunnelUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}

	tunnelMu.Lock()
	old := agentConn
	agentConn = conn
	tunnelMu.Unlock()

	if old != nil {
		_ = old.Close()
	}

	runAgentLoop(conn)
}

// runAgentLoop reads Packets from the agent connection until it errors or
// closes, dispatching each to the relevant pending dial or stream. On exit
// it synthesizes a CLOSE for every in-flight session (AD-7) since the agent
// is gone and none of them can ever receive a real one.
func runAgentLoop(conn *websocket.Conn) {
	defer func() {
		tunnelMu.Lock()
		if agentConn == conn {
			agentConn = nil
		}
		tunnelMu.Unlock()
		closeAllStreamsFor(conn)
		closeAllPendingDials()
		_ = conn.Close()
	}()

	for {
		_, r, err := conn.NextReader()
		if err != nil {
			return
		}
		p, err := Decode(r)
		if err != nil {
			return
		}
		dispatchInboundPacket(p)
	}
}

func dispatchInboundPacket(p Packet) {
	switch p.Type {
	case PacketDialResp:
		tunnelMu.Lock()
		ch := pendingDials[p.SessionId]
		tunnelMu.Unlock()
		if ch != nil {
			select {
			case ch <- p:
			default:
			}
		}
	case PacketData:
		tunnelMu.Lock()
		s := streams[p.SessionId]
		tunnelMu.Unlock()
		if s != nil {
			s.deliverData(p.Payload)
		}
	case PacketClose:
		tunnelMu.Lock()
		s := streams[p.SessionId]
		tunnelMu.Unlock()
		if s != nil {
			s.deliverRemoteClose()
		}
	}
}

func closeAllStreamsFor(conn *websocket.Conn) {
	tunnelMu.Lock()
	toClose := make([]*tunnelStream, 0, len(streams))
	for _, s := range streams {
		if s.conn == conn {
			toClose = append(toClose, s)
		}
	}
	tunnelMu.Unlock()

	for _, s := range toClose {
		s.deliverRemoteClose()
	}
}

func closeAllPendingDials() {
	tunnelMu.Lock()
	for id, ch := range pendingDials {
		close(ch)
		delete(pendingDials, id)
	}
	tunnelMu.Unlock()
}
