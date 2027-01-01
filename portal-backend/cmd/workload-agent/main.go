// kube-vdi-workload-agent is a pure network relay that runs inside the
// workload cluster (the cluster that has no inbound reachability from the
// portal backend) and dials OUT to the portal backend's tunnel connect
// endpoint, keeping one persistent connection open (AD-1). It makes no
// Kubernetes API calls and requires no ServiceAccount/RBAC bindings — it
// only ever proxies bytes between that tunnel connection and local TCP
// targets named by the backend's DIAL_REQ Packets.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"kube-vdi/backend/internal/agent/logstream"
	"kube-vdi/backend/internal/proxy"
)

const (
	tokenPath   = "/api/v1/internal/tunnel/token"
	connectPath = "/api/v1/internal/tunnel/connect"

	minBackoff  = 1 * time.Second
	maxBackoff  = 30 * time.Second
	dialTimeout = 5 * time.Second
)

func main() {
	backendURL := os.Getenv("TUNNEL_BACKEND_URL")
	if backendURL == "" {
		slog.Error("TUNNEL_BACKEND_URL is required")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	runAgent(ctx, backendURL)
}

// runAgent fetches a fresh credential and dials the tunnel connect endpoint,
// reconnecting with exponential backoff on any failure, until ctx is done.
func runAgent(ctx context.Context, backendURL string) {
	backoff := minBackoff
	for ctx.Err() == nil {
		token, err := fetchToken(ctx, backendURL)
		if err != nil {
			slog.Error("failed to fetch tunnel token", "error", err)
			backoff = sleepBackoff(ctx, backoff)
			continue
		}

		conn, err := dialTunnel(ctx, backendURL, token)
		if err != nil {
			slog.Error("failed to dial tunnel connect endpoint", "error", err)
			backoff = sleepBackoff(ctx, backoff)
			continue
		}

		slog.Info("tunnel connected")
		backoff = minBackoff
		runConnection(ctx, conn)
		slog.Info("tunnel disconnected, reconnecting")
	}
}

func sleepBackoff(ctx context.Context, backoff time.Duration) time.Duration {
	select {
	case <-ctx.Done():
	case <-time.After(backoff):
	}
	next := backoff * 2
	if next > maxBackoff {
		next = maxBackoff
	}
	return next
}

type tokenResponse struct {
	NewToken string `json:"newToken"`
}

// fetchToken calls the backend's rotating-credential endpoint (Task 3).
func fetchToken(ctx context.Context, backendURL string) (string, error) {
	// backendURL is operator-supplied agent config (deployment env/flag), not user input.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(backendURL, "/")+tokenPath, nil) //nolint:gosec // G704: backendURL is operator-controlled config, not user input
	if err != nil {
		return "", err
	}

	bootstrapToken := os.Getenv("TUNNEL_BOOTSTRAP_TOKEN")
	if bootstrapToken != "" {
		req.Header.Set("Authorization", "Bearer "+bootstrapToken)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req) //nolint:gosec // G704: backendURL is operator-controlled config, not user input
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tunnel token endpoint returned status %d", resp.StatusCode)
	}

	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", err
	}
	if tr.NewToken == "" {
		return "", fmt.Errorf("tunnel token endpoint returned an empty token")
	}
	return tr.NewToken, nil
}

// dialTunnel dials the backend's /connect endpoint, presenting token as
// required by tunnel_server.go's HandleTunnelConnect.
func dialTunnel(ctx context.Context, backendURL, token string) (*websocket.Conn, error) {
	u, err := url.Parse(strings.TrimSuffix(backendURL, "/") + connectPath)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()

	dialer := websocket.Dialer{HandshakeTimeout: dialTimeout}
	conn, _, err := dialer.DialContext(ctx, u.String(), nil)
	return conn, err
}

// runConnection reads Packets from the tunnel connection until it errors or
// ctx is cancelled, dialing a local TCP target on each DIAL_REQ and pumping
// DATA/CLOSE Packets for every session tagged with its SessionId. It blocks
// until the connection is done.
func runConnection(ctx context.Context, conn *websocket.Conn) {
	defer conn.Close()

	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatcher:
		}
	}()

	var writeMu sync.Mutex
	sendPacket := func(p proxy.Packet) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		w, err := conn.NextWriter(websocket.BinaryMessage)
		if err != nil {
			return err
		}
		if err := proxy.Encode(w, p); err != nil {
			_ = w.Close()
			return err
		}
		return w.Close()
	}

	var sessMu sync.Mutex
	sessions := map[string]net.Conn{}

	closeSession := func(sessionId string, conn net.Conn, sendClose bool) {
		sessMu.Lock()
		current, ok := sessions[sessionId]
		isCurrent := ok && (conn == nil || current == conn)
		if isCurrent {
			delete(sessions, sessionId)
		}
		sessMu.Unlock()

		if isCurrent && current != nil {
			_ = current.Close()
		} else if conn != nil {
			_ = conn.Close()
		}

		if isCurrent && sendClose {
			_ = sendPacket(proxy.Packet{Type: proxy.PacketClose, SessionId: sessionId})
		}
	}

	defer func() {
		sessMu.Lock()
		toClose := make([]net.Conn, 0, len(sessions))
		for _, local := range sessions {
			toClose = append(toClose, local)
		}
		sessions = map[string]net.Conn{}
		sessMu.Unlock()
		for _, local := range toClose {
			_ = local.Close()
		}
	}()

	for {
		_, r, err := conn.NextReader()
		if err != nil {
			return
		}
		p, err := proxy.Decode(r)
		if err != nil {
			return
		}

		switch p.Type {
		case proxy.PacketDialReq:
			target := string(p.Payload)
			_, portStr, splitErr := net.SplitHostPort(target)
			if splitErr != nil || !isAllowedPort(portStr) {
				_ = sendPacket(proxy.Packet{
					Type:      proxy.PacketDialResp,
					SessionId: p.SessionId,
					Payload:   []byte("dial target rejected: port not allowed"),
				})
				continue
			}

			localConn, dialErr := net.DialTimeout("tcp", target, dialTimeout)
			if dialErr != nil {
				_ = sendPacket(proxy.Packet{Type: proxy.PacketDialResp, SessionId: p.SessionId, Payload: []byte(dialErr.Error())})
				continue
			}

			sessMu.Lock()
			if old, ok := sessions[p.SessionId]; ok {
				_ = old.Close()
			}
			sessions[p.SessionId] = localConn
			sessMu.Unlock()

			if err := sendPacket(proxy.Packet{Type: proxy.PacketDialResp, SessionId: p.SessionId}); err != nil {
				closeSession(p.SessionId, localConn, false)
				continue
			}

			go pumpLocalToTunnel(p.SessionId, localConn, sendPacket, closeSession)

		case proxy.PacketData:
			sessMu.Lock()
			localConn, ok := sessions[p.SessionId]
			sessMu.Unlock()
			if !ok {
				continue
			}
			if _, err := localConn.Write(p.Payload); err != nil {
				closeSession(p.SessionId, localConn, true)
			}

		case proxy.PacketClose:
			closeSession(p.SessionId, nil, false)
		}
	}
}

// pumpLocalToTunnel relays bytes read from the local TCP target back to the
// backend as DATA Packets until the target connection errors/closes, at
// which point it notifies the backend with CLOSE (AD-7).
func pumpLocalToTunnel(sessionId string, localConn net.Conn, sendPacket func(proxy.Packet) error, closeSession func(string, net.Conn, bool)) {
	var sendClose bool
	defer func() {
		closeSession(sessionId, localConn, sendClose)
	}()

	buf := make([]byte, 32*1024)
	for {
		n, err := localConn.Read(buf)
		if n > 0 {
			payload := make([]byte, n)
			copy(payload, buf[:n])
			if sendErr := sendPacket(proxy.Packet{Type: proxy.PacketData, SessionId: sessionId, Payload: payload}); sendErr != nil {
				return
			}
		}
		if err != nil {
			if err != io.EOF && !errors.Is(err, net.ErrClosed) {
				slog.Error("local target read error", "sessionId", sessionId, "error", err)
			}
			sendClose = true
			return
		}
	}
}

func isAllowedPort(portStr string) bool {
	allowed := os.Getenv("TUNNEL_ALLOWED_PORTS")
	if allowed == "*" {
		return true
	}
	var allowedPorts []string
	if allowed == "" {
		// 6901/8443: Selkies desktop. logstream.DefaultPort: Story 9.2's batch VMI
		// stdout/stderr log leg (a separate port from VNC, per AD-2).
		allowedPorts = []string{"6901", "8443", strconv.Itoa(logstream.DefaultPort)}
	} else {
		allowedPorts = strings.Split(allowed, ",")
	}
	for _, p := range allowedPorts {
		if strings.TrimSpace(p) == portStr {
			return true
		}
	}
	return false
}
