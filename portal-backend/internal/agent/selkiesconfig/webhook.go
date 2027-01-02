package selkiesconfig

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"kube-vdi/backend/internal/agent/audit"
)

// DefaultAddr is the Selkies audit webhook receiver's loopback-only listen
// address. selkies.env points SELKIES_AUDIT_WEBHOOK_URL at it.
const DefaultAddr = "127.0.0.1:19001"

// maxAuditBodyBytes caps the webhook request body (64 KiB).
const maxAuditBodyBytes = 64 << 10

// webhookEvent is the metadata-only shape emitted by the Selkies webhook.
// It deliberately has no field carrying clipboard content or file bytes.
type webhookEvent struct {
	Event     string  `json:"event"`
	Ts        string  `json:"ts"`
	MimeType  string  `json:"mime_type"`
	SizeBytes int64   `json:"size_bytes"`
	Filename  string  `json:"filename"`
	DurationS float64 `json:"duration_s"`
}

// MapWebhookEvent maps one Selkies audit webhook JSON body to an
// audit.InVmEvent. Only clipboard.send/receive and recording.start/stop are
// mapped; file.*, print.*, session.*, screenshot, capture.* and malformed
// payloads are ignored (ok=false). No payload content is ever mapped.
func MapWebhookEvent(raw []byte, now time.Time) (audit.InVmEvent, bool) {
	var w webhookEvent
	if err := json.Unmarshal(raw, &w); err != nil || w.Event == "" {
		return audit.InVmEvent{}, false
	}
	ts := now
	if t, err := time.Parse(time.RFC3339Nano, w.Ts); err == nil {
		ts = t
	}
	switch w.Event {
	case "clipboard.send":
		return audit.InVmEvent{
			Type: audit.EventClipboard, Ts: ts, Direction: "out",
			Bytes: w.SizeBytes, MimeType: w.MimeType,
		}, true
	case "clipboard.receive":
		return audit.InVmEvent{
			Type: audit.EventClipboard, Ts: ts, Direction: "in",
			Bytes: w.SizeBytes, MimeType: w.MimeType,
		}, true
	case "recording.start":
		return audit.InVmEvent{
			Type: audit.EventRecording, Ts: ts, Action: "start",
			Filename: filepath.Base(w.Filename),
		}, true
	case "recording.stop":
		return audit.InVmEvent{
			Type: audit.EventRecording, Ts: ts, Action: "stop",
			Filename: filepath.Base(w.Filename), Bytes: w.SizeBytes, DurationS: w.DurationS,
		}, true
	default:
		return audit.InVmEvent{}, false
	}
}

// Receiver is the loopback HTTP receiver for Selkies audit webhooks. It
// verifies the per-request bearer token derived from the current master
// token in constant time and queues mapped events in Buffer for the
// heartbeat leg to drain.
type Receiver struct {
	Addr        string
	TokenSource func() string
	Buffer      *audit.Buffer
}

// Serve listens on the loopback address and serves until ctx is cancelled or
// the server fails. It refuses any non-loopback listen address.
func (r *Receiver) Serve(ctx context.Context) error {
	addr := r.Addr
	if addr == "" {
		addr = DefaultAddr
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("selkies webhook receiver: invalid addr %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("selkies webhook receiver: refusing non-loopback addr %q", addr)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           r.handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// handler serves POST /audit only. It always answers 204 for accepted or
// ignored events, 401 on bad/missing bearer or empty token, 400 on invalid
// JSON, 405 on non-POST, 413 on oversized bodies, and 404 elsewhere.
func (r *Receiver) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/audit" {
			http.NotFound(w, req)
			return
		}
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		token := ""
		if r.TokenSource != nil {
			token = r.TokenSource()
		}
		expected := "Bearer " + token
		given := req.Header.Get("Authorization")
		if token == "" || subtle.ConstantTimeCompare([]byte(given), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxAuditBodyBytes))
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if !json.Valid(body) {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if ev, ok := MapWebhookEvent(body, time.Now()); ok && r.Buffer != nil {
			r.Buffer.Add(ev)
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
