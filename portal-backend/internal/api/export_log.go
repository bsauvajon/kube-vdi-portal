package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"log"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// ExportEvent represents a SNDS §7 palier 3 renforcé journal d'export entry
// (issue #22). Distinct from AuditEvent (type audit) via type=export and
// enriched with volume, hash and destinataire for probative traceability of
// data egresses.
type ExportEvent struct {
	Timestamp    string       `json:"timestamp"`
	Type         string       `json:"type"`
	UserID       string       `json:"userId"`
	OperatorID   string       `json:"operatorId,omitempty"`
	SessionID    string       `json:"sessionId,omitempty"`
	Resource     string       `json:"resource"`
	VolumeOctets int64        `json:"volume_octets"`
	HashSHA256   string       `json:"hash_sha256"`
	Destinataire Destinataire `json:"destinataire"`
	Result       string       `json:"result"`
	IP           string       `json:"ip"`
}

// Destinataire captures the technical recipient of an export (the
// authenticated user + client IP + optional sessionId).
type Destinataire struct {
	UserID    string `json:"userId"`
	IP        string `json:"ip"`
	SessionID string `json:"sessionId,omitempty"`
}

// ExportWriter is an asynchronous, non-blocking writer for ExportEvents.
// Mirrors AuditWriter (audit_middleware.go) — buffered channel + dedicated
// goroutine, drop non-blocking when full, append-only file when configured.
type ExportWriter struct {
	ch      chan ExportEvent
	out     io.Writer
	file    *os.File
	wg      sync.WaitGroup
	mu      sync.Mutex
	closed  bool
	dropped atomic.Uint64
}

// NewExportWriter creates a writer emitting JSON Lines to out with the given
// buffer size. Call Close() to drain.
func NewExportWriter(out io.Writer, bufSize int) *ExportWriter {
	if bufSize <= 0 {
		bufSize = 1024
	}
	if out == nil {
		out = io.Discard
	}
	w := &ExportWriter{
		ch:  make(chan ExportEvent, bufSize),
		out: out,
	}
	w.wg.Add(1)
	go w.run()
	return w
}

// NewExportWriterFromEnv builds a writer from AUDIT_EXPORT_PATH (preferred) or
// AUDIT_EXPORT_TARGET (alias, as worded in issue #22), and
// AUDIT_EXPORT_BUFFER_SIZE (fallback AUDIT_BUFFER_SIZE, default 1024).
// Empty path => stdout (12-factor). Path "stdout" also => stdout.
func NewExportWriterFromEnv() *ExportWriter {
	path := os.Getenv("AUDIT_EXPORT_PATH")
	if path == "" {
		path = os.Getenv("AUDIT_EXPORT_TARGET")
	}
	bufSize := 1024
	if v := os.Getenv("AUDIT_EXPORT_BUFFER_SIZE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			bufSize = n
		}
	} else if v := os.Getenv("AUDIT_BUFFER_SIZE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			bufSize = n
		}
	}
	var out io.Writer = os.Stdout
	var file *os.File
	if path != "" && path != "stdout" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec // group-readable for Fluent Bit sidecar
		if err != nil {
			log.Printf("export: failed to open AUDIT_EXPORT_PATH %q: %v, falling back to stdout", path, err)
		} else {
			out = f
			file = f
		}
	}
	w := NewExportWriter(out, bufSize)
	w.file = file
	return w
}

func (w *ExportWriter) run() {
	defer w.wg.Done()
	for e := range w.ch {
		b, err := json.Marshal(e)
		if err != nil {
			log.Printf("export: marshal failed: %v", err)
			continue
		}
		if _, err := fmt.Fprintln(w.out, string(b)); err != nil {
			log.Printf("export: write failed: %v", err)
		}
	}
}

// Emit enqueues an event without blocking. Returns false if dropped.
// The mutex is held across check-and-send so a concurrent Close cannot
// close the channel in between (TOCTOU "send on closed channel" panic —
// same pattern as AuditWriter). The send is non-blocking, so the lock
// cannot stall request handlers.
func (w *ExportWriter) Emit(e ExportEvent) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		w.dropped.Add(1)
		return false
	}
	select {
	case w.ch <- e:
		return true
	default:
		w.dropped.Add(1)
		log.Printf("export: dropped event resource=%s result=%s (buffer full)", e.Resource, e.Result)
		return false
	}
}

// Close drains the channel and closes the backing file if any.
func (w *ExportWriter) Close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	close(w.ch)
	w.mu.Unlock()
	w.wg.Wait()
	if w.file != nil {
		_ = w.file.Close()
	}
}

// DroppedCount returns number of dropped events.
func (w *ExportWriter) DroppedCount() uint64 { return w.dropped.Load() }

// BufferSize returns channel capacity.
func (w *ExportWriter) BufferSize() int { return cap(w.ch) }

var (
	exportWriter   *ExportWriter
	exportWriterMu sync.Mutex
)

// GetExportWriter returns the process-wide export writer, lazily created.
func GetExportWriter() *ExportWriter {
	exportWriterMu.Lock()
	defer exportWriterMu.Unlock()
	if exportWriter == nil {
		exportWriter = NewExportWriterFromEnv()
	}
	return exportWriter
}

// SetExportWriter replaces the global writer (tests). Caller owns lifecycle of previous.
func SetExportWriter(w *ExportWriter) {
	exportWriterMu.Lock()
	defer exportWriterMu.Unlock()
	exportWriter = w
}

// CloseExportWriter drains and clears the global export writer.
func CloseExportWriter() {
	exportWriterMu.Lock()
	w := exportWriter
	exportWriter = nil
	exportWriterMu.Unlock()
	if w != nil {
		w.Close()
	}
}

// countingHashWriter wraps a gin.ResponseWriter (or any io.Writer) to count
// bytes and feed a hash in streaming fashion without buffering the whole file.
type countingHashWriter struct {
	dst    io.Writer
	hash   hash.Hash
	volume *int64
}

func newCountingHashWriter(dst io.Writer, h hash.Hash, volume *int64) *countingHashWriter {
	return &countingHashWriter{dst: dst, hash: h, volume: volume}
}

func (c *countingHashWriter) Write(p []byte) (int, error) {
	n, err := c.dst.Write(p)
	if n > 0 {
		if c.hash != nil {
			_, _ = c.hash.Write(p[:n])
		}
		if c.volume != nil {
			*c.volume += int64(n)
		}
	}
	return n, err
}

// exportRequestIDs extracts the (ip, sessionId) pair once per request so the
// top-level ExportEvent fields and the nested Destinataire can never diverge
// (review PR #26: the duplicated extraction let SessionID fall back to
// c.Param("id") while Destinataire.SessionID stayed empty). Precedence:
// sessionId/sid context values (auth middleware) > X-Session-Id header >
// :id param (transfer id for visual-token downloads; cleared again for
// operator :namespace/:name routes to avoid misusing the transfer id).
func exportRequestIDs(c *gin.Context) (ip, sessionID string) {
	ip = c.ClientIP()
	if ip == "" {
		ip = "127.0.0.1"
	}
	sessionID = c.GetString("sessionId")
	if sessionID == "" {
		sessionID = c.GetString("sid")
	}
	if sessionID == "" {
		sessionID = c.GetHeader("X-Session-Id")
	}
	// For visual-token downloads the Gin param :id is the transfer id, which
	// is also the session-like identifier per audit logic.
	if sessionID == "" {
		sessionID = c.Param("id")
		// For operator routes :namespace/:name, don't misuse id
		if c.Param("namespace") != "" {
			sessionID = ""
		}
	}
	return ip, sessionID
}

// exportDestinataire builds a Destinataire from the Gin context and resolved userId.
func exportDestinataire(c *gin.Context, userID string) Destinataire {
	ip, sessionID := exportRequestIDs(c)
	return Destinataire{UserID: userID, IP: ip, SessionID: sessionID}
}

// emitExport is a convenience to build and emit an ExportEvent from a handler.
// It extracts IP/sessionId once via exportRequestIDs and timestamps in UTC RFC3339Nano.
func emitExport(c *gin.Context, userID, resource string, volume int64, hashHex, result, operatorID string) {
	if userID == "" {
		userID = "anonymous"
	}
	ip, sessionID := exportRequestIDs(c)
	ev := ExportEvent{
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
		Type:         "export",
		UserID:       userID,
		OperatorID:   operatorID,
		SessionID:    sessionID,
		Resource:     resource,
		VolumeOctets: volume,
		HashSHA256:   hashHex,
		Destinataire: Destinataire{UserID: userID, IP: ip, SessionID: sessionID},
		Result:       result,
		IP:           ip,
	}
	GetExportWriter().Emit(ev)
}

// hashHex returns hex(sha256) of hash.Sum(nil), or "" if hash is nil.
func hashHex(h hash.Hash) string {
	if h == nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sha256Hash creates a new SHA-256 hash (convenience).
func sha256Hash() hash.Hash { return sha256.New() }
