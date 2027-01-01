package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// AuditEvent represents a structured SNDS §7 audit log entry (palier 3).
// The JSON schema is documented in docs/audit.md and mirrors the issue
// requirement: JSON Lines on stdout (or AUDIT_LOG_PATH) with a template-based
// action and no sensitive payload.
type AuditEvent struct {
	Timestamp string `json:"timestamp"`
	UserID    string `json:"userId"`
	SessionID string `json:"sessionId,omitempty"`
	Action    string `json:"action"`
	Resource  string `json:"resource,omitempty"`
	Result    string `json:"result"`
	IP        string `json:"ip"`
	Category  string `json:"category"`
	Type      string `json:"type"`
	// Detail carries metadata-only context for events that are not tied to a
	// Gin route template (recording.upload / recording.purge): filename, size,
	// sha256, ageDays. Never file or video content.
	Detail string `json:"detail,omitempty"`
}

// AuditWriter is an asynchronous, non-blocking writer for AuditEvents.
// Events are buffered in a channel and flushed by a dedicated goroutine to
// keep the HTTP hot-path (including VNC WS hijack) free of I/O latency.
// When the buffer is full the event is dropped and a counter is incremented.
type AuditWriter struct {
	ch      chan AuditEvent
	out     io.Writer
	file    *os.File
	wg      sync.WaitGroup
	mu      sync.Mutex
	closed  bool
	dropped atomic.Uint64
}

// NewAuditWriter creates a writer that emits JSON Lines to out with the given
// buffer size. The caller must call Start() to launch the flushing goroutine
// and Close() to drain and release resources.
func NewAuditWriter(out io.Writer, bufSize int) *AuditWriter {
	if bufSize <= 0 {
		bufSize = 1024
	}
	if out == nil {
		out = io.Discard
	}
	w := &AuditWriter{
		ch:  make(chan AuditEvent, bufSize),
		out: out,
	}
	w.wg.Add(1)
	go w.run()
	return w
}

// NewAuditWriterFromEnv builds a writer from environment variables:
// AUDIT_LOG_PATH (optional file, defaults to stdout) and
// AUDIT_BUFFER_SIZE (default 1024).
func NewAuditWriterFromEnv() *AuditWriter {
	path := os.Getenv("AUDIT_LOG_PATH")
	bufSize := 1024
	if v := os.Getenv("AUDIT_BUFFER_SIZE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			bufSize = n
		}
	}
	var out io.Writer = os.Stdout
	var file *os.File
	if path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec // 0640 group-readable for Fluent Bit sidecar, append-only
		if err != nil {
			log.Printf("audit: failed to open AUDIT_LOG_PATH %q: %v, falling back to stdout", path, err)
		} else {
			out = f
			file = f
		}
	}
	w := NewAuditWriter(out, bufSize)
	w.file = file
	return w
}

func (w *AuditWriter) run() {
	defer w.wg.Done()
	for e := range w.ch {
		b, err := json.Marshal(e)
		if err != nil {
			log.Printf("audit: marshal failed: %v", err)
			continue
		}
		// fmt.Fprintln is safe for concurrent writers only if out is
		// itself safe (os.Stdout / *os.File are). Tests use bytes.Buffer
		// single-threaded, so no extra locking is needed.
		if _, err := fmt.Fprintln(w.out, string(b)); err != nil {
			log.Printf("audit: write failed: %v", err)
		}
	}
}

// Emit enqueues an event without blocking the caller. It returns false when
// the buffer is full and the event was dropped. The mutex is held for the
// whole check-and-send so that a concurrent Close cannot close the channel
// between the two (TOCTOU "send on closed channel" panic). The send itself
// is non-blocking (select/default), so holding the lock cannot stall the
// HTTP hot path — Close just waits for in-flight Emits to finish.
func (w *AuditWriter) Emit(e AuditEvent) bool {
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
		log.Printf("audit: dropped event action=%s category=%s (buffer full)", e.Action, e.Category)
		return false
	}
}

// Close drains the channel, waits for the writer goroutine and closes the
// backing file if one was opened via AUDIT_LOG_PATH. It is safe to call
// multiple times.
func (w *AuditWriter) Close() {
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

// DroppedCount returns the number of events dropped due to a full buffer.
func (w *AuditWriter) DroppedCount() uint64 {
	return w.dropped.Load()
}

// BufferSize returns the capacity of the internal channel.
func (w *AuditWriter) BufferSize() int {
	return cap(w.ch)
}

// Global writer singleton — snapshotted in SetupRouter like operatorCfg.
var (
	auditWriter   *AuditWriter
	auditWriterMu sync.Mutex
)

// GetAuditWriter returns the process-wide writer, creating it lazily from
// the environment on first call.
func GetAuditWriter() *AuditWriter {
	auditWriterMu.Lock()
	defer auditWriterMu.Unlock()
	if auditWriter == nil {
		auditWriter = NewAuditWriterFromEnv()
	}
	return auditWriter
}

// SetAuditWriter replaces the global writer (used by tests). The previous
// writer is NOT closed — the caller owns its lifecycle.
func SetAuditWriter(w *AuditWriter) {
	auditWriterMu.Lock()
	defer auditWriterMu.Unlock()
	auditWriter = w
}

// CloseAuditWriter drains and clears the global writer.
func CloseAuditWriter() {
	auditWriterMu.Lock()
	w := auditWriter
	auditWriter = nil
	auditWriterMu.Unlock()
	if w != nil {
		w.Close()
	}
}

// auditRouteCategory maps METHOD + FullPath() → SNDS category A/B/C/D.
// Keys use the Gin route template (never the raw path) to avoid cardinality
// explosion and ID leakage. Only routes in this allowlist emit an audit event;
// every other route (including GET config, whoami, health, metrics, heartbeats)
// is silently skipped.
var auditRouteCategory = map[string]string{
	// A — Accès aux données
	"GET /api/v1/vdi-sessions/:id/vnc":          "A",
	"GET /api/v1/vdi-sessions/:id/vnc/*any":     "A",
	"GET /api/v1/transfers/:id/download":        "A",
	"POST /api/v1/transfers/:id/download-token": "A",
	"GET /api/v1/custom-images/:id/logs":        "A",
	"GET /api/v1/batch-jobs/:id/logs":           "A",
	"POST /api/v1/batch-jobs":                   "A",

	// B — Actions ressources
	"POST /api/v1/vdi-sessions":             "B",
	"DELETE /api/v1/vdi-sessions/:id":       "B",
	"POST /api/v1/vdi-sessions/:id/start":   "B",
	"POST /api/v1/vdi-sessions/:id/stop":    "B",
	"POST /api/v1/vdi-sessions/:id/restart": "B",
	"POST /api/v1/vdi-sessions/:id/tier":    "B",
	"POST /api/v1/custom-images":            "B",
	"DELETE /api/v1/custom-images/:id":      "B",
	"POST /api/v1/user-secrets":             "B",
	"DELETE /api/v1/user-secrets/:name":     "B",
	"DELETE /api/v1/batch-jobs/:id":         "B",
	"POST /api/v1/files/upload":             "B",

	// C — Credentials / tokens
	"POST /api/v1/vdi-sessions/:id/vnc-token":   "C",
	"POST /api/v1/vdi-sessions/:id/git-token":   "C",
	"GET /api/v1/vdi-sessions/:id/git-token":    "C",
	"DELETE /api/v1/vdi-sessions/:id/git-token": "C",
	"POST /api/v1/vdi-sessions/:id/port-token":  "C",
	"POST /api/v1/custom-images/:id/log-token":  "C",
	"POST /api/v1/batch-jobs/:id/log-token":     "C",

	// D — Opérateur / exports
	"POST /api/v1/operator/transfer-cases/:namespace/:name/approve": "D",
	"POST /api/v1/operator/transfer-cases/:namespace/:name/reject":  "D",
	"POST /api/v1/operator/size-profiles":                           "D",
	"PUT /api/v1/operator/size-profiles/:name":                      "D",
	"DELETE /api/v1/operator/size-profiles/:name":                   "D",
	"PUT /api/v1/operator/gpo":                                      "D",
}

// auditAuthorizationFailureRoutes lists the route templates that are OUTSIDE
// the audit perimeter on success (their handlers emit their own dedicated
// events) but whose AUTHORIZATION FAILURES must still be traced — spec §7:
// "les échecs d'autorisation sur les routes opérateur restent couverts par
// l'audit existant des routes sensibles".
//
// The recordings routes are the case that made this table necessary: they are
// deliberately absent from auditRouteCategory (recording.view /
// recording.download / recording.upload are emitted by the handlers, with the
// object key and the operator identity), yet a 403 from
// OperatorAuthMiddleware used to leave NO trace at all, so a non-operator
// probing them was invisible in the JSONL stream.
var auditAuthorizationFailureRoutes = map[string]string{
	"GET /api/v1/operator/recordings":     "D",
	"GET /api/v1/operator/recordings/*id": "D",
}

// getAuditAuthorizationFailureCategory returns the SNDS category to use when a
// request to one of the auditAuthorizationFailureRoutes routes ends in an
// authorization failure, or "" when the route is not concerned.
func getAuditAuthorizationFailureCategory(method, fullPath string) string {
	if fullPath == "" {
		return ""
	}
	return auditAuthorizationFailureRoutes[method+" "+fullPath]
}

// isAuthorizationFailure reports whether an HTTP status is an authorization
// refusal (401 unauthenticated / 403 forbidden).
func isAuthorizationFailure(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// getAuditCategory returns the SNDS category for a request, or "" when the
// route is outside the audit perimeter (no event should be emitted).
func getAuditCategory(method, fullPath string) string {
	if fullPath == "" {
		return ""
	}
	return auditRouteCategory[method+" "+fullPath]
}

// auditResource extracts the resource identifier from Gin params for the audit
// event. It never reads query string, headers or body, so no token or secret
// can leak via this field.
func auditResource(c *gin.Context) string {
	if ns := c.Param("namespace"); ns != "" {
		if name := c.Param("name"); name != "" {
			return ns + "/" + name
		}
		return ns
	}
	if id := c.Param("id"); id != "" {
		return id
	}
	if name := c.Param("name"); name != "" {
		return name
	}
	return ""
}

// auditSessionID extracts a session-like identifier when the route carries
// an :id param that conceptually refers to a VdiSession/transfer/image/job.
// For operator routes with :namespace/:name the sessionId is left empty
// (resource already carries the composite key).
func auditSessionID(c *gin.Context) string {
	if ns := c.Param("namespace"); ns != "" {
		return ""
	}
	return c.Param("id")
}

// auditOpenEmitRoutes lists the audited route templates whose handler
// hijacks or streams the connection (VNC WebSocket upgrade, SSE log streams,
// file download stream). For these, the post-Next() event only fires when the
// connection closes: a long session — or a pod killed mid-session — would
// leave no trace of the access. The middleware therefore emits a second,
// opening event (result "started") BEFORE c.Next() for these routes, so the
// access is traced even if the closing event never comes. The pair shares
// action/sessionId/resource/ip and is correlated downstream by (action,
// sessionId, ip) with result "started" → "<status>".
// Caveat: the opening event is emitted before the downstream OIDC middleware
// runs, so userId may still be "anonymous" there even for authenticated
// routes — the closing event carries the resolved userId.
var auditOpenEmitRoutes = map[string]bool{
	"GET /api/v1/vdi-sessions/:id/vnc":      true,
	"GET /api/v1/vdi-sessions/:id/vnc/*any": true,
	"GET /api/v1/transfers/:id/download":    true,
	"GET /api/v1/custom-images/:id/logs":    true,
	"GET /api/v1/batch-jobs/:id/logs":       true,
}

// buildAuditEvent snapshots the request context into an AuditEvent with the
// given result. userId falls back to "anonymous" when no auth context exists
// (public routes, or the pre-Next opening event before OIDC runs).
func buildAuditEvent(c *gin.Context, fullPath, category, result string) AuditEvent {
	userID := c.GetString("userId")
	if userID == "" {
		userID = "anonymous"
	}
	ip := c.ClientIP()
	if ip == "" {
		ip = "127.0.0.1"
	}
	return AuditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		UserID:    userID,
		SessionID: auditSessionID(c),
		Action:    c.Request.Method + " " + fullPath,
		Resource:  auditResource(c),
		Result:    result,
		IP:        ip,
		Category:  category,
		Type:      "audit",
	}
}

// auditMiddleware returns a Gin middleware that emits a structured AuditEvent
// for every request whose METHOD + FullPath() is in the audit perimeter.
// It runs post-Next() so that the measured HTTP status and the authenticated
// userId (set by OIDCAuthMiddleware downstream) are visible. Recovery is
// mounted after this middleware, so it has already recovered any handler panic
// and set the 500 status before c.Next() returns — this inline post-Next
// block runs even after a panic, mirroring the guarantee metricsMiddleware
// gets via defer but through Recovery's position in the chain.
// For hijacked/streaming routes (auditOpenEmitRoutes) an opening event with
// result "started" is also emitted pre-Next (see above).
func auditMiddleware(writer *AuditWriter) gin.HandlerFunc {
	if writer == nil {
		// Fail-open for misconfiguration: no writer means no audit, but the
		// request still proceeds. The missing audit is visible as silence in
		// the log stream, not as a 500.
		return func(c *gin.Context) { c.Next() }
	}
	return func(c *gin.Context) {
		fullPath := c.FullPath()
		if fullPath == "" {
			c.Next()
			return
		}
		// Self-scrape and health exclusions are implicit: they are not in
		// the allowlist, so they return "" and are skipped.
		category := getAuditCategory(c.Request.Method, fullPath)
		if category == "" {
			// Routes outside the perimeter whose authorization failures must
			// still be traced (spec §7): the event is emitted ONLY when the
			// request ends in 401/403, so a successful listing stays silent
			// and the handler-level recording.* events remain the audited
			// surface.
			if failureCategory := getAuditAuthorizationFailureCategory(c.Request.Method, fullPath); failureCategory != "" {
				c.Next()
				if status := c.Writer.Status(); isAuthorizationFailure(status) {
					writer.Emit(buildAuditEvent(c, fullPath, failureCategory, strconv.Itoa(status)))
				}
				return
			}
			c.Next()
			return
		}

		if auditOpenEmitRoutes[c.Request.Method+" "+fullPath] {
			writer.Emit(buildAuditEvent(c, fullPath, category, "started"))
		}

		c.Next()

		writer.Emit(buildAuditEvent(c, fullPath, category, strconv.Itoa(c.Writer.Status())))
	}
}
