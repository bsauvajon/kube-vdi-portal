package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a thread-safe bytes.Buffer for use with the async AuditWriter.
// bytes.Buffer is not safe for concurrent Write (writer goroutine) + String
// (test goroutine) — that trips go test -race. This wrapper serialises both.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *syncBuffer) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Reset()
}

func readAuditEvents(t *testing.T, buf *syncBuffer) []AuditEvent {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var events []AuditEvent
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e AuditEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("failed to unmarshal audit line %q: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

func waitForEvents(t *testing.T, buf *syncBuffer, want int) []AuditEvent {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if evs := readAuditEvents(t, buf); len(evs) >= want {
			return evs
		}
		time.Sleep(10 * time.Millisecond)
	}
	return readAuditEvents(t, buf)
}

func setupAuditTest(t *testing.T, bufSize int) (*syncBuffer, *AuditWriter) {
	t.Helper()
	buf := &syncBuffer{}
	w := NewAuditWriter(buf, bufSize)
	t.Cleanup(func() { w.Close() })
	SetAuditWriter(w)
	t.Cleanup(func() { SetAuditWriter(nil) })
	return buf, w
}

func TestAuditMiddleware_EmitsOnCategoryB_CreateSession(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	body := `{"name":"audit-b-test","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d: %q", len(events), buf.String())
	}
	e := events[0]
	if e.Category != "B" {
		t.Errorf("expected category B, got %q", e.Category)
	}
	if e.Action != "POST /api/v1/vdi-sessions" {
		t.Errorf("expected action POST /api/v1/vdi-sessions, got %q", e.Action)
	}
	if e.UserID != "alice" {
		t.Errorf("expected userId alice, got %q", e.UserID)
	}
	if e.Type != "audit" {
		t.Errorf("expected type audit, got %q", e.Type)
	}
	if e.Result == "" {
		t.Error("expected non-empty result")
	}
	if e.IP == "" {
		t.Error("expected non-empty ip")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Timestamp); err != nil {
		t.Errorf("timestamp %q is not RFC3339Nano: %v", e.Timestamp, err)
	}
	if e.Resource != "" {
		t.Errorf("expected empty resource for POST /vdi-sessions, got %q", e.Resource)
	}
}

func TestAuditMiddleware_EmitsOnCategoryC_VncToken(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	body := `{"name":"audit-c-test","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	reqCreate, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	reqCreate.Header.Set("Content-Type", "application/json")
	reqCreate.Header.Set("X-User-Id", "alice")
	r.ServeHTTP(httptest.NewRecorder(), reqCreate)
	_ = waitForEvents(t, buf, 1)
	buf.Reset()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/audit-c-test/vnc-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event for vnc-token, got %d: %q", len(events), buf.String())
	}
	e := events[0]
	if e.Category != "C" {
		t.Errorf("expected category C, got %q", e.Category)
	}
	if e.Action != "POST /api/v1/vdi-sessions/:id/vnc-token" {
		t.Errorf("expected action POST /api/v1/vdi-sessions/:id/vnc-token, got %q", e.Action)
	}
	if e.Resource != "audit-c-test" {
		t.Errorf("expected resource audit-c-test, got %q", e.Resource)
	}
	if e.SessionID != "audit-c-test" {
		t.Errorf("expected sessionId audit-c-test, got %q", e.SessionID)
	}
	if e.UserID != "alice" {
		t.Errorf("expected userId alice, got %q", e.UserID)
	}
}

func TestAuditMiddleware_EmitsOnCategoryD_OperatorApprove(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OPERATOR_SUBJECTS", "alice")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/operator/transfer-cases/ns1/case1/approve", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event for operator approve, got %d: body=%q", len(events), buf.String())
	}
	e := events[0]
	if e.Category != "D" {
		t.Errorf("expected category D, got %q", e.Category)
	}
	if e.Action != "POST /api/v1/operator/transfer-cases/:namespace/:name/approve" {
		t.Errorf("unexpected action %q", e.Action)
	}
	if e.Resource != "ns1/case1" {
		t.Errorf("expected resource ns1/case1, got %q", e.Resource)
	}
	if e.SessionID != "" {
		t.Errorf("expected empty sessionId for operator route, got %q", e.SessionID)
	}
}

func TestAuditMiddleware_EmitsOnCategoryA_Vnc(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	body := `{"name":"audit-a-vnc","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	reqCreate, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	reqCreate.Header.Set("Content-Type", "application/json")
	reqCreate.Header.Set("X-User-Id", "alice")
	r.ServeHTTP(httptest.NewRecorder(), reqCreate)
	_ = waitForEvents(t, buf, 1)
	buf.Reset()

	req, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/audit-a-vnc/vnc", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	// Hijacked/streaming routes emit an opening event ("started") pre-Next
	// plus the closing event post-Next, so a long VNC session is traced even
	// if the connection never closes cleanly.
	events := waitForEvents(t, buf, 2)
	if len(events) != 2 {
		t.Fatalf("expected 2 audit events for VNC (open + close), got %d: %q", len(events), buf.String())
	}
	if events[0].Category != "A" {
		t.Errorf("expected category A, got %q", events[0].Category)
	}
	if events[0].Action != "GET /api/v1/vdi-sessions/:id/vnc" {
		t.Errorf("unexpected action %q", events[0].Action)
	}
	if events[0].Result != "started" {
		t.Errorf("expected opening event result started, got %q", events[0].Result)
	}
	if events[1].Result == "started" || events[1].Result == "" {
		t.Errorf("expected closing event with HTTP status, got %q", events[1].Result)
	}
	if events[0].SessionID != "audit-a-vnc" || events[1].SessionID != "audit-a-vnc" {
		t.Errorf("open/close events must share sessionId, got %q / %q", events[0].SessionID, events[1].SessionID)
	}
}

func TestAuditMiddleware_DoesNotEmitOnHorsPerimetre(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	cases := []struct {
		method string
		path   string
		header map[string]string
	}{
		{"GET", "/api/v1/whoami", map[string]string{"Authorization": "Bearer mock-token-alice"}},
		{"GET", "/api/v1/vdi-profiles", map[string]string{"Authorization": "Bearer mock-token-alice"}},
		{"GET", "/api/v1/health", nil},
		{"GET", "/metrics", nil},
		{"GET", "/api/v1/vdi-sessions", map[string]string{"Authorization": "Bearer mock-token-alice"}},
		{"GET", "/api/v1/operator/gpo", map[string]string{"Authorization": "Bearer mock-token-alice"}},
	}
	for _, tc := range cases {
		buf.Reset()
		req, _ := http.NewRequest(tc.method, tc.path, nil)
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		if strings.HasPrefix(tc.path, "/api/v1/operator") {
			t.Setenv("OPERATOR_SUBJECTS", "alice")
			r = SetupRouter()
			req.Header.Set("Authorization", "Bearer mock-token-alice")
		}
		r.ServeHTTP(httptest.NewRecorder(), req)
		time.Sleep(30 * time.Millisecond)
		events := readAuditEvents(t, buf)
		if len(events) != 0 {
			t.Errorf("expected 0 events for %s %s, got %d: %q", tc.method, tc.path, len(events), buf.String())
		}
	}
}

func TestAuditMiddleware_UserIdAnonymousWhenNoOIDC(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/transfers/case-42/download", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	// Streaming download emits open ("started") + close events, both anonymous
	// on this public route.
	events := waitForEvents(t, buf, 2)
	if len(events) != 2 {
		t.Fatalf("expected 2 events for public download (open + close), got %d: %q", len(events), buf.String())
	}
	if events[0].UserID != "anonymous" {
		t.Errorf("expected userId anonymous for public route, got %q", events[0].UserID)
	}
	if events[0].Category != "A" {
		t.Errorf("expected category A, got %q", events[0].Category)
	}
	if events[0].Result != "started" {
		t.Errorf("expected opening event result started, got %q", events[0].Result)
	}
}

func TestAuditMiddleware_UsesFullPathNotRawPath(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	body := `{"name":"evil-id-123","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	reqCreate, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	reqCreate.Header.Set("Content-Type", "application/json")
	reqCreate.Header.Set("X-User-Id", "alice")
	r.ServeHTTP(httptest.NewRecorder(), reqCreate)
	_ = waitForEvents(t, buf, 1)
	buf.Reset()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/evil-id-123/start", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	r.ServeHTTP(httptest.NewRecorder(), req)
	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	e := events[0]
	if e.Action != "POST /api/v1/vdi-sessions/:id/start" {
		t.Errorf("expected templated action, got %q", e.Action)
	}
	if strings.Contains(e.Action, "evil-id-123") {
		t.Errorf("action must not contain raw id, got %q", e.Action)
	}
	if e.Resource != "evil-id-123" {
		t.Errorf("expected resource evil-id-123, got %q", e.Resource)
	}
}

func TestAuditMiddleware_NoSensitiveDataLeak(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	body := `{"name":"leak-test","profileName":"golang-dev-standard","resourceTier":"Standard","password":"supersecret123"}`
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions?token=should-not-appear", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	req.Header.Set("X-User-Id", "alice")
	r.ServeHTTP(httptest.NewRecorder(), req)
	events := waitForEvents(t, buf, 1)

	raw := buf.String()
	for _, leak := range []string{"supersecret123", "should-not-appear", "mock-token-alice"} {
		if strings.Contains(raw, leak) {
			t.Errorf("audit log leaked sensitive value %q in %q", leak, raw)
		}
	}
	if len(events) == 0 {
		t.Fatal("expected at least 1 event")
	}
	b, _ := json.Marshal(events[0])
	if strings.Contains(string(b), "supersecret") || strings.Contains(string(b), "should-not-appear") {
		t.Errorf("event JSON contains sensitive data: %s", string(b))
	}
}

func TestAuditMiddleware_TimestampIsUTC(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	body := `{"name":"ts-test","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alice")
	r.ServeHTTP(httptest.NewRecorder(), req)
	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ts := events[0].Timestamp
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t.Fatalf("timestamp %q parse failed: %v", ts, err)
	}
	if parsed.Location() != time.UTC {
		t.Errorf("expected UTC, got %v", parsed.Location())
	}
	if !strings.HasSuffix(ts, "Z") {
		t.Errorf("expected timestamp to end with Z, got %q", ts)
	}
}

func TestAuditMiddleware_ResourceForOperatorNamespaceName(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OPERATOR_SUBJECTS", "alice")
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/operator/transfer-cases/ns1/case1/reject", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	r.ServeHTTP(httptest.NewRecorder(), req)
	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d: %q", len(events), buf.String())
	}
	if events[0].Resource != "ns1/case1" {
		t.Errorf("expected resource ns1/case1, got %q", events[0].Resource)
	}
}

func TestAuditMiddleware_ResultIsHTTPStatus(t *testing.T) {
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/notfound/start", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing session, got %d", w.Code)
	}
	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Result != "404" {
		t.Errorf("expected result 404, got %q", events[0].Result)
	}
}

func TestAuditWriter_FileOutput(t *testing.T) {
	f, err := os.CreateTemp("", "audit-test-*.jsonl")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	path := f.Name()
	_ = f.Close()
	defer os.Remove(path)

	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	bufW := NewAuditWriter(file, 16)
	bufW.file = file

	ev := AuditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		UserID:    "alice",
		Action:    "POST /api/v1/vdi-sessions",
		Result:    "201",
		IP:        "127.0.0.1",
		Category:  "B",
		Type:      "audit",
	}
	if !bufW.Emit(ev) {
		t.Fatal("emit failed")
	}
	bufW.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if !strings.Contains(string(data), `"userId":"alice"`) {
		t.Errorf("expected file to contain alice, got %q", string(data))
	}
	if !strings.Contains(string(data), `"type":"audit"`) {
		t.Errorf("expected type audit, got %q", string(data))
	}
}

func TestAuditWriter_DropOnFullBuffer(t *testing.T) {
	buf := &syncBuffer{}
	w := NewAuditWriter(buf, 1)
	ch := make(chan AuditEvent, 1)
	ch <- AuditEvent{Action: "fill"}
	tmp := &AuditWriter{ch: ch, out: buf}
	if tmp.Emit(AuditEvent{Action: "overflow"}) {
		t.Error("expected emit to drop when buffer full")
	}
	if tmp.DroppedCount() != 1 {
		t.Errorf("expected dropped 1, got %d", tmp.DroppedCount())
	}
	w.Close()
}

func TestGetAuditCategory(t *testing.T) {
	tests := []struct {
		method   string
		path     string
		expected string
	}{
		{"POST", "/api/v1/vdi-sessions", "B"},
		{"GET", "/api/v1/whoami", ""},
		{"GET", "/api/v1/health", ""},
		{"GET", "/metrics", ""},
		{"PUT", "/api/v1/operator/gpo", "D"},
		{"GET", "/api/v1/operator/gpo", ""},
		{"POST", "/api/v1/vdi-sessions/:id/vnc-token", "C"},
		{"GET", "/api/v1/transfers/:id/download", "A"},
		{"POST", "/api/v1/batch-jobs", "A"},
		{"POST", "/api/v1/files/upload", "B"},
		{"GET", "/api/v1/batch-jobs", ""},
		{"GET", "/api/v1/custom-images", ""},
		{"", "", ""},
	}
	for _, tc := range tests {
		if got := getAuditCategory(tc.method, tc.path); got != tc.expected {
			t.Errorf("getAuditCategory(%q,%q)=%q want %q", tc.method, tc.path, got, tc.expected)
		}
	}
}

func TestAuditRouteCategory_Completeness(t *testing.T) {
	if got, want := len(auditRouteCategory), 32; got != want {
		t.Fatalf("auditRouteCategory len = %d, want %d", got, want)
	}
	mustHave := []string{
		"GET /api/v1/vdi-sessions/:id/vnc",
		"GET /api/v1/vdi-sessions/:id/vnc/*any",
		"GET /api/v1/transfers/:id/download",
		"POST /api/v1/transfers/:id/download-token",
		"GET /api/v1/custom-images/:id/logs",
		"GET /api/v1/batch-jobs/:id/logs",
		"POST /api/v1/batch-jobs",
		"POST /api/v1/vdi-sessions",
		"DELETE /api/v1/vdi-sessions/:id",
		"POST /api/v1/vdi-sessions/:id/start",
		"POST /api/v1/vdi-sessions/:id/stop",
		"POST /api/v1/vdi-sessions/:id/restart",
		"POST /api/v1/vdi-sessions/:id/tier",
		"POST /api/v1/custom-images",
		"DELETE /api/v1/custom-images/:id",
		"POST /api/v1/user-secrets",
		"DELETE /api/v1/user-secrets/:name",
		"DELETE /api/v1/batch-jobs/:id",
		"POST /api/v1/files/upload",
		"POST /api/v1/vdi-sessions/:id/vnc-token",
		"POST /api/v1/vdi-sessions/:id/git-token",
		"GET /api/v1/vdi-sessions/:id/git-token",
		"DELETE /api/v1/vdi-sessions/:id/git-token",
		"POST /api/v1/vdi-sessions/:id/port-token",
		"POST /api/v1/custom-images/:id/log-token",
		"POST /api/v1/batch-jobs/:id/log-token",
		"POST /api/v1/operator/transfer-cases/:namespace/:name/approve",
		"POST /api/v1/operator/transfer-cases/:namespace/:name/reject",
		"POST /api/v1/operator/size-profiles",
		"PUT /api/v1/operator/size-profiles/:name",
		"DELETE /api/v1/operator/size-profiles/:name",
		"PUT /api/v1/operator/gpo",
	}
	for _, k := range mustHave {
		if _, ok := auditRouteCategory[k]; !ok {
			t.Errorf("missing audit route %q", k)
		}
	}
	mustNotHave := []string{"GET /api/v1/whoami", "GET /api/v1/health", "GET /metrics", "GET /api/v1/vdi-sessions", "GET /api/v1/batch-jobs"}
	for _, k := range mustNotHave {
		if _, ok := auditRouteCategory[k]; ok {
			t.Errorf("route %q must NOT be in audit perimeter", k)
		}
	}
}

func TestAuditWriter_EmitCloseConcurrentNoPanic(t *testing.T) {
	// Regression test for the Emit/Close TOCTOU (review PR #25): with the
	// check-then-send split across an unlocked window, a concurrent Close
	// could close the channel mid-send ("send on closed channel" panic).
	// Emit now holds the mutex across check AND send, so this must never
	// panic. Run with -race and -count>1 for confidence.
	for i := 0; i < 30; i++ {
		w := NewAuditWriter(&syncBuffer{}, 8)
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 50; k++ {
					w.Emit(AuditEvent{Action: "POST /api/v1/vdi-sessions", Category: "B", Type: "audit"})
				}
			}()
		}
		go w.Close()
		wg.Wait()
		w.Close() // idempotent — must not panic either
	}
}

func TestAuditMiddleware_ClientIPSpoofSafeByDefault(t *testing.T) {
	// SNDS imputability (review PR #25): with TRUSTED_PROXIES unset, Gin must
	// trust NO proxy, so a forged X-Forwarded-For is ignored and the logged
	// ip is the connecting peer (RemoteAddr), never the spoofed value.
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("TRUSTED_PROXIES", "")
	r := SetupRouter()

	body := `{"name":"spoof-test","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alice")
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.RemoteAddr = "198.51.100.7:1234"
	r.ServeHTTP(httptest.NewRecorder(), req)

	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d: %q", len(events), buf.String())
	}
	if events[0].IP == "203.0.113.99" {
		t.Errorf("spoofed X-Forwarded-For was trusted — ip must not be forgeable by the client")
	}
	if events[0].IP != "198.51.100.7" {
		t.Errorf("expected ip = RemoteAddr peer 198.51.100.7, got %q", events[0].IP)
	}
}

func TestAuditMiddleware_TrustedProxiesHonoredWhenConfigured(t *testing.T) {
	// Deployments behind a known LB set TRUSTED_PROXIES so the real client IP
	// from X-Forwarded-For is logged instead of the LB address.
	ClearMockStore()
	buf, _ := setupAuditTest(t, 64)
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("TRUSTED_PROXIES", "198.51.100.7")
	r := SetupRouter()

	body := `{"name":"proxy-test","profileName":"golang-dev-standard","resourceTier":"Standard"}`
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alice")
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.RemoteAddr = "198.51.100.7:1234"
	r.ServeHTTP(httptest.NewRecorder(), req)

	events := waitForEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d: %q", len(events), buf.String())
	}
	if events[0].IP != "203.0.113.99" {
		t.Errorf("expected trusted-proxy client ip 203.0.113.99, got %q", events[0].IP)
	}
}
