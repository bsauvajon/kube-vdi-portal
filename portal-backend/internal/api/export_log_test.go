package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// syncBuffer reused from audit_middleware_test.go — thread-safe for race detector.
func readExportEvents(t *testing.T, buf *syncBuffer) []ExportEvent {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var events []ExportEvent
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e ExportEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("failed to unmarshal export line %q: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

func waitForExportEvents(t *testing.T, buf *syncBuffer, want int) []ExportEvent {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if evs := readExportEvents(t, buf); len(evs) >= want {
			return evs
		}
		time.Sleep(10 * time.Millisecond)
	}
	return readExportEvents(t, buf)
}

func setupExportTest(t *testing.T, bufSize int) (*syncBuffer, *ExportWriter) {
	t.Helper()
	buf := &syncBuffer{}
	w := NewExportWriter(buf, bufSize)
	t.Cleanup(func() { w.Close() })
	SetExportWriter(w)
	t.Cleanup(func() { SetExportWriter(nil) })
	return buf, w
}

func TestExportWriter_EmitAndDrain(t *testing.T) {
	var buf bytes.Buffer
	w := NewExportWriter(&buf, 16)
	ev := ExportEvent{Type: "export", UserID: "alice", Resource: "transfers/x/download", VolumeOctets: 3, HashSHA256: "abc", Result: "success", IP: "127.0.0.1"}
	if !w.Emit(ev) {
		t.Fatal("emit dropped")
	}
	w.Close()
	var got ExportEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
		t.Fatalf("unmarshal: %v buf=%q", err, buf.String())
	}
	if got.HashSHA256 != "abc" || got.Type != "export" {
		t.Fatalf("got %+v", got)
	}
}

func TestCountingHashWriter_VolumeAndHash(t *testing.T) {
	h := sha256.New()
	var vol int64
	var dst bytes.Buffer
	cw := newCountingHashWriter(&dst, h, &vol)
	n, _ := cw.Write([]byte("hello"))
	if n != 5 || vol != 5 {
		t.Fatalf("vol %d n %d", vol, n)
	}
	want := sha256.Sum256([]byte("hello"))
	if hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(want[:]) {
		t.Fatal("hash mismatch")
	}
	if dst.String() != "hello" {
		t.Fatalf("dst %q", dst.String())
	}
}

func TestExportWriter_DropOnFullBuffer(t *testing.T) {
	buf := &syncBuffer{}
	// channel size 1 already filled
	ch := make(chan ExportEvent, 1)
	ch <- ExportEvent{Resource: "fill"}
	tmp := &ExportWriter{ch: ch, out: buf}
	if tmp.Emit(ExportEvent{Resource: "overflow"}) {
		t.Error("expected emit to drop when buffer full")
	}
	if tmp.DroppedCount() != 1 {
		t.Errorf("expected dropped 1, got %d", tmp.DroppedCount())
	}
}

func TestExportWriter_FileOutput(t *testing.T) {
	f, err := os.CreateTemp("", "export-test-*.jsonl")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	path := f.Name()
	_ = f.Close()
	defer os.Remove(path)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	w := NewExportWriter(file, 16)
	w.file = file
	ev := ExportEvent{Type: "export", UserID: "bob", Resource: "batch-jobs/j1/logs", VolumeOctets: 10, HashSHA256: "deadbeef", Result: "success", IP: "10.0.0.1"}
	if !w.Emit(ev) {
		t.Fatal("emit failed")
	}
	w.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(data), `"userId":"bob"`) {
		t.Errorf("expected bob in %q", string(data))
	}
	if !strings.Contains(string(data), `"type":"export"`) {
		t.Errorf("expected type export in %q", string(data))
	}
}

func TestExportWriter_AliasTarget(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "export_alias.jsonl")
	t.Setenv("AUDIT_EXPORT_PATH", "")
	t.Setenv("AUDIT_EXPORT_TARGET", path)
	t.Setenv("AUDIT_EXPORT_BUFFER_SIZE", "")
	t.Setenv("AUDIT_BUFFER_SIZE", "")
	w := NewExportWriterFromEnv()
	defer w.Close()
	if w.file == nil {
		t.Fatalf("expected file to be opened via AUDIT_EXPORT_TARGET alias")
	}
	// Ensure writer works
	ev := ExportEvent{Type: "export", UserID: "x", Resource: "transfers/x/download", Result: "success", IP: "127.0.0.1"}
	if !w.Emit(ev) {
		t.Fatal("emit failed")
	}
	w.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(data), `"type":"export"`) {
		t.Errorf("file content missing export: %q", string(data))
	}
}

// Mock download flow — verifies volume+hash streaming (D2) for file downloads.
func TestStreamTransferDownloadMock_ExportEmitsVolumeHash(t *testing.T) {
	ClearMockStore()
	tmp := t.TempDir()
	old := NfsMountPath
	NfsMountPath = tmp
	defer func() { NfsMountPath = old }()
	t.Setenv("OIDC_JWKS_URL", "")

	// Setup a profile + session so requestDownloadTokenMock policy resolves
	store.mu.Lock()
	store.profiles["demo-profile"] = map[string]interface{}{"image": "registry.local/vdi/base:latest"}
	store.sessions[HashUserNamespace("alice")+"/sess1"] = map[string]interface{}{"user": "alice", "profileName": "demo-profile"}
	store.mu.Unlock()

	// Create a file alice will download
	userDir := filepath.Join(tmp, "users", "alice")
	if err := os.MkdirAll(userDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	content := []byte("hello export world")
	if err := os.WriteFile(filepath.Join(userDir, "hello.txt"), content, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf, _ := setupExportTest(t, 64)
	r := SetupRouter()

	// Request a download token via POST /transfers/:id/download-token?path=hello.txt
	reqTok, _ := http.NewRequest("POST", "/api/v1/transfers/xfer123/download-token?path=hello.txt", nil)
	reqTok.Header.Set("X-User-Id", "alice")
	wTok := httptest.NewRecorder()
	r.ServeHTTP(wTok, reqTok)
	if wTok.Code != http.StatusOK {
		t.Fatalf("token request failed %d body %s", wTok.Code, wTok.Body.String())
	}
	var tokResp struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wTok.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal token: %v body %s", err, wTok.Body.String())
	}
	if tokResp.Data.Token == "" {
		t.Fatalf("empty token body %s", wTok.Body.String())
	}

	// Now stream the download via GET /transfers/:id/download?token=...
	reqDl, _ := http.NewRequest("GET", "/api/v1/transfers/xfer123/download?token="+tokResp.Data.Token, nil)
	wDl := httptest.NewRecorder()
	r.ServeHTTP(wDl, reqDl)
	if wDl.Code != http.StatusOK {
		t.Fatalf("download failed %d body %s", wDl.Code, wDl.Body.String())
	}
	if wDl.Body.String() != string(content) {
		t.Fatalf("body mismatch %q vs %q", wDl.Body.String(), string(content))
	}

	events := waitForExportEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 export event, got %d raw %q", len(events), buf.String())
	}
	e := events[0]
	if e.Type != "export" {
		t.Errorf("type %q want export", e.Type)
	}
	if e.Resource != "transfers/xfer123/download" {
		t.Errorf("resource %q", e.Resource)
	}
	if e.VolumeOctets != int64(len(content)) {
		t.Errorf("volume %d want %d", e.VolumeOctets, len(content))
	}
	wantHash := sha256.Sum256(content)
	if e.HashSHA256 != hex.EncodeToString(wantHash[:]) {
		t.Errorf("hash %q want %x", e.HashSHA256, wantHash)
	}
	if e.Result != "success" {
		t.Errorf("result %q want success", e.Result)
	}
	if e.Destinataire.UserID == "" || e.Destinataire.IP == "" {
		t.Errorf("destinataire incomplete %+v", e.Destinataire)
	}
	if e.UserID != "alice" {
		t.Errorf("userId %q want alice", e.UserID)
	}
}

func TestStreamTransferDownloadMock_DoesNotLeakContent(t *testing.T) {
	// Export must never contain file bytes, only hash/volume
	ClearMockStore()
	tmp := t.TempDir()
	old := NfsMountPath
	NfsMountPath = tmp
	defer func() { NfsMountPath = old }()
	t.Setenv("OIDC_JWKS_URL", "")
	store.mu.Lock()
	store.profiles["demo-profile"] = map[string]interface{}{"image": "registry.local/vdi/base:latest"}
	store.sessions[HashUserNamespace("alice")+"/sess1"] = map[string]interface{}{"user": "alice", "profileName": "demo-profile"}
	store.mu.Unlock()
	userDir := filepath.Join(tmp, "users", "alice")
	_ = os.MkdirAll(userDir, 0o750)
	secret := []byte("super-secret-data-123")
	_ = os.WriteFile(filepath.Join(userDir, "secret.txt"), secret, 0o600)

	buf, _ := setupExportTest(t, 64)
	r := SetupRouter()
	reqTok, _ := http.NewRequest("POST", "/api/v1/transfers/xferabc/download-token?path=secret.txt", nil)
	reqTok.Header.Set("X-User-Id", "alice")
	wTok := httptest.NewRecorder()
	r.ServeHTTP(wTok, reqTok)
	if wTok.Code != http.StatusOK {
		t.Fatalf("token %d %s", wTok.Code, wTok.Body.String())
	}
	var resp struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wTok.Body.Bytes(), &resp)
	reqDl, _ := http.NewRequest("GET", "/api/v1/transfers/xferabc/download?token="+resp.Data.Token, nil)
	wDl := httptest.NewRecorder()
	r.ServeHTTP(wDl, reqDl)
	events := waitForExportEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 event got %d %q", len(events), buf.String())
	}
	raw := buf.String()
	if strings.Contains(raw, "super-secret") {
		t.Errorf("export leaked content %q", raw)
	}
}

func TestOperatorApprove_ExportHasOperatorId(t *testing.T) {
	ClearMockStore()
	tmp := t.TempDir()
	old := NfsMountPath
	NfsMountPath = tmp
	defer func() { NfsMountPath = old }()
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OPERATOR_SUBJECTS", "admin")
	r := SetupRouter()
	// Prepare a pending transfer case
	ns := HashUserNamespace("alice")
	key := ns + "/caseop1"
	store.mu.Lock()
	store.transferCases[key] = map[string]interface{}{
		"user":      "alice",
		"direction": "UPLOAD",
		"fileName":  "data.bin",
		"subPath":   "data.bin",
		"state":     "ATTENTE VALIDATION",
		"sizeBytes": int64(1234),
	}
	store.mu.Unlock()
	// Create quarantine file
	qPath := filepath.Join(tmp, "users", "alice", ".quarantine", "caseop1")
	_ = os.MkdirAll(filepath.Dir(qPath), 0o750)
	_ = os.WriteFile(qPath, []byte("opcontent"), 0o600)
	// Also create a dummy session so resolveNamespacePosixIDs works
	store.mu.Lock()
	store.sessions[ns+"/sess"] = map[string]interface{}{"user": "alice", "profileName": "demo-profile"}
	store.mu.Unlock()

	buf, _ := setupExportTest(t, 64)
	req, _ := http.NewRequest("POST", "/api/v1/operator/transfer-cases/"+ns+"/caseop1/approve", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer mock-token-admin")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("approve %d %s", w.Code, w.Body.String())
	}
	events := waitForExportEvents(t, buf, 1)
	if len(events) == 0 {
		t.Fatalf("no export event raw %q", buf.String())
	}
	// Find approve event (audit middleware also emits audit; filter type export)
	var found *ExportEvent
	for i := range events {
		if events[i].Type == "export" && strings.Contains(events[i].Resource, "/approve") {
			found = &events[i]
			break
		}
	}
	if found == nil {
		// fallback: if only export events are in buf (our syncBuffer only captures export), take first
		if events[0].Type != "export" {
			t.Fatalf("expected export event, got %+v raw %q", events[0], buf.String())
		}
		found = &events[0]
	}
	if found.OperatorID != "admin" {
		t.Errorf("operatorId %q want admin", found.OperatorID)
	}
	if !strings.HasSuffix(found.Resource, "/approve") {
		t.Errorf("resource %q want suffix /approve", found.Resource)
	}
	if found.VolumeOctets != 1234 {
		t.Errorf("volume %d want 1234", found.VolumeOctets)
	}
	if found.Result != "success" {
		t.Errorf("result %q want success", found.Result)
	}
}

// Verify that the mock lock file rotation does not break: importer must not be missing
var _ = sync.Mutex{}

func TestExportWriter_EmitCloseConcurrentNoPanic(t *testing.T) {
	// Regression test for the Emit/Close TOCTOU (review PR #26, same pattern
	// as AuditWriter): concurrent Close must never cause "send on closed
	// channel". Run with -race for confidence.
	for i := 0; i < 30; i++ {
		w := NewExportWriter(&syncBuffer{}, 8)
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 50; k++ {
					w.Emit(ExportEvent{Type: "export", Resource: "x", Result: "success"})
				}
			}()
		}
		go w.Close()
		wg.Wait()
		w.Close() // idempotent — must not panic either
	}
}

func newExportTestContext(method, target string, params gin.Params) *gin.Context {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest(method, target, nil)
	c.Params = params
	return c
}

func TestExportRequestIDs_SessionFallbackCoherent(t *testing.T) {
	// Review PR #26: for a visual-token download (no session context, no
	// header), SessionID falls back to :id — and Destinataire.SessionID must
	// carry the SAME value, not stay empty.
	c := newExportTestContext("GET", "/api/v1/transfers/case-42/download",
		gin.Params{{Key: "id", Value: "case-42"}})
	ip, sid := exportRequestIDs(c)
	if sid != "case-42" {
		t.Fatalf("sessionId fallback = %q, want case-42", sid)
	}
	d := exportDestinataire(c, "alice")
	if d.SessionID != sid {
		t.Errorf("Destinataire.SessionID = %q, want top-level %q", d.SessionID, sid)
	}
	if d.IP != ip {
		t.Errorf("Destinataire.IP = %q, want top-level %q", d.IP, ip)
	}

	// Operator :namespace/:name routes must NOT reuse :id as session.
	cOp := newExportTestContext("POST", "/api/v1/operator/transfer-cases/ns1/case1/approve",
		gin.Params{{Key: "namespace", Value: "ns1"}, {Key: "name", Value: "case1"}, {Key: "id", Value: "case1"}})
	if _, sidOp := exportRequestIDs(cOp); sidOp != "" {
		t.Errorf("operator route sessionId = %q, want empty", sidOp)
	}

	// Context value takes precedence over the :id fallback.
	cCtx := newExportTestContext("GET", "/api/v1/transfers/case-42/download",
		gin.Params{{Key: "id", Value: "case-42"}})
	cCtx.Set("sessionId", "sess-ctx-1")
	if _, sidCtx := exportRequestIDs(cCtx); sidCtx != "sess-ctx-1" {
		t.Errorf("context sessionId = %q, want sess-ctx-1", sidCtx)
	}

	// emitExport end-to-end: top-level and nested sessionId agree.
	buf, _ := setupExportTest(t, 64)
	emitExport(c, "alice", "transfers/case-42/download", 10, "deadbeef", "success", "")
	events := waitForExportEvents(t, buf, 1)
	if len(events) != 1 {
		t.Fatalf("expected 1 export event, got %d: %q", len(events), buf.String())
	}
	if events[0].SessionID != "case-42" {
		t.Errorf("event SessionID = %q, want case-42", events[0].SessionID)
	}
	if events[0].Destinataire.SessionID != events[0].SessionID {
		t.Errorf("Destinataire.SessionID = %q diverges from top-level %q",
			events[0].Destinataire.SessionID, events[0].SessionID)
	}
}
