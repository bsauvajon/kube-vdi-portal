package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"kube-vdi/backend/internal/recordings"
	"kube-vdi/backend/internal/security"
)

const (
	recNamespace = "vdi-test123"
	recSession   = "session-rec"
	recSecret    = "mock-agent-secret"
)

func recToken(t *testing.T) string {
	t.Helper()
	token, err := security.IssueAgentToken(recNamespace, recSession, recSecret, time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}
	return token
}

// seedRecordingAgent primes the mock store with a session owning an agent
// credential, so an agent token can authenticate.
func seedRecordingAgent(t *testing.T) {
	t.Helper()
	ClearMockStore()
	store.mu.Lock()
	store.sessions[recNamespace+"/"+recSession] = map[string]interface{}{
		"profileName": "golang-dev-standard",
		"user":        "alice",
		"username":    "alice",
	}
	store.agentSecrets[recNamespace+"/"+recSession] = recSecret
	store.mu.Unlock()
}

func recSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func uploadRequest(t *testing.T, token, filename, sha, duration string, body []byte) *http.Request {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "/api/v1/internal/agent/recordings", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if filename != "" {
		req.Header.Set("X-VDI-Recording-Filename", filename)
	}
	if sha != "" {
		req.Header.Set("X-VDI-Recording-Sha256", sha)
	}
	if duration != "" {
		req.Header.Set("X-VDI-Recording-Duration", duration)
	}
	return req
}

// withFakeRecordingsStore installs a fake store for the duration of the test.
func withFakeRecordingsStore(t *testing.T) *fakeRecordingsStore {
	t.Helper()
	fake := newFakeRecordingsStore()
	old := RecordingsStore
	RecordingsStore = fake
	t.Cleanup(func() { RecordingsStore = old })
	return fake
}

// --- upload: authentication ---

func TestAgentRecordingUpload_RequiresAgentCredential(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("video-bytes")
	for _, token := range []string{"", "not-a-jwt"} {
		req := uploadRequest(t, token, recSession+"-1798065964.mp4", recSHA256(body), "", body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("token %q: expected 401, got %d (%s)", token, w.Code, w.Body.String())
		}
	}
}

func TestAgentRecordingUpload_CrossSessionTokenRejected(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	r := SetupRouter()

	forged, err := security.IssueAgentToken(recNamespace, "other-session", recSecret, time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}
	body := []byte("video-bytes")
	req := uploadRequest(t, forged, recSession+"-1798065964.mp4", recSHA256(body), "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a token scoped to another session, got %d (%s)", w.Code, w.Body.String())
	}
}

// --- upload: filename validation ---

func TestAgentRecordingUpload_FilenameMustBelongToTokenSession(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("video-bytes")
	invalid := []string{
		"other-session-1798065964.mp4", // prefix is not the token's session
		recSession + "-1798065964.mkv", // not an .mp4
		recSession + "-1.mp4",          // timestamp too short
		"../" + recSession + "-1798065964.mp4",
		"sub/" + recSession + "-1798065964.mp4",
		"/etc/" + recSession + "-1798065964.mp4",
		"",
	}
	for _, filename := range invalid {
		req := uploadRequest(t, recToken(t), filename, recSHA256(body), "", body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("filename %q: expected 400, got %d (%s)", filename, w.Code, w.Body.String())
		}
	}
}

// --- upload: digest, size, metadata, audit ---

func TestAgentRecordingUpload_StoresObjectWithServerSideMetadata(t *testing.T) {
	seedRecordingAgent(t)
	fake := withFakeRecordingsStore(t)
	buf, _ := setupAuditTest(t, 64)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	filename := recSession + "-1798065964.mp4"
	req := uploadRequest(t, recToken(t), filename, recSHA256(body), "86.06", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			Key    string `json:"key"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	wantKey := recordings.ObjectKey(recNamespace, recSession, filename)
	if resp.Data.Key != wantKey {
		t.Errorf("key = %q, want %q", resp.Data.Key, wantKey)
	}
	if resp.Data.Size != int64(len(body)) {
		t.Errorf("size = %d, want %d", resp.Data.Size, len(body))
	}
	if resp.Data.SHA256 != recSHA256(body) {
		t.Errorf("sha256 = %q, want %q", resp.Data.SHA256, recSHA256(body))
	}

	puts := fake.putCalls()
	if len(puts) != 1 {
		t.Fatalf("Put calls = %d, want 1", len(puts))
	}
	meta := puts[0].metadata
	if meta["session"] != recSession || meta["filename"] != filename {
		t.Errorf("metadata session/filename = %q/%q", meta["session"], meta["filename"])
	}
	if meta["username"] != "alice" {
		t.Errorf("metadata username = %q, want alice (server-resolved)", meta["username"])
	}
	if meta["sha256"] != recSHA256(body) {
		t.Errorf("metadata sha256 = %q", meta["sha256"])
	}
	if meta["duration-seconds"] != "86.06" {
		t.Errorf("metadata duration-seconds = %q, want 86.06", meta["duration-seconds"])
	}
	if _, err := time.Parse(time.RFC3339, meta["uploaded-at"]); err != nil {
		t.Errorf("metadata uploaded-at = %q, want RFC3339: %v", meta["uploaded-at"], err)
	}
	if strings.Contains(meta["username"], "@") {
		t.Error("metadata must not carry the raw userId")
	}

	events := waitForEvents(t, buf, 1)
	var sawUpload bool
	for _, e := range events {
		if e.Action == "recording.upload" {
			sawUpload = true
			if e.UserID != "alice" {
				t.Errorf("audit userId = %q, want alice (server-injected)", e.UserID)
			}
			if e.SessionID != recSession {
				t.Errorf("audit sessionId = %q, want %q", e.SessionID, recSession)
			}
			if e.Resource != wantKey {
				t.Errorf("audit resource = %q, want %q", e.Resource, wantKey)
			}
			if e.Result != "201" {
				t.Errorf("audit result = %q, want 201", e.Result)
			}
		}
	}
	if !sawUpload {
		t.Fatalf("no recording.upload audit event was emitted: %q", buf.String())
	}
}

func TestAgentRecordingUpload_RequiresSHA256Header(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	req := uploadRequest(t, recToken(t), recSession+"-1798065964.mp4", "", "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without X-VDI-Recording-Sha256, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestAgentRecordingUpload_SHA256MismatchIs400AndCommitsNothing(t *testing.T) {
	seedRecordingAgent(t)
	fake := withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	filename := recSession + "-1798065964.mp4"
	req := uploadRequest(t, recToken(t), filename, strings.Repeat("a", 64), "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on a SHA-256 mismatch, got %d (%s)", w.Code, w.Body.String())
	}
	if _, ok := fake.object(recordings.ObjectKey(recNamespace, recSession, filename)); ok {
		t.Error("an object was committed despite the SHA-256 mismatch")
	}
}

func TestAgentRecordingUpload_TooLargeIs413(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	oldMax := recordingsMaxSegmentBytes
	recordingsMaxSegmentBytes = 16
	t.Cleanup(func() { recordingsMaxSegmentBytes = oldMax })

	r := SetupRouter()
	body := bytes.Repeat([]byte("x"), 64)
	req := uploadRequest(t, recToken(t), recSession+"-1798065964.mp4", recSHA256(body), "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestAgentRecordingUpload_RejectsOutOfRangeDuration(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	for _, duration := range []string{"-1", "not-a-number", "604801"} { // 7 days + 1 s
		req := uploadRequest(t, recToken(t), recSession+"-1798065964.mp4", recSHA256(body), duration, body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("duration %q: expected 400, got %d (%s)", duration, w.Code, w.Body.String())
		}
	}
}

// --- upload: idempotence ---

func TestAgentRecordingUpload_IdempotentOnSameContent(t *testing.T) {
	seedRecordingAgent(t)
	fake := withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	filename := recSession + "-1798065964.mp4"
	key := recordings.ObjectKey(recNamespace, recSession, filename)
	fake.seed(key, body, map[string]string{"sha256": recSHA256(body), "uploaded-at": time.Now().UTC().Format(time.RFC3339)}, time.Now().UTC())

	req := uploadRequest(t, recToken(t), filename, recSHA256(body), "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on an idempotent re-upload, got %d (%s)", w.Code, w.Body.String())
	}
	if len(fake.putCalls()) != 0 {
		t.Errorf("Put calls = %d, want 0 (no rewrite)", len(fake.putCalls()))
	}
}

func TestAgentRecordingUpload_ConflictingContentIs409(t *testing.T) {
	seedRecordingAgent(t)
	fake := withFakeRecordingsStore(t)
	r := SetupRouter()

	filename := recSession + "-1798065964.mp4"
	key := recordings.ObjectKey(recNamespace, recSession, filename)
	existing := []byte("already-stored-payload")
	fake.seed(key, existing, map[string]string{"sha256": recSHA256(existing)}, time.Now().UTC())

	body := []byte("different-payload")
	req := uploadRequest(t, recToken(t), filename, recSHA256(body), "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on a conflicting re-upload, got %d (%s)", w.Code, w.Body.String())
	}
	if len(fake.putCalls()) != 0 {
		t.Errorf("Put calls = %d, want 0 (nothing must be rewritten)", len(fake.putCalls()))
	}
}

func TestAgentRecordingUpload_ConflictOnSameDigestDifferentSize(t *testing.T) {
	seedRecordingAgent(t)
	fake := withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	filename := recSession + "-1798065964.mp4"
	key := recordings.ObjectKey(recNamespace, recSession, filename)
	fake.seed(key, body, map[string]string{"sha256": recSHA256(body)}, time.Now().UTC())

	// Same announced digest and key, but a body of a different size: that
	// cannot be the same object, so the handler must refuse it as a conflict.
	other := []byte("a-different-length-payload")
	req := uploadRequest(t, recToken(t), filename, recSHA256(body), "", other)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when declared size differs, got %d (%s)", w.Code, w.Body.String())
	}
	if len(fake.putCalls()) != 0 {
		t.Errorf("Put calls = %d, want 0", len(fake.putCalls()))
	}
}

// --- upload: storage disabled ---

func TestAgentRecordingUpload_StorageDisabledIs503(t *testing.T) {
	seedRecordingAgent(t)
	old := RecordingsStore
	RecordingsStore = nil
	t.Cleanup(func() { RecordingsStore = old })

	r := SetupRouter()
	body := []byte("fake-mp4-payload")
	req := uploadRequest(t, recToken(t), recSession+"-1798065964.mp4", recSHA256(body), "", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when recordings storage is unconfigured, got %d (%s)", w.Code, w.Body.String())
	}
}

// --- operator listing ---

// operatorRecordingsRouter builds a router with the operator allowlist
// snapshotted (SetupRouter reads OPERATOR_SUBJECTS at build time), so the env
// must be set BEFORE the router is constructed.
func operatorRecordingsRouter(t *testing.T, subjects string) http.Handler {
	t.Helper()
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", subjects)
	return SetupRouter()
}

// operatorRecordingsRequest issues an authenticated operator request. The
// allowlist is snapshotted by SetupRouter at build time, so the router is
// rebuilt here with `subjects` set rather than reusing the caller's router
// (which may have been built under a different allowlist).
func operatorRecordingsRequest(t *testing.T, _ http.Handler, path, subjects string) *httptest.ResponseRecorder {
	t.Helper()
	r := operatorRecordingsRouter(t, subjects)
	req, _ := http.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestListOperatorRecordings_FailClosedWithoutOperatorSubjects(t *testing.T) {
	withFakeRecordingsStore(t)
	w := operatorRecordingsRequest(t, nil, "/api/v1/operator/recordings", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without an operator allowlist, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestListOperatorRecordings_FiltersByUserSessionAndPeriod(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")

	aliceNS := HashUserNamespace("alice")
	bobNS := HashUserNamespace("bob")
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	seed := func(ns, session, filename, username string, uploadedAt time.Time) {
		fake.seed(recordings.ObjectKey(ns, session, filename), []byte("x"), map[string]string{
			"username":    username,
			"session":     session,
			"filename":    filename,
			"sha256":      strings.Repeat("b", 64),
			"uploaded-at": uploadedAt.Format(time.RFC3339),
		}, uploadedAt)
	}
	seed(aliceNS, "s1", "s1-1798065964.mp4", "alice", now.Add(-2*time.Hour))
	seed(aliceNS, "s2", "s2-1798065965.mp4", "alice", now.Add(-48*time.Hour))
	seed(bobNS, "s3", "s3-1798065966.mp4", "bob", now.Add(-2*time.Hour))

	r := SetupRouter()

	// Filter by userId: the namespace is derived server-side.
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	rows := decodeRecordingRows(t, w)
	if len(rows) != 2 {
		t.Fatalf("userId=alice returned %d rows, want 2: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.Namespace != aliceNS {
			t.Errorf("row namespace = %q, want %q", row.Namespace, aliceNS)
		}
		if row.Username != "alice" {
			t.Errorf("row username = %q, want alice", row.Username)
		}
	}

	// Filter by session.
	w = operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&session=s2", "brice")
	rows = decodeRecordingRows(t, w)
	if len(rows) != 1 || rows[0].Session != "s2" {
		t.Fatalf("session filter returned %+v, want a single s2 row", rows)
	}

	// Filter by period.
	from := url.QueryEscape(now.Add(-24 * time.Hour).Format(time.RFC3339))
	w = operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&from="+from, "brice")
	rows = decodeRecordingRows(t, w)
	if len(rows) != 1 || rows[0].Filename != "s1-1798065964.mp4" {
		t.Fatalf("from filter returned %+v, want only the recent row", rows)
	}

	to := url.QueryEscape(now.Add(-24 * time.Hour).Format(time.RFC3339))
	w = operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&to="+to, "brice")
	rows = decodeRecordingRows(t, w)
	if len(rows) != 1 || rows[0].Filename != "s2-1798065965.mp4" {
		t.Fatalf("to filter returned %+v, want only the old row", rows)
	}
}

func TestListOperatorRecordings_PaginatesAndCapsPageSize(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	ns := HashUserNamespace("alice")
	for i := 0; i < 3; i++ {
		filename := fmt.Sprintf("s1-179806596%d.mp4", i)
		fake.seed(recordings.ObjectKey(ns, "s1", filename), []byte("x"), map[string]string{
			"username":    "alice",
			"session":     "s1",
			"filename":    filename,
			"sha256":      strings.Repeat("b", 64),
			"uploaded-at": time.Now().UTC().Format(time.RFC3339),
		}, time.Now().UTC())
	}
	r := SetupRouter()

	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&limit=2", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	rows := decodeRecordingRows(t, w)
	if len(rows) != 2 {
		t.Fatalf("first page = %d rows, want 2", len(rows))
	}
	var page struct {
		NextToken string `json:"nextToken"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if page.NextToken == "" {
		t.Fatal("nextToken is empty although more rows exist")
	}

	w2 := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&limit=2&pageToken="+url.QueryEscape(page.NextToken), "brice")
	rows2 := decodeRecordingRows(t, w2)
	if len(rows2) != 1 {
		t.Fatalf("second page = %d rows, want 1", len(rows2))
	}

	// A limit above the ceiling is refused.
	w3 := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?limit=101", "brice")
	if w3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for limit=101, got %d (%s)", w3.Code, w3.Body.String())
	}
}

func TestListOperatorRecordings_StorageDisabledIs503(t *testing.T) {
	old := RecordingsStore
	RecordingsStore = nil
	t.Cleanup(func() { RecordingsStore = old })
	r := SetupRouter()
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings", "brice")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d (%s)", w.Code, w.Body.String())
	}
}

type recordingRow struct {
	ID              string  `json:"id"`
	Namespace       string  `json:"namespace"`
	Session         string  `json:"session"`
	Username        string  `json:"username"`
	Filename        string  `json:"filename"`
	SizeBytes       int64   `json:"sizeBytes"`
	DurationSeconds float64 `json:"durationSeconds"`
	SHA256          string  `json:"sha256"`
	UploadedAt      string  `json:"uploadedAt"`
}

func decodeRecordingRows(t *testing.T, w *httptest.ResponseRecorder) []recordingRow {
	t.Helper()
	var resp struct {
		Data []recordingRow `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	return resp.Data
}

// --- operator signed URL + content ---

func TestOperatorRecordingURL_IssuesShortLivedTokenAndAudits(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	buf, _ := setupAuditTest(t, 64)

	filename := "s1-1798065964.mp4"
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", filename)
	fake.seed(key, []byte("video"), map[string]string{"sha256": strings.Repeat("b", 64)}, time.Now().UTC())

	r := SetupRouter()
	path := "/api/v1/operator/recordings/" + key + "/url?action=view"
	w := operatorRecordingsRequest(t, r, path, "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			URL       string `json:"url"`
			ExpiresAt string `json:"expiresAt"`
			TTL       int    `json:"ttlSeconds"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if resp.Data.TTL != 300 {
		t.Errorf("ttlSeconds = %d, want 300", resp.Data.TTL)
	}
	if !strings.HasPrefix(resp.Data.URL, "/api/v1/operator-recordings/content?token=") {
		t.Errorf("url = %q, want the token-carrying content route", resp.Data.URL)
	}
	exp, err := time.Parse(time.RFC3339, resp.Data.ExpiresAt)
	if err != nil {
		t.Fatalf("expiresAt = %q: %v", resp.Data.ExpiresAt, err)
	}
	if delta := time.Until(exp); delta > 305*time.Second || delta < 295*time.Second {
		t.Errorf("expiresAt is %v away, want ~300s", delta)
	}

	events := waitForEvents(t, buf, 1)
	var sawView bool
	for _, e := range events {
		if e.Action == "recording.view" {
			sawView = true
			if e.UserID != "brice" {
				t.Errorf("audit userId = %q, want the operator identity", e.UserID)
			}
			if e.Resource != key {
				t.Errorf("audit resource = %q, want %q", e.Resource, key)
			}
		}
	}
	if !sawView {
		t.Fatalf("no recording.view audit event: %q", buf.String())
	}
}

func TestOperatorRecordingURL_DownloadActionAuditsDownload(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	buf, _ := setupAuditTest(t, 64)

	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("video"), nil, time.Now().UTC())

	r := SetupRouter()
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings/"+key+"/url?action=download", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	events := waitForEvents(t, buf, 1)
	var sawDownload bool
	for _, e := range events {
		if e.Action == "recording.download" {
			sawDownload = true
		}
	}
	if !sawDownload {
		t.Fatalf("no recording.download audit event: %q", buf.String())
	}
}

func TestOperatorRecordingURL_MissingObjectIs404(t *testing.T) {
	withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	r := SetupRouter()
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings/"+key+"/url?action=view", "brice")
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestOperatorRecordingURL_InvalidActionIs400(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("video"), nil, time.Now().UTC())
	r := SetupRouter()
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings/"+key+"/url?action=delete", "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestOperatorRecordingURL_RequiresSigningKey(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("video"), nil, time.Now().UTC())
	r := SetupRouter()
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings/"+key+"/url?action=view", "brice")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without a signing key, got %d (%s)", w.Code, w.Body.String())
	}
}

// issueTokenFor asks the operator URL route for a read authorisation and
// returns the raw signed token (not the full URL).
func issueTokenFor(t *testing.T, _ http.Handler, key, action string) string {
	t.Helper()
	w := operatorRecordingsRequest(t, nil, "/api/v1/operator/recordings/"+key+"/url?action="+action, "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("URL issuance failed: %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	_, raw, ok := strings.Cut(resp.Data.URL, "token=")
	if !ok {
		t.Fatalf("issued URL %q carries no token", resp.Data.URL)
	}
	token, err := url.QueryUnescape(raw)
	if err != nil {
		t.Fatalf("unescape token: %v", err)
	}
	return token
}

func contentURLFor(token string) string {
	return "/api/v1/operator-recordings/content?token=" + url.QueryEscape(token)
}

func TestRecordingContent_ValidTokenStreamsVideo(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(issueTokenFor(t, nil, key, "view")), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Body.String() != "0123456789" {
		t.Errorf("body = %q, want the object bytes", w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "video/mp4" {
		t.Errorf("Content-Type = %q, want video/mp4", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); strings.Contains(cd, "attachment") {
		t.Errorf("view action must not force a download, got %q", cd)
	}
}

func TestRecordingContent_DownloadActionSetsAttachment(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(issueTokenFor(t, nil, key, "download")), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("Content-Disposition = %q, want attachment", cd)
	}
}

func TestRecordingContent_RelaysRange(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(issueTokenFor(t, nil, key, "view")), nil)
	req.Header.Set("Range", "bytes=2-5")
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)

	if w.Code != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Body.String() != "2345" {
		t.Errorf("body = %q, want %q", w.Body.String(), "2345")
	}
	if w.Header().Get("Content-Range") == "" {
		t.Error("Content-Range was not relayed")
	}
}

func TestRecordingContent_RejectsExpiredTamperedAndForeignTokens(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())
	otherKey := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065999.mp4")
	fake.seed(otherKey, []byte("other"), nil, time.Now().UTC())

	valid := issueTokenFor(t, nil, key, "view")

	// Expired.
	expired := signRecordingToken("signing-key", key, "view", "brice", time.Now().Add(-time.Second))
	// Tampered signature.
	tampered := valid + "x"
	// Payload swapped for another object while keeping the original signature:
	// the token must stay bound to the key it was issued for.
	foreign := swapRecordingTokenKey(t, valid, otherKey)

	cases := map[string]string{
		"expired":  expired,
		"tampered": tampered,
		"foreign":  foreign,
		"empty":    "",
		"garbage":  "not-a-token",
	}
	r := SetupRouter()
	for name, token := range cases {
		req, _ := http.NewRequest(http.MethodGet, contentURLFor(token), nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s token: expected 401, got %d (%s)", name, w.Code, w.Body.String())
		}
	}
}

// swapRecordingTokenKey rewrites the signed payload of a token so it names
// another object, keeping the original signature — the "wrong object" attack
// the token binding must defeat.
func swapRecordingTokenKey(t *testing.T, token, newKey string) string {
	t.Helper()
	encodedPayload, encodedSig, ok := strings.Cut(token, ".")
	if !ok {
		t.Fatalf("token %q is not payload.signature", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims recordingTokenPayload
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	claims.Key = newKey
	swapped, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(swapped) + "." + encodedSig
}

func TestRecordingContent_TokenIsBoundToTheObjectItNames(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	first := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	second := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065965.mp4")
	fake.seed(first, []byte("first-object"), nil, time.Now().UTC())
	fake.seed(second, []byte("second-object"), nil, time.Now().UTC())

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(issueTokenFor(t, nil, second, "view")), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Body.String() != "second-object" {
		t.Errorf("body = %q, want the object the token names", w.Body.String())
	}
}

func TestRecordingContent_TokenSignedWithAnotherKeyIs401(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	token := signRecordingToken("another-key", key, "view", "brice", time.Now().Add(time.Minute))
	req, _ := http.NewRequest(http.MethodGet, contentURLFor(token), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestRecordingContent_MissingObjectIs404(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("video"), nil, time.Now().UTC())
	token := issueTokenFor(t, nil, key, "view")

	// The object disappears between issuance and read.
	fake.mu.Lock()
	delete(fake.objects, key)
	fake.mu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(token), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestSignRecordingToken_IsStableAndBoundToItsInputs(t *testing.T) {
	exp := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	a := signRecordingToken("k", "recordings/vdi-abc/s1/s1-1798065964.mp4", "view", "brice", exp)
	if a != signRecordingToken("k", "recordings/vdi-abc/s1/s1-1798065964.mp4", "view", "brice", exp) {
		t.Fatal("token is not deterministic for identical inputs")
	}
	variants := []string{
		signRecordingToken("k2", "recordings/vdi-abc/s1/s1-1798065964.mp4", "view", "brice", exp),
		signRecordingToken("k", "recordings/vdi-abc/s1/s1-1798065965.mp4", "view", "brice", exp),
		signRecordingToken("k", "recordings/vdi-abc/s1/s1-1798065964.mp4", "download", "brice", exp),
		signRecordingToken("k", "recordings/vdi-abc/s1/s1-1798065964.mp4", "view", "alice", exp),
		signRecordingToken("k", "recordings/vdi-abc/s1/s1-1798065964.mp4", "view", "brice", exp.Add(time.Second)),
	}
	for i, v := range variants {
		if v == a {
			t.Errorf("variant %d produced the same token as the base input", i)
		}
	}
}

func TestAuditRecordingPurge_EmitsKeyAndAge(t *testing.T) {
	buf, _ := setupAuditTest(t, 64)
	key := "recordings/vdi-abc/s1/s1-1798065964.mp4"
	auditRecordingPurge(key, 181)

	events := waitForEvents(t, buf, 1)
	var found bool
	for _, e := range events {
		if e.Action != "recording.purge" {
			continue
		}
		found = true
		if e.Resource != key {
			t.Errorf("resource = %q, want %q", e.Resource, key)
		}
		if e.UserID != "system" {
			t.Errorf("userId = %q, want system", e.UserID)
		}
		if e.Detail != "ageDays=181" {
			t.Errorf("detail = %q, want ageDays=181", e.Detail)
		}
		if e.Type != "audit" || e.Category != "D" {
			t.Errorf("type/category = %q/%q, want audit/D", e.Type, e.Category)
		}
	}
	if !found {
		t.Fatalf("no recording.purge audit event: %q", buf.String())
	}
}
