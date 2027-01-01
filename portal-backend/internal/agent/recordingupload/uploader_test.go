package recordingupload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- helpers ---

func writeSegment(t *testing.T, dir, name string, content []byte, mtime time.Time) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}
	return path
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type uploadRecord struct {
	filename string
	sha      string
	duration string
	auth     string
	body     []byte
}

// fakeBackend is a stand-in for POST /api/v1/internal/agent/recordings.
type fakeBackend struct {
	mu       sync.Mutex
	requests []uploadRecord
	handler  func(rec uploadRecord, n int) int
	inFlight int
	maxSeen  int
}

func (f *fakeBackend) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/internal/agent/recordings" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		rec := uploadRecord{
			filename: r.Header.Get("X-VDI-Recording-Filename"),
			sha:      r.Header.Get("X-VDI-Recording-Sha256"),
			duration: r.Header.Get("X-VDI-Recording-Duration"),
			auth:     r.Header.Get("Authorization"),
			body:     body,
		}
		f.mu.Lock()
		f.inFlight++
		if f.inFlight > f.maxSeen {
			f.maxSeen = f.inFlight
		}
		f.requests = append(f.requests, rec)
		n := len(f.requests)
		h := f.handler
		f.mu.Unlock()

		status := http.StatusCreated
		if h != nil {
			status = h(rec, n)
		}
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()

		w.WriteHeader(status)
		if status == http.StatusCreated || status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"key": "k"}})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeBackend) snapshot() []uploadRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uploadRecord(nil), f.requests...)
}

func (f *fakeBackend) maxConcurrency() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxSeen
}

func newTestUploader(t *testing.T, srv *httptest.Server, dir string) *Uploader {
	t.Helper()
	return &Uploader{
		APIBase: srv.URL,
		Dir:     dir,
		Session: "s1",
		Token:   func() string { return "tok-1" },
		Client:  srv.Client(),
	}
}

// --- finalized segment: uploaded then deleted after the ack ---

func TestUploader_FinalizedSegmentIsUploadedThenDeletedAfterAck(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)

	content := []byte("fake-mp4")
	path := writeSegment(t, dir, "s1-1798065964.mp4", content, time.Now())

	// The recording.stop webhook names the finalized segment; the sweep then
	// uploads it immediately (the grace period only covers a lost webhook).
	up.Notify("s1-1798065964.mp4", 0)

	res := up.RunOnce(context.Background())
	if res.Uploaded != 1 || res.Failed != 0 {
		t.Fatalf("result = %+v, want 1 uploaded / 0 failed", res)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("segment still on disk after the ack: %v", err)
	}

	reqs := backend.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if reqs[0].filename != "s1-1798065964.mp4" {
		t.Errorf("filename header = %q", reqs[0].filename)
	}
	if reqs[0].sha != sha256Hex(content) {
		t.Errorf("sha256 header = %q, want %q", reqs[0].sha, sha256Hex(content))
	}
	if reqs[0].auth != "Bearer tok-1" {
		t.Errorf("Authorization = %q", reqs[0].auth)
	}
	if string(reqs[0].body) != string(content) {
		t.Errorf("body = %q, want the file bytes", reqs[0].body)
	}
}

func TestUploader_UsesDurationFromTheStopEvent(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())

	up.Notify("s1-1798065964.mp4", 86.06)
	up.RunOnce(context.Background())

	reqs := backend.snapshot()
	if len(reqs) != 1 || reqs[0].duration != "86.06" {
		t.Fatalf("duration header = %q, want 86.06", func() string {
			if len(reqs) == 0 {
				return "<no request>"
			}
			return reqs[0].duration
		}())
	}
}

// --- failure handling ---

func TestUploader_ServerErrorKeepsTheFileAndSchedulesARetry(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{handler: func(uploadRecord, int) int { return http.StatusInternalServerError }}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	path := writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())
	up.Notify("s1-1798065964.mp4", 0)

	res := up.RunOnce(context.Background())
	if res.Uploaded != 0 || res.Failed != 1 {
		t.Fatalf("result = %+v, want 0 uploaded / 1 failed", res)
	}
	if res.RetryAfter <= 0 {
		t.Errorf("RetryAfter = %v, want a positive backoff", res.RetryAfter)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("segment was deleted despite the failure: %v", err)
	}

	// The next pass retries the same file.
	backend.mu.Lock()
	backend.handler = func(uploadRecord, int) int { return http.StatusCreated }
	backend.mu.Unlock()
	if res := up.RunOnce(context.Background()); res.Uploaded != 1 {
		t.Fatalf("second pass = %+v, want 1 uploaded", res)
	}
}

func TestUploader_NetworkErrorKeepsTheFile(t *testing.T) {
	dir := t.TempDir()
	up := &Uploader{
		APIBase: "http://127.0.0.1:1", // nothing listens there
		Dir:     dir,
		Session: "s1",
		Token:   func() string { return "tok" },
		Client:  &http.Client{Timeout: 200 * time.Millisecond},
	}
	path := writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())
	up.Notify("s1-1798065964.mp4", 0)

	res := up.RunOnce(context.Background())
	if res.Failed != 1 || res.Uploaded != 0 {
		t.Fatalf("result = %+v, want 1 failed", res)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("segment was deleted despite the network failure: %v", err)
	}
}

func TestUploader_NonRetryable4xxKeepsTheFileAndIsNotRetried(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{handler: func(uploadRecord, int) int { return http.StatusBadRequest }}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	path := writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())
	up.Notify("s1-1798065964.mp4", 0)

	res := up.RunOnce(context.Background())
	if res.Failed != 1 {
		t.Fatalf("result = %+v, want 1 failed", res)
	}
	if res.RetryAfter != 0 {
		t.Errorf("RetryAfter = %v, want 0 for a non-retryable status", res.RetryAfter)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("segment was deleted on a 4xx: %v", err)
	}

	// A permanent failure must not be re-attempted on every sweep.
	up.RunOnce(context.Background())
	if got := len(backend.snapshot()); got != 1 {
		t.Errorf("requests = %d, want 1 (a non-retryable failure is not retried)", got)
	}
}

func TestUploader_UnauthorizedTriggersCredentialRecovery(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{handler: func(rec uploadRecord, _ int) int {
		if rec.auth == "Bearer tok-1" {
			return http.StatusUnauthorized
		}
		return http.StatusCreated
	}}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)

	token := "tok-1"
	var recoveries int
	up.Token = func() string { return token }
	up.RecoverCredential = func(ctx context.Context) error {
		recoveries++
		token = "tok-2"
		return nil
	}
	path := writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())
	up.Notify("s1-1798065964.mp4", 0)

	res := up.RunOnce(context.Background())
	if recoveries != 1 {
		t.Errorf("credential recoveries = %d, want 1", recoveries)
	}
	if res.Uploaded != 1 {
		t.Fatalf("result = %+v, want the segment uploaded with the recovered credential", res)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("segment still on disk after the retried ack: %v", err)
	}
}

// --- in-flight segment is never touched ---

func TestUploader_NeverTouchesTheSegmentBeingWritten(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.ActiveName = func() (string, bool) { return "s1-1798065964.mp4", true }

	path := writeSegment(t, dir, "s1-1798065964.mp4", []byte("in-flight"), time.Now())

	res := up.RunOnce(context.Background())
	if res.Uploaded != 0 || res.Failed != 0 {
		t.Fatalf("result = %+v, want nothing attempted", res)
	}
	if got := len(backend.snapshot()); got != 0 {
		t.Errorf("requests = %d, want 0", got)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the in-flight segment was removed: %v", err)
	}
}

func TestUploader_SkipsFilesThatAreStillFresh(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Minute

	// Not notified as finalized and modified just now: Selkies may still be
	// writing it, so the catch-up sweep must leave it alone.
	path := writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())

	if res := up.RunOnce(context.Background()); res.Uploaded != 0 {
		t.Fatalf("result = %+v, want nothing uploaded", res)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("fresh segment was removed: %v", err)
	}
}

// --- startup catch-up ---

func TestUploader_StartupCatchUpUploadsStaleSegments(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Minute

	// A segment finalized while the agent was down: older than the grace
	// period and not the active one.
	stale := writeSegment(t, dir, "s1-1798065964.mp4", []byte("old"), time.Now().Add(-time.Hour))
	// A segment of another session in the same directory is ignored.
	writeSegment(t, dir, "s2-1798065964.mp4", []byte("other"), time.Now().Add(-time.Hour))

	res := up.RunOnce(context.Background())
	if res.Uploaded != 1 {
		t.Fatalf("result = %+v, want 1 uploaded", res)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale segment was not deleted after the ack: %v", err)
	}
	reqs := backend.snapshot()
	if len(reqs) != 1 || reqs[0].filename != "s1-1798065964.mp4" {
		t.Fatalf("requests = %+v, want only the session's own segment", reqs)
	}
}

func TestUploader_IgnoresForeignFiles(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Minute

	for _, name := range []string{"notes.txt", "s1-1798065964.mkv", "s1-1.mp4", "other-1798065964.mp4"} {
		writeSegment(t, dir, name, []byte("x"), time.Now().Add(-time.Hour))
	}
	if res := up.RunOnce(context.Background()); res.Uploaded != 0 || res.Failed != 0 {
		t.Fatalf("result = %+v, want nothing attempted", res)
	}
	if got := len(backend.snapshot()); got != 0 {
		t.Errorf("requests = %d, want 0", got)
	}
}

// --- one segment at a time ---

func TestUploader_UploadsOneSegmentAtATime(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{handler: func(uploadRecord, int) int {
		time.Sleep(20 * time.Millisecond)
		return http.StatusCreated
	}}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Minute

	for _, name := range []string{"s1-1798065964.mp4", "s1-1798065965.mp4", "s1-1798065966.mp4"} {
		writeSegment(t, dir, name, []byte("x"), time.Now().Add(-time.Hour))
	}

	res := up.RunOnce(context.Background())
	if res.Uploaded != 3 {
		t.Fatalf("result = %+v, want 3 uploaded", res)
	}
	if got := backend.maxConcurrency(); got != 1 {
		t.Errorf("max concurrent uploads = %d, want 1", got)
	}
}

func TestUploader_StopsThePassAtTheFirstRetryableFailure(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{handler: func(uploadRecord, int) int { return http.StatusServiceUnavailable }}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Minute

	for _, name := range []string{"s1-1798065964.mp4", "s1-1798065965.mp4"} {
		writeSegment(t, dir, name, []byte("x"), time.Now().Add(-time.Hour))
	}

	up.RunOnce(context.Background())
	if got := len(backend.snapshot()); got != 1 {
		t.Errorf("requests = %d, want 1 (the pass stops at the first retryable failure)", got)
	}
}

// --- backoff ---

func TestUploader_BackoffIsBoundedAndExponential(t *testing.T) {
	up := &Uploader{}
	first := up.nextBackoff(0)
	second := up.nextBackoff(1)
	third := up.nextBackoff(2)
	if first <= 0 || second <= first || third <= second {
		t.Fatalf("backoff not increasing: %v %v %v", first, second, third)
	}
	if max := up.nextBackoff(100); max > MaxBackoff {
		t.Errorf("backoff = %v, want at most %v", max, MaxBackoff)
	}
}

func TestUploader_NextDelayUsesBackoffOnFailureAndIntervalOtherwise(t *testing.T) {
	up := &Uploader{Interval: 60 * time.Second}
	if got := up.nextDelay(Result{}); got != 60*time.Second {
		t.Errorf("nextDelay(success) = %v, want the interval", got)
	}
	if got := up.nextDelay(Result{RetryAfter: 5 * time.Second}); got != 5*time.Second {
		t.Errorf("nextDelay(retry) = %v, want the backoff", got)
	}
	if got := up.nextDelay(Result{RetryAfter: MaxBackoff}); got != MaxBackoff {
		t.Errorf("nextDelay(retry) = %v, want the bounded backoff", got)
	}
}

// --- run loop ---

func TestUploader_RunUploadsOnNotifyAndStopsOnContextCancel(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); up.Run(ctx) }()

	writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now())
	up.Notify("s1-1798065964.mp4", 12.5)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(backend.snapshot()) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(backend.snapshot()); got != 1 {
		t.Fatalf("requests = %d, want 1 (notify must trigger an immediate upload)", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

func TestUploader_RunWithoutTokenProviderIsANoOp(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := &Uploader{APIBase: srv.URL, Dir: dir, Session: "s1", Client: srv.Client()}
	up.GracePeriod = time.Minute
	writeSegment(t, dir, "s1-1798065964.mp4", []byte("x"), time.Now().Add(-time.Hour))

	res := up.RunOnce(context.Background())
	if res.Uploaded != 0 || res.Failed != 0 {
		t.Fatalf("result = %+v, want nothing attempted without a credential", res)
	}
}

func TestUploadPathIsTheDocumentedEndpoint(t *testing.T) {
	if !strings.HasSuffix(uploadPath, "/api/v1/internal/agent/recordings") {
		t.Fatalf("uploadPath = %q", uploadPath)
	}
	_ = fmt.Sprint()
}
