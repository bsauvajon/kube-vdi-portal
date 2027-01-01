package selkiesconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/desktop/selkies"
)

// --- fake Selkies operator API ---

type fakeSelkies struct {
	mu           sync.Mutex
	active       bool
	starts       []string
	stops        int
	statusChecks int
	healthF      func() bool
}

func newFakeSelkies() *fakeSelkies { return &fakeSelkies{healthF: func() bool { return true }} }

func (f *fakeSelkies) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/health"):
			if !f.healthF() {
				http.Error(w, "warming up", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/api/recording") && r.Method == http.MethodGet:
			f.statusChecks++
			fmt.Fprintf(w, `{"active":%t}`, f.active)
		case strings.HasSuffix(r.URL.Path, "/api/recording") && r.Method == http.MethodPost:
			var b struct {
				Path string `json:"path"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.starts = append(f.starts, b.Path)
			f.active = true
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/api/recording") && r.Method == http.MethodDelete:
			f.stops++
			f.active = false
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeSelkies) snapshot() (starts []string, stops int, active bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.starts...), f.stops, f.active
}

func (f *fakeSelkies) setActive(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = v
}

// statusCheckCount counts the GET /api/recording polls received from the
// recorder, proving that Run has completed that many tick cycles.
func (f *fakeSelkies) statusCheckCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statusChecks
}

func newTestRecorder(t *testing.T, fs *fakeSelkies, srv *httptest.Server, dir string) *Recorder {
	t.Helper()
	return &Recorder{
		Client: &selkies.Client{
			Origin:      srv.URL,
			Subfolder:   "/api/v1/vdi-sessions/s1/vnc",
			MasterToken: "m",
			HTTP:        srv.Client(),
		},
		Dir:      dir,
		Session:  "s1",
		Interval: 10 * time.Millisecond,
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}

// --- recorder driven by the desired state (chantier 3) ---

func TestRecorder_EnabledStartsSegment(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) == 1 })
	starts, _, _ := fs.snapshot()
	if !strings.HasPrefix(starts[0], "s1-") || !strings.HasSuffix(starts[0], ".mp4") {
		t.Fatalf("starts = %v, want a relative s1-<unix>.mp4 name", starts)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestRecorder_DisabledStopsAndStartsNoSegment(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	// The initial tick must not start anything, and no tick ever should.
	time.Sleep(80 * time.Millisecond)
	starts, stops, active := fs.snapshot()
	if len(starts) != 0 {
		t.Errorf("starts = %v, want none while recordingEnabled=false", starts)
	}
	if stops != 0 || active {
		t.Errorf("stops=%d active=%v, want no DELETE while nothing is recording", stops, active)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestRecorder_DisabledFinalizesAnActiveSegment(t *testing.T) {
	fs := newFakeSelkies()
	fs.setActive(true) // a segment is already running (agent restarted)
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	waitFor(t, func() bool { _, stops, _ := fs.snapshot(); return stops >= 1 })
	time.Sleep(40 * time.Millisecond)
	starts, stops, active := fs.snapshot()
	if len(starts) != 0 {
		t.Errorf("starts = %v, want no new segment while disabled", starts)
	}
	if stops != 1 {
		t.Errorf("stops = %d, want exactly one DELETE (the segment is finalized once)", stops)
	}
	if active {
		t.Error("segment still active after the policy disabled recording")
	}
	cancel()
	<-done
}

func TestRecorder_HotToggleFalseToTrueStartsNewSegment(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	time.Sleep(40 * time.Millisecond)
	if starts, _, _ := fs.snapshot(); len(starts) != 0 {
		t.Fatalf("starts = %v before the toggle, want none", starts)
	}

	rc.SetDesired(true)
	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) == 1 })

	cancel()
	<-done
}

func TestRecorder_HotToggleTrueToFalseStopsSegment(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()
	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) == 1 })

	rc.SetDesired(false)
	waitFor(t, func() bool { _, stops, _ := fs.snapshot(); return stops >= 1 })
	if starts, _, _ := fs.snapshot(); len(starts) != 1 {
		t.Errorf("starts = %d, want 1 (no new segment after the toggle)", len(starts))
	}

	cancel()
	<-done
}

// --- final flush (chantier 3 §3) ---

// FlushFinal must, in order: DELETE /api/recording, wait for the
// recording.stop webhook event, and report the finalized filename so the
// uploader can ship it — all inside a bounded budget.
func TestRecorder_FlushFinalFinalizesAndReportsStopEvent(t *testing.T) {
	fs := newFakeSelkies()
	fs.setActive(true)
	srv := fs.server(t)
	buf := &audit.Buffer{}
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(true)
	rc.Events = buf

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()
	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) >= 0 })

	// Selkies emits recording.stop on DELETE; the fake does it from a
	// goroutine to model the asynchronous webhook.
	go func() {
		waitFor(t, func() bool { _, stops, _ := fs.snapshot(); return stops >= 1 })
		buf.Add(audit.InVmEvent{Type: audit.EventRecording, Action: "stop", Filename: "s1-1798065964.mp4"})
	}()

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}

	_, stops, _ := fs.snapshot()
	if stops != 1 {
		t.Fatalf("stops = %d, want exactly one DELETE at shutdown", stops)
	}
	events := buf.Drain()
	var stop *audit.InVmEvent
	for i := range events {
		if events[i].Type == audit.EventRecording && events[i].Action == "stop" {
			stop = &events[i]
		}
	}
	if stop == nil {
		t.Fatalf("flush returned before the recording.stop event was observed: %+v", events)
	}
	if stop.Filename != "s1-1798065964.mp4" {
		t.Errorf("stop filename = %q", stop.Filename)
	}
}

func TestRecorder_FlushFinalIsBoundedWhenNoStopEventArrives(t *testing.T) {
	fs := newFakeSelkies()
	fs.setActive(true)
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(true)
	rc.Events = &audit.Buffer{}
	rc.FlushWait = 150 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	start := time.Now()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("flush took %v, want a bounded wait", elapsed)
	}
	if _, stops, _ := fs.snapshot(); stops != 1 {
		t.Errorf("stops = %d, want the DELETE to have been issued anyway", stops)
	}
}

func TestRecorder_ShutdownWithDisabledPolicyIssuesNoDelete(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	rc.SetDesired(false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, stops, _ := fs.snapshot(); stops != 0 {
		t.Errorf("stops = %d, want none (nothing was recording)", stops)
	}
}

func TestRecorder_NilClientIsAnError(t *testing.T) {
	rc := &Recorder{Session: "s1"}
	if err := rc.Run(context.Background()); err == nil {
		t.Fatal("Run() error = nil, want an error for a nil client")
	}
}
