package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/agent/heartbeat"
	"kube-vdi/backend/internal/agent/recordingupload"
)

// slowRoundTripper blocks past the request deadline, simulating an upload leg
// that overruns the work budget it was given.
type slowRoundTripper struct{ delay time.Duration }

func (t slowRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	time.Sleep(t.delay)
	return nil, context.DeadlineExceeded
}

// --- F10: the final heartbeat must survive an expired flush budget ---

// Spec §3 allows a forced stop when the budget expires, but only on the
// condition that "le fichier reste lisible" — never at the cost of the
// accumulated audit events. When the recorder never returns, flushFinal used
// to return early BEFORE the final heartbeat, so the recording.stop event
// (and every other buffered event) was silently dropped.
func TestRecordingsLeg_FlushFinalSendsTheFinalHeartbeatEvenWhenTheBudgetExpires(t *testing.T) {
	old := shutdownBudget
	shutdownBudget = 200 * time.Millisecond
	t.Cleanup(func() { shutdownBudget = old })

	var mu sync.Mutex
	var heartbeatBodies []map[string]any

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/internal/agent/token":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"token": "tok"}})
		case "/api/v1/internal/agent/heartbeat":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			heartbeatBodies = append(heartbeatBodies, body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	buf := &audit.Buffer{}
	buf.Add(audit.InVmEvent{Type: audit.EventRecording, Action: "stop", Filename: "s1-1798065964.mp4"})

	runner := heartbeat.NewRunner(heartbeat.Config{
		APIBase:      backend.URL,
		Namespace:    "vdi-test",
		Name:         "s1",
		Secret:       "s3cr3t",
		EventsSource: func() []audit.InVmEvent { return buf.Drain() },
	})

	leg := &recordingsLeg{runner: runner}
	// A recorder that never returns: the flush budget expires.
	leg.recorderWG.Add(1)

	start := time.Now()
	leg.flushFinal(context.Background())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("flushFinal took %v, want it bounded by the budget", elapsed)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(heartbeatBodies) == 0 {
		t.Fatal("no final heartbeat was sent after the budget expired: the accumulated events were lost")
	}
	last := heartbeatBodies[len(heartbeatBodies)-1]
	events, _ := last["events"].([]any)
	var sawStop bool
	for _, raw := range events {
		ev, _ := raw.(map[string]any)
		if ev["type"] == audit.EventRecording && ev["action"] == "stop" {
			sawStop = true
		}
	}
	if !sawStop {
		t.Fatalf("the final heartbeat did not carry recording.stop: %+v", last)
	}
}

// I3: when the recorder finalizes quickly but the upload leg eats the whole
// work budget (slow network), FinalFlush must still receive a FRESH context:
// the old code passed the expired budgetCtx and the recording.stop event was
// lost. The heartbeat budget is reserved inside shutdownBudget, never added.
func TestRecordingsLeg_FlushFinalSendsTheFinalHeartbeatWhenUploadConsumesTheBudget(t *testing.T) {
	oldBudget, oldReserve := shutdownBudget, finalHeartbeatBudget
	shutdownBudget = 400 * time.Millisecond
	finalHeartbeatBudget = 200 * time.Millisecond
	t.Cleanup(func() { shutdownBudget, finalHeartbeatBudget = oldBudget, oldReserve })

	var mu sync.Mutex
	var heartbeatBodies []map[string]any

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/internal/agent/token":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"token": "tok"}})
		case "/api/v1/internal/agent/heartbeat":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			heartbeatBodies = append(heartbeatBodies, body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	buf := &audit.Buffer{}
	buf.Add(audit.InVmEvent{Type: audit.EventRecording, Action: "stop", Filename: "s1-1798065964.mp4"})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s1-1798065964.mp4"), []byte("segment"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "s1-1798065964.mp4"), old, old); err != nil {
		t.Fatal(err)
	}
	uploader := &recordingupload.Uploader{
		APIBase: backend.URL,
		Dir:     dir,
		Session: "s1",
		Token:   func() string { return "tok" },
		// Blocks longer than the whole shutdown budget.
		Client: &http.Client{Transport: slowRoundTripper{delay: 500 * time.Millisecond}},
	}

	runner := heartbeat.NewRunner(heartbeat.Config{
		APIBase:      backend.URL,
		Namespace:    "vdi-test",
		Name:         "s1",
		Secret:       "s3cr3t",
		EventsSource: func() []audit.InVmEvent { return buf.Drain() },
	})

	// Recorder already returned: finalized=true, so the upload leg runs and
	// consumes (and overruns) the work budget.
	leg := &recordingsLeg{uploader: uploader, runner: runner}

	start := time.Now()
	leg.flushFinal(context.Background())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("flushFinal took %v, want it bounded by the budget", elapsed)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(heartbeatBodies) == 0 {
		t.Fatal("no final heartbeat was sent after the slow upload consumed the budget: the accumulated events were lost")
	}
	last := heartbeatBodies[len(heartbeatBodies)-1]
	events, _ := last["events"].([]any)
	var sawStop bool
	for _, raw := range events {
		ev, _ := raw.(map[string]any)
		if ev["type"] == audit.EventRecording && ev["action"] == "stop" {
			sawStop = true
		}
	}
	if !sawStop {
		t.Fatalf("the final heartbeat did not carry recording.stop: %+v", last)
	}
}

// The heartbeat reserve is taken INSIDE shutdownBudget: with the production
// values the work leg must be bounded by shutdownBudget - finalHeartbeatBudget,
// so the total envelope stays at 15 s (spec §3), not 17 s.
func TestRecordingsLeg_HeartbeatBudgetIsReservedInsideTheShutdownBudget(t *testing.T) {
	oldBudget, oldReserve := shutdownBudget, finalHeartbeatBudget
	shutdownBudget = 400 * time.Millisecond
	finalHeartbeatBudget = 250 * time.Millisecond
	t.Cleanup(func() { shutdownBudget, finalHeartbeatBudget = oldBudget, oldReserve })

	// The uploader blocks well past the work budget (150 ms); a recorder that
	// never returns exercises the same work deadline.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s1-1798065964.mp4"), []byte("segment"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "s1-1798065964.mp4"), old, old); err != nil {
		t.Fatal(err)
	}
	uploader := &recordingupload.Uploader{
		APIBase: "http://backend.invalid",
		Dir:     dir,
		Session: "s1",
		Token:   func() string { return "tok" },
		Client:  &http.Client{Transport: slowRoundTripper{delay: 500 * time.Millisecond}},
	}

	leg := &recordingsLeg{uploader: uploader}
	leg.recorderWG.Add(1) // recorder never returns

	start := time.Now()
	leg.flushFinal(context.Background())
	elapsed := time.Since(start)
	// Work leg gets 150 ms; the recorder wait must stop there instead of
	// waiting for the whole 400 ms budget.
	if elapsed > 300*time.Millisecond {
		t.Fatalf("flushFinal work leg waited %v, want it bounded by shutdownBudget-finalHeartbeatBudget (150 ms)", elapsed)
	}
}
