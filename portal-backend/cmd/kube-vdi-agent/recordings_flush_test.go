package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/agent/heartbeat"
)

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
