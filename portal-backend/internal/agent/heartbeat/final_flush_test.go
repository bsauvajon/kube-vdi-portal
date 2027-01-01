package heartbeat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
)

// --- chantier 3: recordingEnabled transport + final flush ---

func TestHeartbeat_DecodesRecordingEnabled(t *testing.T) {
	var mu sync.Mutex
	var got DesktopConfig

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.Resolution = "1920x1080"
			hr.Data.SessionOptions.RecordingEnabled = false
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyDesktopConfig: func(kc DesktopConfig) error {
			mu.Lock()
			got = kc
			mu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, cfg); close(done) }()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return got.Resolution != "" })
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if got.RecordingEnabled {
		t.Errorf("RecordingEnabled = true, want false (decoded from sessionOptions)")
	}
}

// A backend that predates chantier 3 sends no recordingEnabled field at all:
// the zero value (false) must not silently disable recording, so the agent
// treats a missing field as "unknown" and keeps its current behaviour. The
// decoder therefore exposes the raw value and the caller decides.
func TestHeartbeat_AbsentRecordingEnabledDecodesFalse(t *testing.T) {
	var mu sync.Mutex
	var got DesktopConfig

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			w.WriteHeader(http.StatusOK)
			// Deliberately the pre-chantier-3 shape, with no sessionOptions.
			_, _ = w.Write([]byte(`{"data":{"clipboardEnabled":true,"posixUid":1000,"posixGid":1000,"resolution":"1920x1080"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyDesktopConfig: func(kc DesktopConfig) error {
			mu.Lock()
			got = kc
			mu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, cfg); close(done) }()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return got.Resolution != "" })
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if got.RecordingEnabled {
		t.Errorf("RecordingEnabled = true for an absent field, want the zero value")
	}
}

// The final flush must send one last heartbeat carrying the accumulated
// events (recording.stop in particular) and the applied policy hash, without
// applying anything.
func TestRunner_FinalFlushSendsAccumulatedEventsAndPolicyHash(t *testing.T) {
	var mu sync.Mutex
	var bodies []heartbeatRequest
	var hadBody []bool
	var heartbeatCalls int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			mu.Lock()
			heartbeatCalls++
			var req heartbeatRequest
			if r.ContentLength != 0 {
				hadBody = append(hadBody, true)
				_ = json.NewDecoder(r.Body).Decode(&req)
			} else {
				hadBody = append(hadBody, false)
			}
			bodies = append(bodies, req)
			mu.Unlock()
			w.Header().Set("X-Agent-Token", "jwt-2")
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var buf audit.Buffer
	cfg := Config{
		APIBase:            srv.URL,
		Namespace:          "vdi-brice",
		Name:               "session-test",
		Secret:             "s3cr3t",
		ApplyDesktopConfig: func(DesktopConfig) error { return nil },
		EventsSource:       func() []audit.InVmEvent { return buf.Drain() },
		interval:           10 * time.Millisecond,
	}

	runner := NewRunner(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { runner.Run(ctx); close(done) }()

	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return heartbeatCalls >= 2
	})
	cancel()
	<-done

	// The recording.stop event emitted at shutdown must reach the backend.
	buf.Add(audit.InVmEvent{Type: audit.EventRecording, Action: "stop", Filename: "s1-1798065964.mp4"})

	flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer flushCancel()
	if err := runner.FinalFlush(flushCtx); err != nil {
		t.Fatalf("FinalFlush() error = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	last := bodies[len(bodies)-1]
	if !hadBody[len(hadBody)-1] {
		t.Fatal("the final flush carried no body")
	}
	if last.AppliedPolicyHash != "hash-1" {
		t.Errorf("final flush appliedPolicyHash = %q, want hash-1", last.AppliedPolicyHash)
	}
	var sawStop bool
	for _, e := range last.Events {
		if e.Type == audit.EventRecording && e.Action == "stop" {
			sawStop = true
		}
	}
	if !sawStop {
		t.Fatalf("the final flush did not carry the recording.stop event: %+v", last.Events)
	}
}

func TestRunner_FinalFlushIsBoundedByItsContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := runner.FinalFlush(ctx); err == nil {
		t.Fatal("FinalFlush() error = nil, want a timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("FinalFlush took %v, want it bounded by its context", elapsed)
	}
}

func TestRunner_TokenAndRecoverCredential(t *testing.T) {
	var tokenCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != tokenPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		tokenCalls++
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
			Token string `json:"token"`
		}{Token: "jwt-" + string(rune('0'+tokenCalls))}})
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
	})
	if runner.Token() != "" {
		t.Errorf("Token() = %q before any poll, want empty", runner.Token())
	}
	if err := runner.RecoverCredential(context.Background()); err != nil {
		t.Fatalf("RecoverCredential() error = %v", err)
	}
	if runner.Token() == "" {
		t.Error("Token() is empty after RecoverCredential")
	}
}
