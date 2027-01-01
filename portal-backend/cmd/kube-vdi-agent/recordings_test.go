package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/agent/heartbeat"
	"kube-vdi/backend/internal/agent/recordingupload"
	"kube-vdi/backend/internal/agent/selkiesconfig"
	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/desktop/selkies"
)

// newUploader builds an uploader wired on the fake backend, with the same
// credential the heartbeat leg uses.
func newUploader(apiBase, dir, session string) *recordingupload.Uploader {
	return &recordingupload.Uploader{
		APIBase: apiBase,
		Dir:     dir,
		Session: session,
		Token:   func() string { return "tok" },
		Client:  &http.Client{Timeout: 2 * time.Second},
	}
}

// --- chantier 3: câblage de la jambe d'enregistrement dans l'agent ---

func TestStartRecordingsLeg_NoLegOnKasmVNCOrBatch(t *testing.T) {
	cases := map[string]Config{
		"kasmvnc": {
			Stack:     desktop.StackKasmVNC,
			Heartbeat: heartbeat.Config{ApplyKasmConfig: func(heartbeat.KasmConfig) error { return nil }},
		},
		"batch": {
			Stack:     desktop.StackSelkies,
			BatchMode: true,
			Heartbeat: heartbeat.Config{ApplyKasmConfig: func(heartbeat.KasmConfig) error { return nil }},
		},
		"no apply seam": {
			Stack: desktop.StackSelkies,
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			c := cfg
			if leg := startRecordingsLeg(context.Background(), &c); leg != nil {
				t.Fatalf("startRecordingsLeg returned a leg on %s, want nil (no recorder on that stack)", name)
			}
		})
	}
}

// The recording leg must wrap ApplyKasmConfig (not replace it) and push the
// GPO recordingEnabled state to the recorder on every heartbeat.
func TestStartRecordingsLeg_WrapsApplyAndPushesDesiredState(t *testing.T) {
	var applied int
	cfg := Config{
		Stack: desktop.StackSelkies,
		Heartbeat: heartbeat.Config{
			APIBase: "http://backend.invalid",
			Name:    "s1",
			ApplyKasmConfig: func(heartbeat.KasmConfig) error {
				applied++
				return nil
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	leg := startRecordingsLeg(ctx, &cfg)
	if leg == nil {
		t.Fatal("startRecordingsLeg returned nil on the selkies stack")
	}
	if cfg.Heartbeat.ApplyKasmConfig == nil {
		t.Fatal("ApplyKasmConfig was dropped")
	}

	if err := cfg.Heartbeat.ApplyKasmConfig(heartbeat.KasmConfig{SelkiesMasterToken: "m", RecordingEnabled: false}); err != nil {
		t.Fatalf("wrapped ApplyKasmConfig: %v", err)
	}
	if applied != 1 {
		t.Errorf("base ApplyKasmConfig calls = %d, want 1 (the wrapper must delegate)", applied)
	}
	if leg.recorder == nil {
		t.Fatal("the recorder was not started after the first successful apply")
	}
	if leg.recorder.Desired() {
		t.Error("Desired() = true, want false (recordingEnabled=false was not pushed)")
	}
	if err := cfg.Heartbeat.ApplyKasmConfig(heartbeat.KasmConfig{SelkiesMasterToken: "m", RecordingEnabled: true}); err != nil {
		t.Fatalf("second ApplyKasmConfig: %v", err)
	}
	if !leg.recorder.Desired() {
		t.Error("Desired() = false after a hot toggle to true")
	}
	if applied != 2 {
		t.Errorf("base ApplyKasmConfig calls = %d, want 2", applied)
	}
}

func TestStartRecordingsLeg_KeepsTheOriginalApplyError(t *testing.T) {
	cfg := Config{
		Stack: desktop.StackSelkies,
		Heartbeat: heartbeat.Config{
			Name:            "s1",
			ApplyKasmConfig: func(heartbeat.KasmConfig) error { return fmt.Errorf("apply failed") },
		},
	}
	leg := startRecordingsLeg(context.Background(), &cfg)
	if err := cfg.Heartbeat.ApplyKasmConfig(heartbeat.KasmConfig{}); err == nil {
		t.Fatal("wrapped ApplyKasmConfig swallowed the base error")
	}
	if leg.recorder != nil {
		t.Error("the recorder started despite a failed apply")
	}
}

// The heartbeat loop uses Runner.cfg (a value copy taken at NewRunner time):
// the wrapped ApplyKasmConfig must be part of THAT config, otherwise the
// loop calls the original seam and the recorder never starts in production.
func TestStartRecordingsLeg_RunnerConfigDrivesTheRecorder(t *testing.T) {
	var applied int
	cfg := Config{
		Stack: desktop.StackSelkies,
		Heartbeat: heartbeat.Config{
			APIBase: "http://backend.invalid",
			Name:    "s1",
			ApplyKasmConfig: func(heartbeat.KasmConfig) error {
				applied++
				return nil
			},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	leg := startRecordingsLeg(ctx, &cfg)
	if leg == nil || leg.runner == nil {
		t.Fatal("startRecordingsLeg did not build the heartbeat runner")
	}
	apply := leg.runner.Config().ApplyKasmConfig
	if apply == nil {
		t.Fatal("the runner config carries no ApplyKasmConfig")
	}
	if err := apply(heartbeat.KasmConfig{SelkiesMasterToken: "m", RecordingEnabled: false}); err != nil {
		t.Fatalf("runner ApplyKasmConfig: %v", err)
	}
	if applied != 1 {
		t.Errorf("base ApplyKasmConfig calls = %d, want 1", applied)
	}
	if leg.recorder == nil {
		t.Fatal("the recorder was not started through the runner's config")
	}
	if leg.recorder.Desired() {
		t.Error("Desired() = true, want false for a first heartbeat with recordingEnabled=false")
	}
}

// The final flush must upload the finalized segment and then send one last
// heartbeat carrying the recording.stop event.
func TestRecordingsLeg_FlushFinalUploadsThenSendsTheLastHeartbeat(t *testing.T) {
	var mu sync.Mutex
	var uploads []string
	var heartbeatBodies []map[string]any

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/internal/agent/token":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"token": "tok"}})
		case r.URL.Path == "/api/v1/internal/agent/heartbeat":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			heartbeatBodies = append(heartbeatBodies, body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		case r.URL.Path == "/api/v1/internal/agent/recordings":
			mu.Lock()
			uploads = append(uploads, r.Header.Get("X-VDI-Recording-Filename"))
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"key": "k"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	// Fake Selkies operator API: the DELETE finalizes the segment and emits
	// recording.stop through the webhook buffer, exactly as the real server.
	selkiesSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/health"):
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/api/recording") && r.Method == http.MethodGet:
			fmt.Fprint(w, `{"active":true}`)
		case strings.HasSuffix(r.URL.Path, "/api/recording") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer selkiesSrv.Close()

	buf := &audit.Buffer{}
	dir := t.TempDir()
	name := "s1-1798065964.mp4"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("final-segment"), 0o600); err != nil {
		t.Fatal(err)
	}

	recorder := &selkiesconfig.Recorder{
		Client: &selkies.Client{
			Origin:      selkiesSrv.URL,
			Subfolder:   "/api/v1/vdi-sessions/s1/vnc",
			MasterToken: "m",
			HTTP:        selkiesSrv.Client(),
		},
		Dir:       dir,
		Session:   "s1",
		Interval:  10 * time.Millisecond,
		Events:    buf,
		FlushWait: 100 * time.Millisecond,
	}
	recorder.SetDesired(true)
	// The real recorder finalizes through DELETE and reports the segment; the
	// fake server above returns 200 without emitting the webhook, so the
	// flush's bounded wait elapses and the segment is still reported.
	uploader := newUploader(backend.URL, dir, "s1")
	recorder.OnFinalized = uploader.Notify
	uploader.ActiveName = func() (string, bool) { return recorder.ActiveName() }

	runner := heartbeat.NewRunner(heartbeat.Config{
		APIBase:      backend.URL,
		Namespace:    "vdi-test",
		Name:         "s1",
		Secret:       "s3cr3t",
		EventsSource: func() []audit.InVmEvent { return buf.Drain() },
	})

	leg := &recordingsLeg{recorder: recorder, uploader: uploader, runner: runner}
	leg.recorderWG.Add(1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { defer leg.recorderWG.Done(); _ = recorder.Run(ctx) }()

	// The recording.stop event arrives once the segment is finalized.
	go func() {
		time.Sleep(20 * time.Millisecond)
		buf.Add(audit.InVmEvent{Type: audit.EventRecording, Action: "stop", Filename: name})
	}()

	cancel()
	leg.flushFinal(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(uploads) != 1 || uploads[0] != name {
		t.Fatalf("uploads = %v, want the finalized segment %q", uploads, name)
	}
	if len(heartbeatBodies) == 0 {
		t.Fatal("no final heartbeat was sent")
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

func TestRecordingsLeg_FlushFinalIsBounded(t *testing.T) {
	// A recorder that never returns must not keep the agent alive: the flush
	// budget elapses and flushFinal returns.
	old := shutdownBudget
	shutdownBudget = 300 * time.Millisecond
	t.Cleanup(func() { shutdownBudget = old })

	leg := &recordingsLeg{}
	leg.recorderWG.Add(1)
	start := time.Now()
	leg.flushFinal(context.Background())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("flushFinal took %v, want it bounded by the budget", elapsed)
	}
}

func TestRecordingsLeg_FlushFinalOnNilLegIsANoOp(t *testing.T) {
	var leg *recordingsLeg
	leg.flushFinal(context.Background()) // must not panic
}
