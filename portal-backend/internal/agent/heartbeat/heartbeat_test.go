package heartbeat

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
)

func TestRun_RecoversTokenSendsHeartbeatAndAppliesClipboardAndKasmConfig(t *testing.T) {
	var tokenCalls, heartbeatCalls atomic.Int32
	var clipboardMu sync.Mutex
	var clipboardValues []bool
	var clipboardUIDs, clipboardGIDs []int64
	var kasmMu sync.Mutex
	var kasmValues []KasmConfig
	var authMu sync.Mutex
	var authHeaders []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			tokenCalls.Add(1)
			var req tokenRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Namespace != "vdi-brice" || req.Name != "session-test" || req.Secret != "s3cr3t" {
				t.Errorf("unexpected token request: %+v", req)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})

		case heartbeatPath:
			heartbeatCalls.Add(1)
			authMu.Lock()
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			authMu.Unlock()
			w.Header().Set("X-Agent-Token", "jwt-2")
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.ClipboardEnabled = true
			hr.Data.PosixUID = 2000
			hr.Data.PosixGID = 2000
			hr.Data.VncPassword = "s3cret"
			hr.Data.Resolution = "1920x1080"
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)

		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyClipboard: func(enabled bool, uid, gid int64) error {
			clipboardMu.Lock()
			clipboardValues = append(clipboardValues, enabled)
			clipboardUIDs = append(clipboardUIDs, uid)
			clipboardGIDs = append(clipboardGIDs, gid)
			clipboardMu.Unlock()
			return nil
		},
		ApplyKasmConfig: func(kc KasmConfig) error {
			kasmMu.Lock()
			kasmValues = append(kasmValues, kc)
			kasmMu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return tokenCalls.Load() >= 1 && heartbeatCalls.Load() >= 2 })
	cancel()
	<-done

	clipboardMu.Lock()
	if len(clipboardValues) == 0 || !clipboardValues[0] {
		t.Fatalf("expected clipboard applied with true, got %v", clipboardValues)
	}
	if len(clipboardUIDs) == 0 || clipboardUIDs[0] != 2000 || clipboardGIDs[0] != 2000 {
		t.Fatalf("expected clipboard applied with uid/gid 2000/2000, got uids=%v gids=%v", clipboardUIDs, clipboardGIDs)
	}
	clipboardMu.Unlock()

	kasmMu.Lock()
	want := KasmConfig{PosixUID: 2000, PosixGID: 2000, VncPassword: "s3cret", Resolution: "1920x1080", ClipboardEnabled: true}
	if len(kasmValues) == 0 || kasmValues[0] != want {
		t.Fatalf("expected KasmVNC config applied with %+v, got %v", want, kasmValues)
	}
	kasmMu.Unlock()

	authMu.Lock()
	defer authMu.Unlock()
	if len(authHeaders) == 0 || authHeaders[0] != "Bearer jwt-1" {
		t.Fatalf("expected first heartbeat to present the recovered token, got %v", authHeaders)
	}
	for _, h := range authHeaders[1:] {
		if h != "Bearer jwt-2" {
			t.Fatalf("expected subsequent heartbeats to present the rotated token, got %v", authHeaders)
		}
	}
}

func TestRun_FallsBackToRecoveryOn401(t *testing.T) {
	var tokenCalls atomic.Int32
	var rejectNext atomic.Bool
	rejectNext.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			n := tokenCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: fmt.Sprintf("jwt-%d", n)}})

		case heartbeatPath:
			if rejectNext.Load() {
				rejectNext.Store(false)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(heartbeatResponse{})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		interval:  10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	// One 401 must force a second /token call (recovery) before succeeding.
	waitFor(t, func() bool { return tokenCalls.Load() >= 2 })
	cancel()
	<-done
}

// TestRun_PollFailureNeverAppliesKasmConfig covers AC6: a heartbeat poll that
// fails (a transient non-200/non-401 response) must never invoke
// ApplyKasmConfig - the last-known-good applied config is left untouched, no
// "revert to zero-value" path exists.
func TestRun_PollFailureNeverAppliesKasmConfig(t *testing.T) {
	var heartbeatCalls atomic.Int32
	var kasmMu sync.Mutex
	var kasmCallCount int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyKasmConfig: func(KasmConfig) error {
			kasmMu.Lock()
			kasmCallCount++
			kasmMu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 2 })
	cancel()
	<-done

	kasmMu.Lock()
	defer kasmMu.Unlock()
	if kasmCallCount != 0 {
		t.Fatalf("expected ApplyKasmConfig to never be called on a failed poll, got %d calls", kasmCallCount)
	}
}

// TestRun_ReportsAppliedPolicyHashOnlyAfterSuccessfulApply covers Task 5:
// the hash from a heartbeat response must only be echoed back on the next
// request's body once ApplyClipboard has confirmed the policy is live; the
// cold-start request must carry no body at all.
func TestRun_ReportsAppliedPolicyHashOnlyAfterSuccessfulApply(t *testing.T) {
	var heartbeatCalls atomic.Int32
	var bodyMu sync.Mutex
	var bodies []heartbeatRequest
	var hadBody []bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			var req heartbeatRequest
			bodyMu.Lock()
			if r.ContentLength == 0 {
				hadBody = append(hadBody, false)
			} else {
				_ = json.NewDecoder(r.Body).Decode(&req)
				hadBody = append(hadBody, true)
			}
			bodies = append(bodies, req)
			bodyMu.Unlock()
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyClipboard: func(enabled bool, uid, gid int64) error {
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 3 })
	cancel()
	<-done

	bodyMu.Lock()
	defer bodyMu.Unlock()
	if len(hadBody) < 3 {
		t.Fatalf("expected at least 3 heartbeat requests, got %d", len(hadBody))
	}
	if hadBody[0] {
		t.Fatalf("expected cold-start heartbeat to carry no body, got %+v", bodies[0])
	}
	if !hadBody[1] || bodies[1].AppliedPolicyHash != "hash-1" {
		t.Fatalf("expected second heartbeat to report the first response's policyHash, got hadBody=%v body=%+v", hadBody[1], bodies[1])
	}
}

// TestRun_NeverReportsPolicyHashWhenApplyClipboardFails covers the story's
// explicit requirement: never report a hash for a policy that failed to
// apply, since a false "Synchronise" is worse than none.
func TestRun_NeverReportsPolicyHashWhenApplyClipboardFails(t *testing.T) {
	var heartbeatCalls atomic.Int32
	var bodyMu sync.Mutex
	var sawNonEmptyHash bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			var req heartbeatRequest
			if r.ContentLength != 0 {
				_ = json.NewDecoder(r.Body).Decode(&req)
			}
			bodyMu.Lock()
			if req.AppliedPolicyHash != "" {
				sawNonEmptyHash = true
			}
			bodyMu.Unlock()
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyClipboard: func(enabled bool, uid, gid int64) error {
			return fmt.Errorf("kasmvncconfig unreachable")
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 3 })
	cancel()
	<-done

	bodyMu.Lock()
	defer bodyMu.Unlock()
	if sawNonEmptyHash {
		t.Fatal("expected appliedPolicyHash to never be sent when ApplyClipboard always fails")
	}
}

// TestRun_DecodesAndAppliesGitAccess covers CAP-25 step 5: gitAccess is
// decoded off the heartbeat response and handed to ApplyGitAccess verbatim.
func TestRun_DecodesAndAppliesGitAccess(t *testing.T) {
	var heartbeatCalls atomic.Int32
	var gitMu sync.Mutex
	var gitValues []GitAccess

	expiresAt := "2026-08-28T10:15:00Z"
	wantExpiresAt, _ := time.Parse(time.RFC3339, expiresAt)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.Resolution = "1920x1080"
			hr.Data.GitAccess.Active = true
			hr.Data.GitAccess.Username = "vdi-brice"
			hr.Data.GitAccess.Token = "deadbeef"
			hr.Data.GitAccess.ExpiresAt = expiresAt
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyGitAccess: func(ga GitAccess) error {
			gitMu.Lock()
			gitValues = append(gitValues, ga)
			gitMu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 1 })
	cancel()
	<-done

	gitMu.Lock()
	defer gitMu.Unlock()
	if len(gitValues) == 0 {
		t.Fatalf("expected ApplyGitAccess to be called at least once")
	}
	got := gitValues[0]
	if !got.Active || got.Username != "vdi-brice" || got.Token != "deadbeef" || !got.ExpiresAt.Equal(wantExpiresAt) {
		t.Fatalf("ApplyGitAccess got %+v, want Active=true Username=vdi-brice Token=deadbeef ExpiresAt=%v", got, wantExpiresAt)
	}
}

// TestRun_PollFailureNeverAppliesGitAccess mirrors
// TestRun_PollFailureNeverAppliesKasmConfig: a transport/5xx failure must
// never call ApplyGitAccess, or a network blip could erase a still-valid
// cached credential (AC6-style resilience).
func TestRun_PollFailureNeverAppliesGitAccess(t *testing.T) {
	var heartbeatCalls atomic.Int32
	var gitMu sync.Mutex
	var gitCallCount int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyGitAccess: func(GitAccess) error {
			gitMu.Lock()
			gitCallCount++
			gitMu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 2 })
	cancel()
	<-done

	gitMu.Lock()
	defer gitMu.Unlock()
	if gitCallCount != 0 {
		t.Fatalf("expected ApplyGitAccess to never be called on a failed poll, got %d calls", gitCallCount)
	}
}

// TestRun_ApplyGitAccessErrorIsNonFatal covers AC6-style resilience: a
// failing ApplyGitAccess (e.g. tmpfs write failure) must not stop the
// heartbeat loop.
func TestRun_ApplyGitAccessErrorIsNonFatal(t *testing.T) {
	var heartbeatCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.GitAccess.Active = true
			hr.Data.GitAccess.Token = "deadbeef"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:        srv.URL,
		Namespace:      "vdi-brice",
		Name:           "session-test",
		Secret:         "s3cr3t",
		ApplyGitAccess: func(GitAccess) error { return fmt.Errorf("simulated apply failure") },
		interval:       10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 3 })
	cancel()
	<-done
}

// TestRun_GitAccessAbsentFromResponseDefaultsInactive covers backward
// compatibility with a backend that predates gitAccess: an older response
// shape decodes to the zero GitAccess{}, i.e. Active=false, never a panic.
func TestRun_GitAccessAbsentFromResponseDefaultsInactive(t *testing.T) {
	var heartbeatCalls atomic.Int32
	var gitMu sync.Mutex
	var gitValues []GitAccess

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			// Deliberately writes the pre-CAP-25 response shape, with no
			// gitAccess field at all.
			_, _ = w.Write([]byte(`{"data":{"clipboardEnabled":true,"posixUid":1000,"posixGid":1000,"resolution":"1920x1080"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyGitAccess: func(ga GitAccess) error {
			gitMu.Lock()
			gitValues = append(gitValues, ga)
			gitMu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()

	waitFor(t, func() bool { return heartbeatCalls.Load() >= 1 })
	cancel()
	<-done

	gitMu.Lock()
	defer gitMu.Unlock()
	if len(gitValues) == 0 {
		t.Fatalf("expected ApplyGitAccess to still be called")
	}
	if gitValues[0].Active {
		t.Fatalf("expected Active=false when the response has no gitAccess field, got %+v", gitValues[0])
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}

// --- SNDS §7 phase 2 (#23): trace events piggyback ---

func runHeartbeatWithEvents(t *testing.T, cfg Config, capture *[]heartbeatRequest) (tokenCalls, heartbeatCalls *atomic.Int32) {
	t.Helper()
	tokenCalls = &atomic.Int32{}
	heartbeatCalls = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			tokenCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			heartbeatCalls.Add(1)
			var req heartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			*capture = append(*capture, req)
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfg.APIBase = srv.URL
	cfg.Namespace = "vdi-ev"
	cfg.Name = "sess"
	cfg.Secret = "s3cr3t"
	cfg.interval = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()
	waitFor(t, func() bool { return heartbeatCalls.Load() >= 2 })
	cancel()
	<-done
	return tokenCalls, heartbeatCalls
}

func TestRun_SendsCollectedEvents(t *testing.T) {
	var captured []heartbeatRequest
	runHeartbeatWithEvents(t, Config{
		EventsSource: func() []audit.InVmEvent {
			return []audit.InVmEvent{{Type: audit.EventExec, Binary: "ls"}}
		},
	}, &captured)
	found := false
	for _, req := range captured {
		for _, e := range req.Events {
			if e.Type == audit.EventExec && e.Binary == "ls" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("no heartbeat carried the exec event: %+v", captured)
	}
}

func TestRun_NilSourceSendsNoEventsField(t *testing.T) {
	var captured []heartbeatRequest
	runHeartbeatWithEvents(t, Config{}, &captured)
	if len(captured) == 0 {
		t.Fatal("no heartbeat captured")
	}
	for _, req := range captured {
		if len(req.Events) != 0 {
			t.Fatalf("nil source produced events: %+v", req.Events)
		}
	}
}

func TestRun_PanickingSourceNeverBreaksTick(t *testing.T) {
	var captured []heartbeatRequest
	_, hb := runHeartbeatWithEvents(t, Config{
		EventsSource: func() []audit.InVmEvent { panic("collector boom") },
	}, &captured)
	if hb.Load() < 2 {
		t.Fatalf("heartbeats stopped after source panic: %d", hb.Load())
	}
}

func TestCollectEvents_CapsAtMax(t *testing.T) {
	var big []audit.InVmEvent
	for i := 0; i < audit.MaxEventsPerHeartbeat+50; i++ {
		big = append(big, audit.InVmEvent{Type: audit.EventExec})
	}
	if got := collectEvents(func() []audit.InVmEvent { return big }); len(got) != audit.MaxEventsPerHeartbeat {
		t.Fatalf("len = %d, want %d", len(got), audit.MaxEventsPerHeartbeat)
	}
	if got := collectEvents(nil); len(got) != 0 {
		t.Fatalf("nil source = %d events, want 0", len(got))
	}
}

// End-to-end canal test (§3.4): a pre-filled audit.Buffer drains through
// the heartbeat leg to a backend-like server, exactly once.
func TestHeartbeatCarriesBufferedAuditEvents(t *testing.T) {
	var mu sync.Mutex
	var received [][]audit.InVmEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			var req heartbeatRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			received = append(received, req.Events)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(heartbeatResponse{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var buf audit.Buffer
	buf.Add(audit.InVmEvent{Type: audit.EventClipboard, Direction: "out", Bytes: 7})
	buf.Add(audit.InVmEvent{Type: audit.EventExec, Binary: "ls"})

	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-ev",
		Name:      "sess",
		Secret:    "s3cr3t",
		EventsSource: func() []audit.InVmEvent {
			return buf.Drain()
		},
		interval: 10 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(received) >= 3
	})
	cancel()
	<-done

	total := 0
	for _, batch := range received {
		total += len(batch)
	}
	if total != 2 {
		t.Fatalf("server received %d events total, want exactly 2 (drained once): %+v", total, received)
	}
	if buf.Len() != 0 {
		t.Fatalf("buffer not drained, len=%d", buf.Len())
	}
}

// --- Chantier 2: sessionOptions transport and Selkies policy ack ---

func TestHeartbeat_DecodesSessionOptionsIntoKasmConfig(t *testing.T) {
	var hbCalls atomic.Int32
	var mu sync.Mutex
	var got KasmConfig

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			hbCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.ClipboardEnabled = false
			hr.Data.PosixUID = 2000
			hr.Data.PosixGID = 2001
			hr.Data.VncPassword = "vnc"
			hr.Data.Resolution = "1920x1080"
			hr.Data.SelkiesMasterToken = "master"
			hr.Data.PolicyHash = "hash-1"
			hr.Data.SessionOptions.PrintingEnabled = true
			hr.Data.SessionOptions.MicrophoneEnabled = false
			hr.Data.SessionOptions.WebcamEnabled = true
			hr.Data.SessionOptions.AudioEnabled = false
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		ApplyKasmConfig: func(kc KasmConfig) error {
			mu.Lock()
			got = kc
			mu.Unlock()
			return nil
		},
		interval: 10 * time.Millisecond,
	}
	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()
	waitFor(t, func() bool { return hbCalls.Load() >= 1 })
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	want := KasmConfig{
		PosixUID:           2000,
		PosixGID:           2001,
		VncPassword:        "vnc",
		Resolution:         "1920x1080",
		SelkiesMasterToken: "master",
		ClipboardEnabled:   false,
		PrintingEnabled:    true,
		MicrophoneEnabled:  false,
		WebcamEnabled:      true,
		AudioEnabled:       false,
	}
	if got != want {
		t.Fatalf("ApplyKasmConfig got %+v, want %+v", got, want)
	}
}

func TestRun_SelkiesAckPolicyHashAfterSuccessfulKasmConfigApply(t *testing.T) {
	var hbCalls atomic.Int32
	var mu sync.Mutex
	var bodies []heartbeatRequest
	var hadBody []bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			hbCalls.Add(1)
			var req heartbeatRequest
			mu.Lock()
			if r.ContentLength == 0 {
				hadBody = append(hadBody, false)
			} else {
				_ = json.NewDecoder(r.Body).Decode(&req)
				hadBody = append(hadBody, true)
			}
			bodies = append(bodies, req)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		APIBase:   srv.URL,
		Namespace: "vdi-brice",
		Name:      "session-test",
		Secret:    "s3cr3t",
		// Selkies stack: ApplyClipboard is nil, the policy rides ApplyKasmConfig.
		ApplyClipboard:  nil,
		ApplyKasmConfig: func(KasmConfig) error { return nil },
		interval:        10 * time.Millisecond,
	}
	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()
	waitFor(t, func() bool { return hbCalls.Load() >= 3 })
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(hadBody) < 3 {
		t.Fatalf("expected at least 3 heartbeat requests, got %d", len(hadBody))
	}
	if hadBody[0] {
		t.Fatalf("expected cold-start heartbeat to carry no body, got %+v", bodies[0])
	}
	if !hadBody[1] || bodies[1].AppliedPolicyHash != "hash-1" {
		t.Fatalf("expected second heartbeat to report policyHash after successful ApplyKasmConfig, got hadBody=%v body=%+v", hadBody[1], bodies[1])
	}
}

func TestRun_SelkiesNeverReportsPolicyHashWhenKasmConfigApplyFails(t *testing.T) {
	var hbCalls atomic.Int32
	var mu sync.Mutex
	var sawNonEmptyHash bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			hbCalls.Add(1)
			var req heartbeatRequest
			if r.ContentLength != 0 {
				_ = json.NewDecoder(r.Body).Decode(&req)
			}
			mu.Lock()
			if req.AppliedPolicyHash != "" {
				sawNonEmptyHash = true
			}
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		APIBase:         srv.URL,
		Namespace:       "vdi-brice",
		Name:            "session-test",
		Secret:          "s3cr3t",
		ApplyClipboard:  nil,
		ApplyKasmConfig: func(KasmConfig) error { return fmt.Errorf("selkiesconfig apply failed") },
		interval:        10 * time.Millisecond,
	}
	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()
	waitFor(t, func() bool { return hbCalls.Load() >= 3 })
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if sawNonEmptyHash {
		t.Fatal("expected appliedPolicyHash to never be sent when ApplyKasmConfig always fails")
	}
}

// KasmVNC path unchanged: both callbacks are wired and the acknowledgement
// still requires ApplyClipboard to succeed, even if ApplyKasmConfig succeeds.
func TestRun_KasmVncPathAckStillRequiresApplyClipboardSuccess(t *testing.T) {
	var hbCalls atomic.Int32
	var mu sync.Mutex
	var sawNonEmptyHash bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenPath:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(tokenResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "jwt-1"}})
		case heartbeatPath:
			hbCalls.Add(1)
			var req heartbeatRequest
			if r.ContentLength != 0 {
				_ = json.NewDecoder(r.Body).Decode(&req)
			}
			mu.Lock()
			if req.AppliedPolicyHash != "" {
				sawNonEmptyHash = true
			}
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			var hr heartbeatResponse
			hr.Data.PolicyHash = "hash-1"
			_ = json.NewEncoder(w).Encode(hr)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		APIBase:         srv.URL,
		Namespace:       "vdi-brice",
		Name:            "session-test",
		Secret:          "s3cr3t",
		ApplyClipboard:  func(bool, int64, int64) error { return fmt.Errorf("clipboard apply failed") },
		ApplyKasmConfig: func(KasmConfig) error { return nil },
		interval:        10 * time.Millisecond,
	}
	done := make(chan struct{})
	go func() {
		Run(ctx, cfg)
		close(done)
	}()
	waitFor(t, func() bool { return hbCalls.Load() >= 3 })
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if sawNonEmptyHash {
		t.Fatal("KasmVNC path acked a policy hash despite ApplyClipboard failure")
	}
}
