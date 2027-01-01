package activity

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// idle returns a VisualIdle detector reporting a fixed idle duration.
func idle(d time.Duration) func(context.Context) (time.Duration, error) {
	return func(ctx context.Context) (time.Duration, error) { return d, nil }
}

// compute returns a Compute detector reporting fixed CPU/GPU activity.
func compute(cpu, gpu bool) func(context.Context) (bool, bool, error) {
	return func(ctx context.Context) (bool, bool, error) { return cpu, gpu, nil }
}

// terminal returns a TerminalActive detector reporting a fixed result.
func terminal(active bool) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) { return active, nil }
}

type capturedPost struct {
	path         string
	userID       string
	activityType string
}

// newRecordingServer returns an httptest server that records each heartbeat
// POST and replies with the given status code.
func newRecordingServer(t *testing.T, status int, posts *[]capturedPost, mu *sync.Mutex, count *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req heartbeatRequest
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		*posts = append(*posts, capturedPost{
			path:         r.URL.Path,
			userID:       r.Header.Get("X-User-Id"),
			activityType: req.ActivityType,
		})
		mu.Unlock()
		count.Add(1)
		w.WriteHeader(status)
	}))
}

func TestRun_PostsActivityTypePerSignal(t *testing.T) {
	tests := []struct {
		name           string
		visualIdle     func(context.Context) (time.Duration, error)
		compute        func(context.Context) (bool, bool, error)
		terminalActive func(context.Context) (bool, error)
		wantType       string
	}{
		{"visual input", idle(1 * time.Second), compute(false, false), terminal(false), activityInput},
		{"cpu compute", idle(5 * time.Minute), compute(true, false), terminal(false), activityCPU},
		{"gpu compute", idle(5 * time.Minute), compute(false, true), terminal(false), activityCPU},
		{"terminal process", idle(5 * time.Minute), compute(false, false), terminal(true), activityProcess},
		{"visual wins over terminal", idle(1 * time.Second), compute(false, false), terminal(true), activityInput},
		{"compute wins over terminal", idle(5 * time.Minute), compute(true, false), terminal(true), activityCPU},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var posts []capturedPost
			var count atomic.Int32
			srv := newRecordingServer(t, http.StatusOK, &posts, &mu, &count)
			defer srv.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := Config{
				APIBase:        srv.URL,
				UserID:         "brice",
				Name:           "session-test",
				VisualIdle:     tc.visualIdle,
				Compute:        tc.compute,
				TerminalActive: tc.terminalActive,
				interval:       10 * time.Millisecond,
			}

			done := make(chan struct{})
			go func() { Run(ctx, cfg); close(done) }()

			waitFor(t, func() bool { return count.Load() >= 1 })
			cancel()
			<-done

			mu.Lock()
			defer mu.Unlock()
			if len(posts) == 0 {
				t.Fatalf("expected at least one heartbeat POST")
			}
			p := posts[0]
			if p.activityType != tc.wantType {
				t.Errorf("expected activityType %q, got %q", tc.wantType, p.activityType)
			}
			if p.path != "/api/v1/vdi-sessions/session-test/heartbeat" {
				t.Errorf("unexpected path %q", p.path)
			}
			if p.userID != "brice" {
				t.Errorf("expected X-User-Id 'brice', got %q", p.userID)
			}
		})
	}
}

func TestRun_NoPostWhenAllIdle(t *testing.T) {
	var mu sync.Mutex
	var posts []capturedPost
	var count atomic.Int32
	srv := newRecordingServer(t, http.StatusOK, &posts, &mu, &count)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		APIBase:        srv.URL,
		UserID:         "brice",
		Name:           "session-test",
		VisualIdle:     idle(5 * time.Minute),
		Compute:        compute(false, false),
		TerminalActive: terminal(false),
		interval:       5 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() { Run(ctx, cfg); close(done) }()

	// Let several ticks fire, then stop and assert nothing was posted.
	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done

	if n := count.Load(); n != 0 {
		t.Fatalf("expected no heartbeat POST when all signals idle, got %d", n)
	}
}

func TestRun_DetectorErrorIsNotActive(t *testing.T) {
	var mu sync.Mutex
	var posts []capturedPost
	var count atomic.Int32
	srv := newRecordingServer(t, http.StatusOK, &posts, &mu, &count)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errDetector := func(ctx context.Context) (time.Duration, error) { return 0, io.EOF }
	cfg := Config{
		APIBase:        srv.URL,
		UserID:         "brice",
		Name:           "session-test",
		VisualIdle:     errDetector,
		Compute:        func(ctx context.Context) (bool, bool, error) { return false, false, io.EOF },
		TerminalActive: func(ctx context.Context) (bool, error) { return false, io.EOF },
		interval:       5 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() { Run(ctx, cfg); close(done) }()

	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done

	if n := count.Load(); n != 0 {
		t.Fatalf("expected detector errors to yield no POST, got %d", n)
	}
}

func TestRun_SurvivesNon2xx(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			var posts []capturedPost
			var count atomic.Int32
			srv := newRecordingServer(t, status, &posts, &mu, &count)
			defer srv.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := Config{
				APIBase:        srv.URL,
				UserID:         "brice",
				Name:           "session-test",
				VisualIdle:     idle(1 * time.Second),
				Compute:        compute(false, false),
				TerminalActive: terminal(false),
				interval:       5 * time.Millisecond,
			}

			done := make(chan struct{})
			go func() { Run(ctx, cfg); close(done) }()

			// The loop must keep posting despite the error responses.
			waitFor(t, func() bool { return count.Load() >= 2 })
			cancel()

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Run did not stop after context cancel")
			}
		})
	}
}

func TestRun_StopsOnContextCancel(t *testing.T) {
	var mu sync.Mutex
	var posts []capturedPost
	var count atomic.Int32
	srv := newRecordingServer(t, http.StatusOK, &posts, &mu, &count)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())

	cfg := Config{
		APIBase:        srv.URL,
		UserID:         "brice",
		Name:           "session-test",
		VisualIdle:     idle(1 * time.Second),
		Compute:        compute(false, false),
		TerminalActive: terminal(false),
		interval:       5 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() { Run(ctx, cfg); close(done) }()

	waitFor(t, func() bool { return count.Load() >= 1 })
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
}

// Chantier 1 review M3: Run must fall back to kasm-user when Config.Username
// is empty (KasmVNC stack / legacy sessions whose cloud-init predates
// VDI_USERNAME). VisualIdle and TerminalActive are left nil so Run wires the
// real detectors, which are observed through the exec seam.
func TestRun_EmptyUsernameFallsBackToKasmUser(t *testing.T) {
	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })

	var sudoArgvs [][]string
	execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name == "sudo" {
			sudoArgvs = append(sudoArgvs, append([]string{name}, args...))
		}
		// `true` exits 0 with empty stdout: xprintidle then fails to parse
		// (visual signal inactive) and tmux/screen report no activity, so no
		// heartbeat is posted - but every argv is still recorded.
		return exec.CommandContext(ctx, "true")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		Run(ctx, Config{
			APIBase:  "http://127.0.0.1:1",
			UserID:   "brice",
			Name:     "session-test",
			Username: "", // no VDI_USERNAME -> kasm-user fallback
			Client:   &http.Client{Timeout: 50 * time.Millisecond},
			interval: 5 * time.Millisecond,
		})
		close(done)
	}()

	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done

	if len(sudoArgvs) == 0 {
		t.Fatal("expected the terminal detectors to run at least once")
	}
	for _, argv := range sudoArgvs {
		if len(argv) < 3 || argv[1] != "-u" || argv[2] != "kasm-user" {
			t.Errorf("expected sudo -u kasm-user fallback, got %v", argv)
		}
	}
}

// Chantier 1 review M3: with a guest login set, the detectors must target it
// instead of kasm-user.
func TestRun_UsesConfiguredUsername(t *testing.T) {
	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })

	var sudoArgvs [][]string
	execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name == "sudo" {
			sudoArgvs = append(sudoArgvs, append([]string{name}, args...))
		}
		return exec.CommandContext(ctx, "true")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		Run(ctx, Config{
			APIBase:  "http://127.0.0.1:1",
			UserID:   "brice",
			Name:     "session-test",
			Username: "alice",
			Client:   &http.Client{Timeout: 50 * time.Millisecond},
			interval: 5 * time.Millisecond,
		})
		close(done)
	}()

	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done

	if len(sudoArgvs) == 0 {
		t.Fatal("expected the terminal detectors to run at least once")
	}
	for _, argv := range sudoArgvs {
		if len(argv) < 3 || argv[1] != "-u" || argv[2] != "alice" {
			t.Errorf("expected sudo -u alice, got %v", argv)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}
