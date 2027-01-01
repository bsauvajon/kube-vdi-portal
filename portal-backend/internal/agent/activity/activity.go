// Package activity implements the kube-vdi-agent's activity-tracking leg
// (Story 6.1). It runs inside a desktop VDI Session VMI, evaluates three
// activity signals every Interval, and POSTs a heartbeat to the backend's
// /api/v1/vdi-sessions/:id/heartbeat endpoint whenever any signal shows the
// user — or a background CLI job in tmux/screen — is still working. A fresh
// heartbeat keeps status.lastActiveTime current so the sweeper (Story 6.3)
// never crosses its idle threshold; when every signal is idle the leg posts
// nothing and the session ages toward auto-shutdown.
//
// It is outbound-only: no inbound listener, no Kubernetes API access, no agent
// JWT (AD-2). This is a DIFFERENT heartbeat from internal/agent/heartbeat's
// /internal/agent/heartbeat GPO poll — see the 6.1-vs-2.6 table in the story.
package activity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"strings"
	"time"
)

const (
	// Interval is the outbound activity-poll cadence mandated by AC2.
	Interval = 30 * time.Second

	minBackoff     = 1 * time.Second
	maxBackoff     = 30 * time.Second
	requestTimeout = 10 * time.Second

	// visualIdleThreshold: X11 idle time below this counts as recent
	// keyboard/mouse input. Sized above Interval so input in the last tick is
	// still caught; a live-tuning candidate (see Completion Notes).
	visualIdleThreshold = 60 * time.Second
	// cpuActiveThreshold / gpuActiveThreshold: utilization percentages above
	// which the desktop is doing real compute work.
	cpuActiveThreshold = 20.0
	gpuActiveThreshold = 10.0

	heartbeatPathFmt = "/api/v1/vdi-sessions/%s/heartbeat"

	// activityType values reported to the handler, mapped from the winning
	// signal (visual->input, compute->cpu, terminal->process). The handler's
	// oneof accepts input|cpu|ping|process; this leg never emits ping (no
	// signal == no POST, per AC2).
	activityInput   = "input"
	activityCPU     = "cpu"
	activityProcess = "process"
)

// errSessionGone signals a 404 from the heartbeat endpoint: the VM is likely
// mid-teardown. The loop keeps running rather than backing off or crashing.
var errSessionGone = errors.New("session no longer exists")

// Config identifies the desktop session to the backend and carries the three
// injectable detector seams (so the leg is unit-testable without a live
// desktop, mirroring internal/agent/clipboard's Apply seam). Nil detectors and
// a nil Client default to the real implementations / a bounded client.
type Config struct {
	APIBase string
	UserID  string
	Name    string
	// Username is the guest login the desktop/terminal legs run under
	// (chantier 1). Empty falls back to "kasm-user" (KasmVNC stack / legacy
	// sessions whose cloud-init predates VDI_USERNAME). It also drives the
	// default XAUTHORITY (/home/<Username>/.Xauthority).
	Username string

	// SudoAccount is the account the terminal detectors must `sudo -u` to
	// list tmux/screen panes - i.e. the account the desktop session actually
	// runs as. Empty means "same as Username". It differs from Username on
	// the KasmVNC rollback stack, where no <username> account exists on the
	// guest (chantier 1 re-review C7): the desktop runs as kasm-user while
	// the home is /home/<username>, so probing Username there would silently
	// disable the terminal signal.
	SudoAccount string

	// VisualIdle reports X11 idle time; below visualIdleThreshold == active.
	VisualIdle func(context.Context) (time.Duration, error)
	// Compute reports whether CPU and/or GPU utilization is above threshold.
	Compute func(context.Context) (activeCPU bool, activeGPU bool, err error)
	// TerminalActive reports a tmux/screen session with a running foreground
	// process (so a long-running CLI job counts even with zero visual input).
	TerminalActive func(context.Context) (bool, error)

	Client *http.Client

	// interval overrides Interval; zero-value means "use Interval". Exists so
	// tests don't have to wait 30s per loop iteration.
	interval time.Duration
}

// Run drives the activity-detection loop until ctx is cancelled. It never
// returns an error: transient POST failures are logged and retried with
// jittered backoff, matching internal/agent/heartbeat's resilience pattern.
func Run(ctx context.Context, cfg Config) {
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	interval := cfg.interval
	if interval == 0 {
		interval = Interval
	}
	username := cfg.Username
	if username == "" {
		username = "kasm-user"
	}
	sudoAccount := cfg.SudoAccount
	if sudoAccount == "" {
		sudoAccount = username
	}
	visualIdle := cfg.VisualIdle
	if visualIdle == nil {
		visualIdle = func(ctx context.Context) (time.Duration, error) {
			return detectVisualIdle(ctx, username)
		}
	}
	compute := cfg.Compute
	if compute == nil {
		compute = detectCompute
	}
	terminalActive := cfg.TerminalActive
	if terminalActive == nil {
		terminalActive = func(ctx context.Context) (bool, error) {
			return detectTerminalActive(ctx, sudoAccount)
		}
	}

	backoff := minBackoff

	for ctx.Err() == nil {
		if activityType, active := evaluate(ctx, visualIdle, compute, terminalActive); active {
			err := postHeartbeat(ctx, client, cfg.APIBase, cfg.Name, cfg.UserID, activityType)
			switch {
			case err == nil:
				backoff = minBackoff
			case errors.Is(err, errSessionGone):
				slog.Warn("activity heartbeat: session gone (404), still looping")
			case ctx.Err() != nil:
				return
			default:
				slog.Error("activity heartbeat failed", "error", err)
				backoff = sleepBackoff(ctx, backoff)
				continue
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// evaluate checks the three signals in priority order (visual -> compute ->
// terminal) and returns the activityType of the first active one. A detector
// error (e.g. missing tool, no X server) is treated as "this signal not
// active", never fatal (AC2). When no signal is active it returns ("", false)
// and the caller posts nothing.
func evaluate(
	ctx context.Context,
	visualIdle func(context.Context) (time.Duration, error),
	compute func(context.Context) (bool, bool, error),
	terminalActive func(context.Context) (bool, error),
) (string, bool) {
	if idle, err := visualIdle(ctx); err != nil {
		slog.Debug("visual-idle detector unavailable", "error", err)
	} else if idle < visualIdleThreshold {
		return activityInput, true
	}

	if activeCPU, activeGPU, err := compute(ctx); err != nil {
		slog.Debug("compute detector unavailable", "error", err)
	} else if activeCPU || activeGPU {
		return activityCPU, true
	}

	if active, err := terminalActive(ctx); err != nil {
		slog.Debug("terminal detector unavailable", "error", err)
	} else if active {
		return activityProcess, true
	}

	return "", false
}

type heartbeatRequest struct {
	ActivityType string `json:"activityType"`
}

// postHeartbeat POSTs a single activity heartbeat matching the heartbeatRequest contract.
func postHeartbeat(ctx context.Context, client *http.Client, apiBase, name, userID, activityType string) error {
	body, err := json.Marshal(heartbeatRequest{ActivityType: activityType})
	if err != nil {
		return err
	}

	url := strings.TrimSuffix(apiBase, "/") + fmt.Sprintf(heartbeatPathFmt, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", userID)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode == http.StatusOK:
		slog.Debug("activity heartbeat accepted", "activityType", activityType)
		return nil
	case resp.StatusCode == http.StatusNotFound:
		return errSessionGone
	default:
		return fmt.Errorf("heartbeat endpoint returned status %d", resp.StatusCode)
	}
}

// sleepBackoff sleeps for the current backoff plus up to 500ms jitter, then
// returns the next (doubled, capped) backoff.
func sleepBackoff(ctx context.Context, backoff time.Duration) time.Duration {
	//nolint:gosec
	jitter := time.Duration(rand.Intn(500)) * time.Millisecond
	select {
	case <-ctx.Done():
	case <-time.After(backoff + jitter):
	}
	next := backoff * 2
	if next > maxBackoff {
		next = maxBackoff
	}
	return next
}
