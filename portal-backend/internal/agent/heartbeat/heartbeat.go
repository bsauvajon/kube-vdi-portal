package heartbeat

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
	"sync"
	"time"

	"kube-vdi/backend/internal/agent/audit"
)

const (
	// Interval is the outbound poll cadence mandated by AC2.
	Interval = 30 * time.Second

	minBackoff     = 1 * time.Second
	maxBackoff     = 30 * time.Second
	requestTimeout = 10 * time.Second

	tokenPath     = "/api/v1/internal/agent/token"
	heartbeatPath = "/api/v1/internal/agent/heartbeat"
)

// errUnauthorized signals a 401 from the heartbeat endpoint, distinct from
// transport/other-status errors so Run knows to fall back to recovery
// immediately instead of backing off.
var errUnauthorized = errors.New("agent credential rejected")

// KasmConfig is the desired KasmVNC identity/credential state carried on the
// heartbeat response (AD-4, Story 9.3), mirroring api.KasmConfig's JSON
// shape. Kept as its own type here (not imported from the backend's api
// package) since the guest agent must not depend on backend-internal code.
type KasmConfig struct {
	PosixUID           int64
	PosixGID           int64
	VncPassword        string
	Resolution         string
	SelkiesMasterToken string
	ClipboardEnabled   bool
	PrintingEnabled    bool
	MicrophoneEnabled  bool
	WebcamEnabled      bool
	AudioEnabled       bool
	// RecordingEnabled is the GPO recording policy (chantier 3). It drives
	// the Selkies recorder: true starts a segment whenever none is active,
	// false finalizes the running one and starts nothing new.
	RecordingEnabled bool
}

// GitAccess is the transient git credential delivered on the heartbeat leg
// (CAP-25). Active=false means "erase whatever is cached" - it is never
// left unset, so ApplyGitAccess can always tell "nothing to do" apart from
// "revoked/expired, clean up".
type GitAccess struct {
	Active    bool
	Username  string
	Token     string
	ExpiresAt time.Time
}

// Config identifies the VM to the backend and carries the clipboard-apply
// seam Task 3 implements. Client defaults to a bounded http.Client if nil.
type Config struct {
	APIBase   string
	Namespace string
	Name      string
	Secret    string

	// ApplyClipboard is called with the GPO clipboard policy on every
	// successful heartbeat, along with the posix uid/gid whose KasmVNC
	// desktop it must be applied against (Story 9.3's kasm-user account,
	// identified by numeric id since usermod/groupmod may have renumbered
	// it). May be nil (no-op), which callers should avoid in production but
	// is convenient for tests that don't care about it.
	ApplyClipboard func(enabled bool, posixUID, posixGID int64) error

	// ApplyKasmConfig is called with the desired KasmVNC config on every
	// successful heartbeat (AD-4). Like ApplyClipboard, it is never called
	// when the poll itself failed - a fetch failure leaves whatever the
	// guest last applied untouched (AC6), it doesn't invoke this with a
	// zero-value KasmConfig.
	ApplyKasmConfig func(KasmConfig) error

	// ApplyGitAccess is called with the transient git credential grant on
	// every successful heartbeat (CAP-25). Like ApplyKasmConfig, it is never
	// called when the poll itself failed - a network blip must not erase a
	// still-valid cached credential. May be nil (no-op).
	ApplyGitAccess func(GitAccess) error

	// EventsSource supplies best-effort in-VM trace events (SNDS §7
	// phase 2) piggybacked on each heartbeat POST. It is drained once per
	// tick; a nil source, a panic, or an error-free empty return all mean
	// "no events this tick". Collection must never fail the heartbeat, so
	// callers should keep it cheap and non-blocking.
	EventsSource func() []audit.InVmEvent

	Client *http.Client

	// interval overrides Interval; zero-value means "use Interval". Exists
	// so tests don't have to wait 30s per loop iteration.
	interval time.Duration
}

// Runner owns the heartbeat leg's mutable state (the rotated token and the
// last successfully applied policy hash) so the agent can send ONE FINAL
// heartbeat after its shutdown flush (chantier 3 §3): that last poll must
// carry the accumulated events — including the recording.stop emitted by
// Selkies — and the applied policy hash.
type Runner struct {
	cfg    Config
	client *http.Client

	// mu guards the mutable state shared with sibling legs: the uploader
	// reads Token() concurrently with the heartbeat loop adopting a rotated
	// token, and RecoverCredential may be called from the uploader goroutine.
	mu                sync.Mutex
	token             string
	appliedPolicyHash string
}

func (r *Runner) currentToken() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.token
}

func (r *Runner) setToken(token string) {
	r.mu.Lock()
	r.token = token
	r.mu.Unlock()
}

func (r *Runner) currentPolicyHash() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.appliedPolicyHash
}

func (r *Runner) setPolicyHash(hash string) {
	r.mu.Lock()
	r.appliedPolicyHash = hash
	r.mu.Unlock()
}

// NewRunner builds a Runner for cfg.
func NewRunner(cfg Config) *Runner {
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	return &Runner{cfg: cfg, client: client}
}

// Run drives the recovery/heartbeat loop until ctx is cancelled. It never
// returns an error: failures are logged and retried with backoff, matching
// the workload-agent's resilience pattern (cmd/workload-agent/main.go).
func Run(ctx context.Context, cfg Config) {
	NewRunner(cfg).Run(ctx)
}

// Run drives the recovery/heartbeat loop until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	interval := r.cfg.interval
	if interval == 0 {
		interval = Interval
	}
	backoff := minBackoff

	for ctx.Err() == nil {
		if r.currentToken() == "" {
			t, err := recoverToken(ctx, r.client, r.cfg)
			if err != nil {
				slog.Error("agent token recovery failed", "error", err)
				backoff = sleepBackoff(ctx, backoff)
				continue
			}
			r.setToken(t)
			backoff = minBackoff
		}

		result, err := sendHeartbeat(ctx, r.client, r.cfg.APIBase, r.currentToken(), r.currentPolicyHash(), collectEvents(r.cfg.EventsSource))
		if err != nil {
			if errors.Is(err, errUnauthorized) {
				slog.Warn("agent heartbeat unauthorized, recovering credential")
				r.setToken("")
				backoff = sleepBackoff(ctx, backoff)
				continue
			}
			slog.Error("agent heartbeat failed", "error", err)
			backoff = sleepBackoff(ctx, backoff)
			continue
		}
		backoff = minBackoff
		if result.rotatedToken != "" {
			r.setToken(result.rotatedToken)
		}

		if r.cfg.ApplyClipboard != nil {
			// Never report a hash for a policy that failed to apply - a false
			// "Synchronise" is worse than none, so appliedPolicyHash is only
			// advanced on success, and left untouched (not reset) on failure
			// since the previously-applied policy is still in effect.
			if err := r.cfg.ApplyClipboard(result.clipboardEnabled, result.kasmConfig.PosixUID, result.kasmConfig.PosixGID); err != nil {
				slog.Error("failed to apply clipboard policy", "error", err)
			} else if result.policyHash != "" {
				r.setPolicyHash(result.policyHash)
			}
		}

		if r.cfg.ApplyKasmConfig != nil {
			if err := r.cfg.ApplyKasmConfig(result.kasmConfig); err != nil {
				slog.Error("failed to apply KasmVNC config", "error", err)
			} else if r.cfg.ApplyClipboard == nil && result.policyHash != "" {
				// Selkies stack: the policy rides ApplyKasmConfig (ApplyClipboard
				// is nil), so a successful apply is what proves the policy is
				// live. The KasmVNC path keeps its ApplyClipboard-based ack
				// unchanged.
				r.setPolicyHash(result.policyHash)
			}
		}

		if r.cfg.ApplyGitAccess != nil {
			// Review fix: an active=true grant with a missing/malformed
			// expiresAt (zero time) would be written to disk and then
			// immediately treated as expired by gitcred.Load - a credential
			// file that can never work, with no log explaining why. Treat it
			// as inactive instead: the next healthy heartbeat re-delivers it.
			if result.gitAccess.Active && result.gitAccess.ExpiresAt.IsZero() {
				slog.Warn("heartbeat: gitAccess active but expiresAt missing/malformed; treating as inactive",
					"username", result.gitAccess.Username)
				result.gitAccess.Active = false
			}
			// The token itself must never reach a log line - only whether
			// application succeeded and whether a grant is active.
			if err := r.cfg.ApplyGitAccess(result.gitAccess); err != nil {
				slog.Error("failed to apply git credential", "error", err, "active", result.gitAccess.Active)
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// FinalFlush sends ONE last heartbeat carrying the accumulated events (the
// recording.stop emitted at shutdown in particular) and the last successfully
// applied policy hash. It never applies anything: the VM is going away.
//
// The call is bounded by ctx: a backend that is unreachable must not keep the
// agent alive past its shutdown budget.
func (r *Runner) FinalFlush(ctx context.Context) error {
	if r.currentToken() == "" {
		t, err := recoverToken(ctx, r.client, r.cfg)
		if err != nil {
			return fmt.Errorf("heartbeat final flush: token recovery failed: %w", err)
		}
		r.setToken(t)
	}
	result, err := sendHeartbeat(ctx, r.client, r.cfg.APIBase, r.currentToken(), r.currentPolicyHash(), collectEvents(r.cfg.EventsSource))
	if err != nil {
		return fmt.Errorf("heartbeat final flush failed: %w", err)
	}
	if result.rotatedToken != "" {
		r.setToken(result.rotatedToken)
	}
	return nil
}

// Token returns the agent credential currently held, for legs that must
// authenticate with the same per-VM credential (recording upload).
func (r *Runner) Token() string { return r.currentToken() }

// Config returns the heartbeat configuration the Runner drives.
func (r *Runner) Config() Config { return r.cfg }

// RecoverCredential re-mints the agent token from the raw per-VM secret, for
// legs that got a 401 (the recording uploader reuses this exact path).
func (r *Runner) RecoverCredential(ctx context.Context) error {
	t, err := recoverToken(ctx, r.client, r.cfg)
	if err != nil {
		return err
	}
	r.setToken(t)
	return nil
}

func sleepBackoff(ctx context.Context, backoff time.Duration) time.Duration {
	// Add random jitter of up to 500ms
	jitter := time.Duration(rand.Intn(500)) * time.Millisecond //nolint:gosec // G404: backoff jitter, not security-sensitive
	sleepDur := backoff + jitter

	select {
	case <-ctx.Done():
	case <-time.After(sleepDur):
	}
	next := backoff * 2
	if next > maxBackoff {
		next = maxBackoff
	}
	return next
}

type tokenRequest struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Secret    string `json:"secret"`
}

type tokenResponse struct {
	Data struct {
		Token string `json:"token"`
	} `json:"data"`
}

// recoverToken implements AC3's cold-start/401 recovery path against
// HandleAgentToken (internal/api/agent_handler.go).
func recoverToken(ctx context.Context, client *http.Client, cfg Config) (string, error) {
	//nolint:gosec // G117: AC3 requires posting the raw per-VM secret to recover a token; this is the documented recovery contract (HandleAgentToken), not an accidental leak.
	body, err := json.Marshal(tokenRequest{Namespace: cfg.Namespace, Name: cfg.Name, Secret: cfg.Secret})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(cfg.APIBase, "/")+tokenPath, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}

	var tr tokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1048576)).Decode(&tr); err != nil {
		return "", err
	}
	if tr.Data.Token == "" {
		return "", fmt.Errorf("token endpoint returned an empty token")
	}
	return tr.Data.Token, nil
}

type heartbeatResponse struct {
	Data struct {
		ClipboardEnabled   bool   `json:"clipboardEnabled"`
		PosixUID           int64  `json:"posixUid"`
		PosixGID           int64  `json:"posixGid"`
		VncPassword        string `json:"vncPassword"`
		Resolution         string `json:"resolution"`
		SelkiesMasterToken string `json:"selkiesMasterToken"`
		PolicyHash         string `json:"policyHash"`
		SessionOptions     struct {
			PrintingEnabled   bool `json:"printingEnabled"`
			MicrophoneEnabled bool `json:"microphoneEnabled"`
			WebcamEnabled     bool `json:"webcamEnabled"`
			AudioEnabled      bool `json:"audioEnabled"`
			RecordingEnabled  bool `json:"recordingEnabled"`
		} `json:"sessionOptions"`
		GitAccess struct {
			Active    bool   `json:"active"`
			Username  string `json:"username"`
			Token     string `json:"token"`
			ExpiresAt string `json:"expiresAt"`
		} `json:"gitAccess"`
	} `json:"data"`
}

// heartbeatRequest carries the previous cycle's successfully-applied
// clipboard policy hash back to the backend (Story 7.5's sync-state), so it
// is only ever sent once ApplyClipboard has confirmed the policy is live.
// Events carries best-effort in-VM trace events (SNDS §7 phase 2) for the
// backend to validate and forward to the SIEM.
type heartbeatRequest struct {
	AppliedPolicyHash string            `json:"appliedPolicyHash,omitempty"`
	Events            []audit.InVmEvent `json:"events,omitempty"`
}

// collectEvents drains the trace source defensively: nil-safe, panic-safe
// and capped, so a misbehaving collector can never break the heartbeat
// tick (SNDS §7 phase 2, D4).
func collectEvents(source func() []audit.InVmEvent) (events []audit.InVmEvent) {
	if source == nil {
		return nil
	}
	defer func() {
		// A panicking collector must stay visible: swallow nothing silently
		// (a silent drop would be undebuggable), but never break the tick.
		if r := recover(); r != nil {
			slog.Warn("heartbeat: trace source panicked, events dropped", "panic", r)
		}
		if len(events) > audit.MaxEventsPerHeartbeat {
			events = events[:audit.MaxEventsPerHeartbeat]
		}
	}()
	return source()
}

// heartbeatResult is sendHeartbeat's decoded response, grouped into a struct
// (AD-4) rather than growing the positional return list further now that it
// carries both the clipboard leg's and the KasmVNC leg's GPO data.
type heartbeatResult struct {
	rotatedToken     string
	clipboardEnabled bool
	kasmConfig       KasmConfig
	policyHash       string
	gitAccess        GitAccess
}

// sendHeartbeat implements AC2's outbound poll against HandleAgentHeartbeat,
// returning the rotated token (empty if unchanged) and the GPO data (both
// clipboard and, per AD-4, KasmVNC config) from the response body.
// appliedPolicyHash reports the last policy hash ApplyClipboard successfully
// applied; empty (cold start, or last apply failed) sends no body.
// events piggybacks best-effort in-VM traces (SNDS §7 phase 2); an empty
// slice sends no events field, keeping legacy payloads byte-identical.
func sendHeartbeat(ctx context.Context, client *http.Client, apiBase, token, appliedPolicyHash string, events []audit.InVmEvent) (heartbeatResult, error) {
	var body io.Reader
	if appliedPolicyHash != "" || len(events) > 0 {
		b, err := json.Marshal(heartbeatRequest{AppliedPolicyHash: appliedPolicyHash, Events: events})
		if err != nil {
			return heartbeatResult{}, err
		}
		body = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(apiBase, "/")+heartbeatPath, body)
	if err != nil {
		return heartbeatResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(req)
	if err != nil {
		return heartbeatResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, resp.Body)
		return heartbeatResult{}, errUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return heartbeatResult{}, fmt.Errorf("heartbeat endpoint returned status %d", resp.StatusCode)
	}

	rotated := resp.Header.Get("X-Agent-Token")

	var hr heartbeatResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1048576)).Decode(&hr); err != nil {
		return heartbeatResult{rotatedToken: rotated}, err
	}

	gitAccess := GitAccess{
		Active:   hr.Data.GitAccess.Active,
		Username: hr.Data.GitAccess.Username,
		Token:    hr.Data.GitAccess.Token,
	}
	if hr.Data.GitAccess.ExpiresAt != "" {
		// A malformed expiresAt must not fail the whole heartbeat (AC6-style
		// resilience, matching the rest of this response's decoding) - it
		// just leaves ExpiresAt as the zero value.
		if t, err := time.Parse(time.RFC3339, hr.Data.GitAccess.ExpiresAt); err == nil {
			gitAccess.ExpiresAt = t
		}
	}

	return heartbeatResult{
		rotatedToken:     rotated,
		clipboardEnabled: hr.Data.ClipboardEnabled,
		kasmConfig: KasmConfig{
			PosixUID:           hr.Data.PosixUID,
			PosixGID:           hr.Data.PosixGID,
			VncPassword:        hr.Data.VncPassword,
			Resolution:         hr.Data.Resolution,
			SelkiesMasterToken: hr.Data.SelkiesMasterToken,
			ClipboardEnabled:   hr.Data.ClipboardEnabled,
			PrintingEnabled:    hr.Data.SessionOptions.PrintingEnabled,
			MicrophoneEnabled:  hr.Data.SessionOptions.MicrophoneEnabled,
			WebcamEnabled:      hr.Data.SessionOptions.WebcamEnabled,
			AudioEnabled:       hr.Data.SessionOptions.AudioEnabled,
			RecordingEnabled:   hr.Data.SessionOptions.RecordingEnabled,
		},
		policyHash: hr.Data.PolicyHash,
		gitAccess:  gitAccess,
	}, nil
}
