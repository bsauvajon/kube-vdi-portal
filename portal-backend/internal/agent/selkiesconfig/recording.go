package selkiesconfig

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/desktop/selkies"
)

// Recorder supervises the Selkies session recording: it polls the local
// Selkies server over the operator HTTP API and (re)starts a timestamped
// recording whenever none is active, so a server restart, a GPO change or a
// crash never leaves a session unrecorded. On shutdown it stops the current
// recording cleanly and waits (bounded) for the recording.stop event Selkies
// emits on DELETE /api/recording, so the finalized segment can be uploaded.
//
// It never creates files itself: Selkies runs as vdi-selkies and writes into
// Dir, which is owned by vdi-selkies (0700) and is Selkies' file-manager
// directory; the agent (root) only sends relative names over the API (Selkies
// refuses absolute paths).
//
// Since chantier 3 the recorder is driven by the desired state delivered on
// the heartbeat (recordingEnabled GPO): enabled starts a segment whenever
// none is active, disabled finalizes the running one and starts nothing new.
// A hot false → true toggle starts a new segment on the next tick, without
// restarting Selkies.
type Recorder struct {
	Client   *selkies.Client
	Dir      string        // /var/lib/vdi/recordings
	Session  string        // VDI_SESSION_NAME
	Interval time.Duration // defaults to 2s

	// Events is the buffer the audit webhook receiver fills. The final flush
	// observes it (Peek, never Drain) to know when Selkies finalized the
	// segment: the event must stay queued for the last heartbeat.
	Events *audit.Buffer

	// FlushWait bounds the wait for the recording.stop event, both on a
	// policy toggle and at shutdown. Defaults to 5s.
	FlushWait time.Duration

	// OnFinalized is called with the basename of a segment Selkies just
	// finalized (policy toggle, Selkies restart, shutdown), so the uploader
	// can ship it. Optional.
	OnFinalized func(name string, durationS float64)

	// desired is nil until SetDesired is called: an unset state keeps the POC
	// behaviour (always record), so a recorder wired without the GPO leg is
	// unchanged.
	desired atomic.Pointer[bool]

	mu         sync.Mutex
	activeName string // basename of the segment this recorder supervises
	// activeState is what Selkies last reported about a running recording.
	// It is a tri-state encoded as a pointer: nil means "never observed",
	// which IsRecordingActive treats conservatively as active.
	activeState atomic.Pointer[bool]
}

// activeMarkName is the file the recorder writes inside Dir to remember which
// segment is currently being written. It survives an agent restart, which is
// the ONLY way the uploader can protect a segment started by a previous agent
// life: without it, ActiveName() would return ("", false) and the guard would
// be inoperative, leaving the mtime grace period as the sole protection (a
// static screen writes nothing for 30 s, so the segment would be uploaded
// truncated and then deleted after the ack).
//
// The name deliberately does not end in .mp4 so the uploader's strict segment
// pattern never treats the mark as a segment to ship.
const activeMarkName = ".active-segment"

// SetDesired applies the GPO recordingEnabled state delivered by the
// heartbeat. It is safe to call concurrently with Run.
func (r *Recorder) SetDesired(enabled bool) {
	v := enabled
	r.desired.Store(&v)
}

// Desired reports the desired state, defaulting to true (POC behaviour) when
// the GPO leg never set one.
func (r *Recorder) Desired() bool {
	if v := r.desired.Load(); v != nil {
		return *v
	}
	return true
}

// ActiveName returns the basename of the segment this recorder currently
// supervises, if any. The uploader must never touch that file: Selkies is
// still writing it.
func (r *Recorder) ActiveName() (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeName, r.activeName != ""
}

// IsRecordingActive reports whether Selkies has (or may have) a recording in
// progress, whether or not this process started it. The uploader must leave
// every non-notified candidate alone while this is true: the mtime grace
// period alone cannot protect a segment whose screen is static.
//
// It is deliberately conservative: an unobserved or failed status query
// answers true, because the cost of a false "inactive" is a truncated upload
// followed by the deletion of the segment, while the cost of a false "active"
// is one sweep skipped.
func (r *Recorder) IsRecordingActive() bool {
	if v := r.activeState.Load(); v != nil {
		return *v
	}
	return true
}

// observeActive records what Selkies reported about a running recording.
func (r *Recorder) observeActive(active bool) {
	v := active
	r.activeState.Store(&v)
}

// markPath is the on-disk mark naming the segment being written.
func (r *Recorder) markPath() string { return filepath.Join(r.Dir, activeMarkName) }

// adoptActiveMark re-derives the active segment from the mark a previous agent
// life left in Dir. The name is only adopted when it is a segment of THIS
// session AND its file is still on disk (a stale mark whose segment was
// finalized and removed must not protect anything). A missing or unusable
// mark leaves the state unnamed, which the uploader treats as "protect every
// non-notified candidate".
func (r *Recorder) adoptActiveMark() {
	raw, err := os.ReadFile(r.markPath())
	if err != nil {
		return
	}
	name := strings.TrimSpace(string(raw))
	if !isOwnSegment(r.Session, name) {
		return
	}
	// name is validated by isOwnSegment: a plain basename of this session's
	// <session>-<digits>.mp4 shape, with no separator or traversal.
	segmentPath := filepath.Join(r.Dir, name) //nolint:gosec // G703: name is validated by isOwnSegment
	if _, err := os.Stat(segmentPath); err != nil {
		return
	}
	r.setActiveName(name)
}

// writeActiveMark persists the name of the segment Selkies started so a
// restarted agent can adopt it. A write failure is logged and ignored: the
// in-memory guard still works for this life.
func (r *Recorder) writeActiveMark(name string) {
	if r.Dir == "" || name == "" {
		return
	}
	if err := os.WriteFile(r.markPath(), []byte(name), 0o600); err != nil {
		slog.Warn("selkies recording: could not persist the active segment mark", "path", r.markPath(), "error", err)
	}
}

// clearActiveMark removes the mark once the segment is finalized.
func (r *Recorder) clearActiveMark() {
	if r.Dir == "" {
		return
	}
	if err := os.Remove(r.markPath()); err != nil && !os.IsNotExist(err) {
		slog.Warn("selkies recording: could not clear the active segment mark", "path", r.markPath(), "error", err)
	}
}

// isOwnSegment reports whether name is a segment basename of session:
// <session>-<10+ digits>.mp4, with no separator. Mirrors the uploader's own
// pattern so the two can never disagree on what a segment is.
func isOwnSegment(session, name string) bool {
	if session == "" || name == "" || name != filepath.Base(name) {
		return false
	}
	rest, ok := strings.CutPrefix(name, session+"-")
	if !ok {
		return false
	}
	return segmentSuffixPattern.MatchString(rest)
}

var segmentSuffixPattern = regexp.MustCompile(`^[0-9]{10,}\.mp4$`)

func (r *Recorder) setActiveName(name string) {
	r.mu.Lock()
	r.activeName = name
	r.mu.Unlock()
}

func (r *Recorder) flushWait() time.Duration {
	if r.FlushWait > 0 {
		return r.FlushWait
	}
	return 5 * time.Second
}

// Run loops until ctx is cancelled. Transient errors are logged and retried
// on the next tick; Run never crashes and returns nil once ctx is done.
func (r *Recorder) Run(ctx context.Context) error {
	if r.Client == nil {
		return fmt.Errorf("selkies recorder: nil Client")
	}
	interval := r.Interval
	if interval == 0 {
		interval = 2 * time.Second
	}
	// A segment Selkies is still writing may have been started by a previous
	// agent life: adopt its name from the on-disk mark before the first tick,
	// so the uploader's guard covers it from the very first sweep.
	r.adoptActiveMark()
	tick := func() {
		hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
		defer hcancel()
		if err := r.Client.Health(hctx); err != nil {
			slog.Debug("selkies recording health check failed", "error", err)
			return
		}
		active, err := r.Client.RecordingActive(hctx)
		if err != nil {
			slog.Debug("selkies recording status failed", "error", err)
			return
		}
		r.observeActive(active)
		if !r.Desired() {
			// Policy disabled: finalize the running segment (so it can be
			// uploaded) and start nothing new.
			if active {
				r.stopAndAwait(ctx, "policy")
			}
			return
		}
		if active {
			// Already recording: adopt the name from the mark if this process
			// does not know it yet (Selkies restarted, or the agent did).
			if _, known := r.ActiveName(); !known {
				r.adoptActiveMark()
			}
			return
		}
		// Le nom est relatif au répertoire file-manager de Selkies
		// (/var/lib/vdi/recordings) : Selkies refuse les chemins absolus.
		name := fmt.Sprintf("%s-%d.mp4", r.Session, time.Now().Unix())
		abs := filepath.Join(r.Dir, name)
		if err := r.Client.StartRecording(hctx, name); err != nil {
			slog.Error("selkies recording start failed", "path", abs, "error", err)
			return
		}
		r.setActiveName(name)
		r.writeActiveMark(name)
		r.observeActive(true)
		slog.Info("selkies recording started", "path", abs)
	}

	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Flush final : DELETE /api/recording puis attente bornée du
			// recording.stop émis par Selkies. Le récepteur webhook doit
			// rester vivant pendant cette fenêtre (il est arrêté par l'agent
			// après le flush).
			r.shutdownFlush(context.WithoutCancel(ctx))
			return nil
		case <-ticker.C:
			tick()
		}
	}
}

// shutdownFlush finalizes the segment in progress, if any. It asks Selkies
// whether a segment is running first: with recordingEnabled=false (or a
// session that never recorded) there is nothing to finalize, and issuing a
// DELETE would be a pointless call against an idle server. When the status
// query itself fails the state is unknown, so the DELETE is still attempted
// (best effort, as in the POC) rather than risking a lost segment.
func (r *Recorder) shutdownFlush(ctx context.Context) {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	active, err := r.Client.RecordingActive(sctx)
	cancel()
	if err == nil {
		r.observeActive(active)
	}
	if err == nil && !active {
		r.setActiveName("")
		r.clearActiveMark()
		return
	}
	if err != nil {
		slog.Debug("selkies recording status unavailable at shutdown, attempting the stop anyway", "error", err)
	}
	r.stopAndAwait(ctx, "shutdown")
}

// stopAndAwait finalizes the running segment (DELETE /api/recording, 5 s
// timeout) then waits - bounded by FlushWait - for the recording.stop event
// Selkies emits, and reports the finalized segment through OnFinalized. The
// events are only peeked: they must still reach the backend on the next (or
// final) heartbeat.
func (r *Recorder) stopAndAwait(ctx context.Context, reason string) {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := r.Client.StopRecording(sctx)
	cancel()
	if err != nil {
		slog.Warn("selkies recording stop failed", "reason", reason, "error", err)
		return
	}
	// The DELETE succeeded: Selkies is finalizing the segment, nothing is
	// being written any more.
	r.observeActive(false)
	name, _ := r.ActiveName()

	if r.Events == nil {
		// Without the webhook buffer there is nothing to wait for: the
		// segment is finalized as soon as DELETE returns.
		r.finalized(name)
		r.reportFinalized(name, 0)
		return
	}

	deadline := time.Now().Add(r.flushWait())
	for {
		if ev, ok := findStopEvent(r.Events.Peek(), name); ok {
			r.finalized(name)
			r.reportFinalized(ev.Filename, ev.DurationS)
			return
		}
		if time.Now().After(deadline) {
			slog.Warn("selkies recording.stop not observed within the flush budget; the segment stays readable and is picked up by the next upload pass",
				"reason", reason, "segment", name, "budget", r.flushWait())
			r.finalized(name)
			r.reportFinalized(name, 0)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// finalized clears both the in-memory name and the on-disk mark: the segment
// is complete, so a restarted agent must not re-adopt it as in-progress.
func (r *Recorder) finalized(name string) {
	r.setActiveName("")
	if name != "" {
		r.clearActiveMark()
	}
}

// findStopEvent looks for a recording.stop event in events. When name is
// known, only that segment matches; otherwise (a segment started by a
// previous agent life) any recording stop is accepted.
func findStopEvent(events []audit.InVmEvent, name string) (audit.InVmEvent, bool) {
	for _, ev := range events {
		if ev.Type != audit.EventRecording || ev.Action != "stop" {
			continue
		}
		if name != "" && ev.Filename != name {
			continue
		}
		return ev, true
	}
	return audit.InVmEvent{}, false
}

func (r *Recorder) reportFinalized(name string, durationS float64) {
	if name == "" || r.OnFinalized == nil {
		return
	}
	r.OnFinalized(name, durationS)
}
