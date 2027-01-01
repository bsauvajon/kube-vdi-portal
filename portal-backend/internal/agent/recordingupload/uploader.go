// Package recordingupload ships the segments Selkies finalized in
// /var/lib/vdi/recordings to the backend's
// POST /api/v1/internal/agent/recordings endpoint (chantier 3).
//
// Contract (spec §4.2):
//   - a file is deleted from the VM disk only after a 201/200 acknowledgement;
//   - a retryable failure (network, 5xx) keeps the file and schedules a
//     bounded exponential backoff (max 5 min);
//   - a non-retryable 4xx is logged as an error and the file is KEPT (never a
//     silent destruction of evidence);
//   - 401/403 triggers the same credential recovery as the heartbeat;
//   - the segment Selkies is still writing is never touched;
//   - one segment at a time, no concurrent upload.
package recordingupload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// uploadPath is the backend endpoint.
	uploadPath = "/api/v1/internal/agent/recordings"

	// DefaultInterval is the periodic sweep cadence (spec §4.2).
	DefaultInterval = 60 * time.Second

	// MaxBackoff bounds the retry delay (spec §4.2).
	MaxBackoff = 5 * time.Minute

	// DefaultGracePeriod is how long a file must have been idle before the
	// catch-up sweep considers it finalized. A segment Selkies is still
	// writing is never named by an event, and fMP4 is only complete after
	// the DELETE; the grace period covers the case where the recording.stop
	// webhook was lost (agent restart, receiver down).
	DefaultGracePeriod = 30 * time.Second

	// initialBackoff is the first retry delay.
	initialBackoff = 5 * time.Second
)

// filenamePattern is the strict segment basename shape the backend accepts:
// <session>-<unix timestamp, 10+ digits>.mp4.
var filenamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?-[0-9]{10,}\.mp4$`)

// Result summarises one sweep.
type Result struct {
	Uploaded   int
	Failed     int
	RetryAfter time.Duration
}

// Uploader ships finalized segments to the backend.
type Uploader struct {
	// APIBase is the backend base URL (same as the heartbeat leg).
	APIBase string
	// Dir is /var/lib/vdi/recordings.
	Dir string
	// Session is VDI_SESSION_NAME: only that session's segments are shipped.
	Session string
	// Token returns the current agent bearer token. A nil provider disables
	// the uploader (nothing is ever sent).
	Token func() string
	// RecoverCredential is called on 401/403 to re-authenticate, exactly as
	// the heartbeat leg does. Optional.
	RecoverCredential func(ctx context.Context) error
	// Client is the HTTP client; defaults to a bounded one.
	Client *http.Client
	// ActiveName reports the segment currently being written by Selkies so
	// it is never uploaded nor deleted. Optional.
	ActiveName func() (string, bool)
	// RecordingActive reports whether Selkies has (or may have) a recording
	// in progress, whether or not THIS process started it. While it answers
	// true and ActiveName cannot name the active segment (a previous agent
	// life), the sweep skips every candidate that was not explicitly
	// notified as finalized: the mtime grace period alone would let a
	// static-screen segment be uploaded truncated and then deleted. When
	// ActiveName does name the active segment, the name guard protects it
	// and the other stale files remain eligible for catch-up (§4.2).
	// Optional; nil keeps the name-guard + grace-period behaviour.
	RecordingActive func() bool
	// Interval overrides DefaultInterval.
	Interval time.Duration
	// GracePeriod overrides DefaultGracePeriod.
	GracePeriod time.Duration
	// Now is the injectable clock.
	Now func() time.Time

	// sweepMu serialises sweeps: RunOnce may be called from the Run loop and
	// from the shutdown flush at the same time, and at most one upload may be
	// in flight (spec §4.2).
	sweepMu  sync.Mutex
	mu       sync.Mutex
	pending  map[string]float64 // basename -> duration seconds reported by recording.stop
	attempts map[string]int
	// skip holds basenames whose failure is permanent (non-retryable 4xx):
	// they stay on disk as evidence but are not re-attempted on every sweep.
	skip map[string]bool
	// notifyCh wakes Run up when a segment is finalized, so the upload does
	// not wait for the next periodic sweep.
	notifyCh chan struct{}
}

// Notify records that Selkies finalized a segment (name = basename) with the
// duration reported by the recording.stop webhook. The next sweep uploads it
// immediately, without waiting for the grace period.
func (u *Uploader) Notify(name string, durationS float64) {
	if name == "" {
		return
	}
	u.mu.Lock()
	if u.pending == nil {
		u.pending = map[string]float64{}
	}
	u.pending[filepath.Base(name)] = durationS
	ch := u.notifyCh
	u.mu.Unlock()

	if ch != nil {
		select {
		case ch <- struct{}{}:
		default: // a sweep is already pending
		}
	}
}

func (u *Uploader) gracePeriod() time.Duration {
	if u.GracePeriod > 0 {
		return u.GracePeriod
	}
	return DefaultGracePeriod
}

func (u *Uploader) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Uploader) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (u *Uploader) interval() time.Duration {
	if u.Interval > 0 {
		return u.Interval
	}
	return DefaultInterval
}

// nextBackoff returns the delay before the next attempt after n failures.
func (u *Uploader) nextBackoff(attempts int) time.Duration {
	delay := initialBackoff
	for i := 0; i < attempts; i++ {
		delay *= 2
		if delay >= MaxBackoff {
			return MaxBackoff
		}
	}
	return delay
}

// nextDelay is the delay before the next sweep after a pass: the
// retryable-failure backoff when the pass failed (5 s doubling up to 5 min),
// the normal interval otherwise.
func (u *Uploader) nextDelay(res Result) time.Duration {
	if res.RetryAfter > 0 {
		return res.RetryAfter
	}
	return u.interval()
}

// Run sweeps the recordings directory: immediately (startup catch-up), on
// every Notify, and on a timer — every Interval normally, at the bounded
// exponential backoff delay after a retryable failure — until ctx is
// cancelled.
func (u *Uploader) Run(ctx context.Context) {
	if u.Token == nil {
		slog.Warn("recordingupload: no agent credential provider, uploads disabled")
		return
	}
	notify := make(chan struct{}, 1)
	u.setNotify(notify)

	// backoffUntil suppresses an early Notify-triggered sweep while a
	// retryable failure's backoff is still running, so a burst of events
	// cannot hammer an unavailable backend.
	var backoffUntil time.Time
	initial := u.RunOnce(ctx) // rattrapage au démarrage
	if initial.RetryAfter > 0 {
		backoffUntil = time.Now().Add(initial.RetryAfter)
	}
	timer := time.NewTimer(u.nextDelay(initial))
	defer timer.Stop()
	reset := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-notify:
			if time.Now().Before(backoffUntil) {
				// The timer is already scheduled for the end of the
				// backoff; drop this wake-up instead of retrying early.
				continue
			}
			res := u.RunOnce(ctx)
			if res.RetryAfter > 0 {
				backoffUntil = time.Now().Add(res.RetryAfter)
			} else {
				backoffUntil = time.Time{}
			}
			reset(u.nextDelay(res))
		case <-timer.C:
			res := u.RunOnce(ctx)
			if res.RetryAfter > 0 {
				backoffUntil = time.Now().Add(res.RetryAfter)
			} else {
				backoffUntil = time.Time{}
			}
			timer.Reset(u.nextDelay(res))
		}
	}
}

func (u *Uploader) setNotify(ch chan struct{}) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.notifyCh = ch
}

// RunOnce performs one sweep: every finalized segment is uploaded, one at a
// time. The sweep stops at the first retryable failure (the file stays on
// disk and the caller backs off). Concurrent calls are serialised.
func (u *Uploader) RunOnce(ctx context.Context) Result {
	u.sweepMu.Lock()
	defer u.sweepMu.Unlock()

	var res Result
	if u.Token == nil || u.Dir == "" || u.Session == "" {
		return res
	}
	candidates, err := u.candidates()
	if err != nil {
		slog.Warn("recordingupload: cannot list the recordings directory", "dir", u.Dir, "error", err)
		return res
	}
	for _, name := range candidates {
		if ctx.Err() != nil {
			return res
		}
		outcome := u.uploadOne(ctx, name)
		switch {
		case outcome.done:
			res.Uploaded++
		case outcome.permanent:
			res.Failed++
		default:
			res.Failed++
			res.RetryAfter = outcome.retryAfter
			// One segment at a time: stop the sweep at the first retryable
			// failure so a backend outage does not turn into a burst of
			// doomed uploads.
			return res
		}
	}
	return res
}

// candidates returns the basenames to upload, oldest first. A file is a
// candidate when it matches the strict segment shape for this session, is not
// the segment Selkies is writing, is not permanently skipped, and is either
// known-finalized (Notify) or idle for longer than the grace period.
//
// While Selkies declares an active recording whose segment this process
// cannot name (RecordingActive && !hasActive), ONLY explicitly notified
// segments are candidates: the name guard cannot cover a segment started by a
// previous agent life, and the grace period cannot cover a segment whose
// screen is static, so uploading one would ship a truncated file and then
// delete it. When the active name IS known the name guard alone protects it,
// so an older finalized segment (e.g. left by a Selkies restart) is still
// caught up by the periodic sweep.
func (u *Uploader) candidates() ([]string, error) {
	entries, err := os.ReadDir(u.Dir)
	if err != nil {
		return nil, err
	}
	active, hasActive := "", false
	if u.ActiveName != nil {
		active, hasActive = u.ActiveName()
	}
	recordingActive := false
	if u.RecordingActive != nil {
		recordingActive = u.RecordingActive()
	}

	u.mu.Lock()
	pending := make(map[string]float64, len(u.pending))
	for k, v := range u.pending {
		pending[k] = v
	}
	skip := make(map[string]bool, len(u.skip))
	for k, v := range u.skip {
		skip[k] = v
	}
	u.mu.Unlock()

	now := u.now()
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !u.isOwnSegment(name) || (hasActive && name == active) || skip[name] {
			continue
		}
		if _, finalized := pending[name]; !finalized {
			if recordingActive && !hasActive {
				// Selkies is recording a segment this process cannot name
				// (started by a previous agent life): never touch any
				// non-notified file until it is explicitly finalized.
				//
				// When the active segment IS known, the name guard above
				// already protects it; every other old file is a finalized
				// leftover (e.g. after a Selkies restart) that must still be
				// caught up by the periodic sweep (spec §4.2).
				continue
			}
			info, statErr := entry.Info()
			if statErr != nil {
				continue
			}
			if now.Sub(info.ModTime()) < u.gracePeriod() {
				// Possibly still being written by Selkies.
				continue
			}
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// isOwnSegment reports whether name is a segment of this session's strict
// shape. Anything else in the directory is left strictly alone.
func (u *Uploader) isOwnSegment(name string) bool {
	rest, ok := strings.CutPrefix(name, u.Session+"-")
	if !ok {
		return false
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, "/\\") {
		return false
	}
	return filenamePattern.MatchString(name) && strings.HasSuffix(rest, ".mp4")
}

type outcome struct {
	done       bool
	permanent  bool
	retryAfter time.Duration
}

func (u *Uploader) uploadOne(ctx context.Context, name string) outcome {
	path := filepath.Join(u.Dir, name)
	file, err := os.Open(path)
	if err != nil {
		slog.Warn("recordingupload: cannot open segment", "path", path, "error", err)
		return outcome{permanent: true}
	}
	// The file handle is explicitly closed (not deferred): a credential
	// recovery re-opens it, and a deferred close would then close the wrong
	// handle.
	closed := false
	closeFile := func() {
		if !closed {
			closed = true
			_ = file.Close()
		}
	}
	defer closeFile()

	info, err := file.Stat()
	if err != nil {
		slog.Warn("recordingupload: cannot stat segment", "path", path, "error", err)
		return outcome{permanent: true}
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		slog.Warn("recordingupload: cannot hash segment", "path", path, "error", err)
		return outcome{permanent: true}
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		slog.Warn("recordingupload: cannot rewind segment", "path", path, "error", err)
		return outcome{permanent: true}
	}

	u.mu.Lock()
	duration, known := u.pending[name]
	u.mu.Unlock()

	status, err := u.post(ctx, name, digest, duration, known, info.Size(), file)
	if err != nil {
		delay := u.recordAttempt(name)
		slog.Warn("recordingupload: upload failed, segment kept and retried",
			"segment", name, "retryIn", delay, "error", err)
		return outcome{retryAfter: delay}
	}

	switch {
	case status == http.StatusCreated || status == http.StatusOK:
		return u.acknowledge(name, path, info.Size())

	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		if u.RecoverCredential == nil {
			return u.classifyStatus(name, status)
		}
		if recErr := u.RecoverCredential(ctx); recErr != nil {
			slog.Error("recordingupload: credential recovery failed", "segment", name, "error", recErr)
			return outcome{retryAfter: u.nextBackoff(0)}
		}
		// The previous request consumed the body: re-open the file rather
		// than seeking a handle whose stream is already exhausted.
		closeFile()
		retry, openErr := os.Open(path)
		if openErr != nil {
			slog.Warn("recordingupload: cannot re-open segment for the credential retry", "path", path, "error", openErr)
			return outcome{retryAfter: u.nextBackoff(0)}
		}
		defer retry.Close()
		status2, err2 := u.post(ctx, name, digest, duration, known, info.Size(), retry)
		if err2 != nil {
			slog.Warn("recordingupload: retry after credential recovery failed", "segment", name, "error", err2)
			return outcome{retryAfter: u.nextBackoff(0)}
		}
		if status2 == http.StatusCreated || status2 == http.StatusOK {
			return u.acknowledge(name, path, info.Size())
		}
		if status2 >= 500 {
			return outcome{retryAfter: u.recordAttempt(name)}
		}
		return u.classifyStatus(name, status2)

	case status >= 500:
		delay := u.recordAttempt(name)
		slog.Warn("recordingupload: backend error, segment kept and retried",
			"segment", name, "status", status, "retryIn", delay)
		return outcome{retryAfter: delay}

	default:
		return u.classifyStatus(name, status)
	}
}

// recordAttempt counts a retryable failure and returns the backoff to apply.
func (u *Uploader) recordAttempt(name string) time.Duration {
	u.mu.Lock()
	if u.attempts == nil {
		u.attempts = map[string]int{}
	}
	u.attempts[name]++
	attempts := u.attempts[name]
	u.mu.Unlock()
	return u.nextBackoff(attempts - 1)
}

// acknowledge deletes the local copy after a 201/200: the ONLY point at which
// a segment may leave the VM disk.
func (u *Uploader) acknowledge(name, path string, size int64) outcome {
	if err := os.Remove(path); err != nil {
		slog.Warn("recordingupload: segment uploaded but could not be deleted", "path", path, "error", err)
	}
	u.mu.Lock()
	delete(u.pending, name)
	delete(u.attempts, name)
	u.mu.Unlock()
	slog.Info("recordingupload: segment uploaded and removed from the VM", "segment", name, "size", size)
	return outcome{done: true}
}

// classifyStatus handles a non-retryable 4xx: the file is kept (never a
// silent destruction of evidence) and the segment is marked so later sweeps do
// not hammer the backend with a request that can never succeed.
func (u *Uploader) classifyStatus(name string, status int) outcome {
	u.mu.Lock()
	if u.skip == nil {
		u.skip = map[string]bool{}
	}
	u.skip[name] = true
	delete(u.pending, name)
	u.mu.Unlock()
	slog.Error("recordingupload: backend refused the segment; file kept on the VM and not retried",
		"segment", name, "status", status)
	return outcome{permanent: true}
}

func (u *Uploader) post(ctx context.Context, name, digest string, duration float64, hasDuration bool, size int64, body io.Reader) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(u.APIBase, "/")+uploadPath, body)
	if err != nil {
		return 0, err
	}
	req.ContentLength = size
	req.Header.Set("Authorization", "Bearer "+u.Token())
	req.Header.Set("Content-Type", "video/mp4")
	req.Header.Set("X-VDI-Recording-Filename", name)
	req.Header.Set("X-VDI-Recording-Sha256", digest)
	if hasDuration {
		req.Header.Set("X-VDI-Recording-Duration", strconv.FormatFloat(duration, 'f', -1, 64))
	}

	resp, err := u.client().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}
