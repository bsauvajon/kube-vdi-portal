package selkiesconfig

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"kube-vdi/backend/internal/desktop/selkies"
)

// Recorder supervises the Selkies session recording: it polls the local
// Selkies server over the operator HTTP API and (re)starts a timestamped
// recording whenever none is active, so a server restart, a GPO change or a
// crash never leaves a session unrecorded. On shutdown it stops the current
// recording cleanly. It never creates files itself: Selkies runs as
// vdi-selkies and writes into Dir, which is owned by vdi-selkies (0700) and is
// Selkies' file-manager directory; the agent (root) only sends relative names
// over the API (Selkies refuses absolute paths).
type Recorder struct {
	Client   *selkies.Client
	Dir      string        // /var/lib/vdi/recordings
	Session  string        // VDI_SESSION_NAME
	Interval time.Duration // defaults to 2s
}

// Run loops until ctx is cancelled: whenever the server is healthy and no
// recording is active (startup, restart after a GPO change, crash), it starts
// a new timestamped file; on shutdown it closes the active recording (fMP4:
// every segment is readable from its first frame, even after a hard cut).
// Transient errors are logged and retried on the next tick; Run never crashes
// and returns nil once ctx is done.
func (r *Recorder) Run(ctx context.Context) error {
	if r.Client == nil {
		return fmt.Errorf("selkies recorder: nil Client")
	}
	interval := r.Interval
	if interval == 0 {
		interval = 2 * time.Second
	}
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
		if active {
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
		slog.Info("selkies recording started", "path", abs)
	}

	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := r.Client.StopRecording(sctx); err != nil {
				slog.Warn("selkies recording stop failed", "error", err)
			}
			cancel()
			return nil
		case <-ticker.C:
			tick()
		}
	}
}
