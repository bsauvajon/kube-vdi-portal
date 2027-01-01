package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/agent/heartbeat"
	"kube-vdi/backend/internal/agent/recordingupload"
	"kube-vdi/backend/internal/agent/selkiesconfig"
	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/desktop/selkies"
)

// recordingsDir is the guest directory Selkies writes segments into
// (0700 vdi-selkies, outside the NFS home).
const recordingsDir = "/var/lib/vdi/recordings"

// shutdownBudget bounds the whole final-flush sequence (spec §3): DELETE
// /api/recording → wait for recording.stop → upload → final heartbeat.
// Past that, the agent stops anyway with an error logged: the segment stays
// readable on disk and is picked up by the next start. A var (not a const) so
// tests can shorten it without waiting the real budget.
var shutdownBudget = 15 * time.Second

// finalHeartbeatBudget is the slice of shutdownBudget RESERVED for the final
// heartbeat (not an addition to it): the recorder wait and the upload get
// shutdownBudget - finalHeartbeatBudget, and FinalFlush gets a fresh context of
// this size whenever that work budget is already spent.
var finalHeartbeatBudget = 2 * time.Second

// recordingsLeg wires the Selkies recorder (GPO-driven), the segment uploader
// and the shutdown flush into the agent. It is a no-op on the KasmVNC stack
// and on headless batch VMIs: KasmVNC has no recorder, so nothing must
// regress there.
type recordingsLeg struct {
	recorder *selkiesconfig.Recorder
	uploader *recordingupload.Uploader

	// runner is the agent's heartbeat leg: its final flush carries the
	// accumulated events (recording.stop) to the backend.
	runner *heartbeat.Runner

	recorderWG sync.WaitGroup
}

// startRecordingsLeg wraps the heartbeat's ApplyKasmConfig so that, once the
// first Selkies config has been applied, the recorder and the uploader run
// for the lifetime of the agent. The GPO recordingEnabled state delivered by
// every heartbeat is pushed to the recorder, which starts or finalizes the
// current segment accordingly.
//
// It returns nil when the stack has no recorder (KasmVNC, batch).
func startRecordingsLeg(ctx context.Context, cfg *Config) *recordingsLeg {
	if cfg.BatchMode || cfg.Stack != desktop.StackSelkies || cfg.Heartbeat.ApplyKasmConfig == nil {
		return nil
	}

	name := cfg.Heartbeat.Name
	subfolder := "/api/v1/vdi-sessions/" + name + "/vnc"

	// The wrapper must be in place BEFORE the Runner copies its Config:
	// Runner.cfg is a value copy, so wrapping cfg.Heartbeat afterwards would
	// leave the heartbeat loop calling the original, unwrapped ApplyKasmConfig
	// and the recorder would never start.
	leg := &recordingsLeg{}
	var once sync.Once
	baseApply := cfg.Heartbeat.ApplyKasmConfig
	var recorder *selkiesconfig.Recorder
	cfg.Heartbeat.ApplyKasmConfig = func(kc heartbeat.KasmConfig) error {
		// Before a Selkies restart triggered by a config change, ask for the
		// recording to stop: Selkies only emits recording.stop on
		// DELETE /api/recording, never on SIGTERM.
		selkiesconfig.StopRecordingBeforeRestart = func(sc selkiesconfig.Config) error {
			c := &selkies.Client{
				Origin:      "https://127.0.0.1:6901",
				Subfolder:   sc.Subfolder,
				MasterToken: sc.MasterToken,
				HTTP: &http.Client{
					Timeout:   5 * time.Second,
					Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // loopback Selkies self-signed cert
				},
			}
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
			defer cancel()
			return c.StopRecording(stopCtx)
		}

		if err := baseApply(kc); err != nil {
			return err
		}

		once.Do(func() {
			runner := leg.runner
			uploader := &recordingupload.Uploader{
				APIBase:           cfg.Heartbeat.APIBase,
				Dir:               recordingsDir,
				Session:           name,
				Token:             runner.Token,
				RecoverCredential: runner.RecoverCredential,
				// The uploader must never touch the segment Selkies is still
				// writing — including one started by a previous agent life,
				// whose name this process only knows through the on-disk mark
				// the recorder adopts at startup.
				ActiveName:      func() (string, bool) { return recorder.ActiveName() },
				RecordingActive: func() bool { return recorder.IsRecordingActive() },
			}
			recorder = &selkiesconfig.Recorder{
				Client: &selkies.Client{
					Origin:      "https://127.0.0.1:6901",
					Subfolder:   subfolder,
					MasterToken: kc.SelkiesMasterToken,
					HTTP: &http.Client{
						Timeout:   10 * time.Second,
						Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // loopback Selkies self-signed cert
					},
				},
				Dir:     recordingsDir,
				Session: name,
				// The webhook buffer lets the flush observe recording.stop
				// without draining it: the event still reaches the backend on
				// the final heartbeat.
				Events:      traceBuffer(cfg),
				OnFinalized: uploader.Notify,
			}
			leg.recorder = recorder
			leg.uploader = uploader
			// Set the initial desired state BEFORE starting Run: a first
			// heartbeat with recordingEnabled=false must never race a segment
			// start in the recorder's first tick.
			recorder.SetDesired(kc.RecordingEnabled)

			leg.recorderWG.Add(1)
			go func() {
				defer leg.recorderWG.Done()
				_ = recorder.Run(ctx)
			}()
			go uploader.Run(ctx)
		})

		// The GPO state is re-evaluated on every heartbeat: a hot toggle
		// starts or finalizes a segment without restarting Selkies.
		if recorder != nil {
			recorder.SetDesired(kc.RecordingEnabled)
		}
		return nil
	}

	leg.runner = heartbeat.NewRunner(cfg.Heartbeat)
	cfg.Heartbeat = leg.runner.Config()
	return leg
}

// traceBuffer returns the buffer the webhook receiver feeds, so the recorder's
// flush can observe recording.stop on it.
func traceBuffer(cfg *Config) *audit.Buffer {
	if cfg.AuditReceiver == nil {
		return nil
	}
	return cfg.AuditReceiver.Buffer
}

// flushFinal implements the bounded shutdown sequence of spec §3:
//  1. the recorder's Run issues DELETE /api/recording and waits (bounded) for
//     the recording.stop event — the webhook receiver must still be serving;
//  2. the finalized segment is uploaded;
//  3. one last heartbeat carries the accumulated events and the applied
//     policy hash.
//
// The whole sequence is bounded by shutdownBudget (the final heartbeat's
// finalHeartbeatBudget is RESERVED inside that envelope, never added to it);
// past it the agent stops with an error logged and the segment stays readable
// on disk.
func (l *recordingsLeg) flushFinal(ctx context.Context) {
	if l == nil {
		return
	}
	base := context.WithoutCancel(ctx)
	budgetCtx, budgetCancel := context.WithTimeout(base, shutdownBudget)
	defer budgetCancel()

	// Reserve the final heartbeat inside the overall 15 s envelope (spec §3):
	// the recorder wait and the upload only get what is left, so the last
	// heartbeat always has its short budget.
	reserve := finalHeartbeatBudget
	if reserve > shutdownBudget {
		reserve = shutdownBudget
	}
	workCtx, workCancel := context.WithTimeout(budgetCtx, shutdownBudget-reserve)
	defer workCancel()

	done := make(chan struct{})
	go func() { l.recorderWG.Wait(); close(done) }()
	finalized := true
	select {
	case <-done:
	case <-workCtx.Done():
		// Spec §3 allows forcing the stop past the budget, but never at the
		// cost of the accumulated audit events: the upload and the recorder
		// wait are skipped, the final heartbeat still goes out below on its
		// own short budget.
		finalized = false
		slog.Error("recordings: final flush exceeded its budget before the segment was finalized; the file stays readable and is picked up at the next start")
	}

	if finalized && l.uploader != nil {
		if res := l.uploader.RunOnce(workCtx); res.Failed > 0 {
			slog.Error("recordings: the final segment could not be uploaded; it stays on the VM disk and is retried at the next start",
				"failed", res.Failed, "retryIn", res.RetryAfter)
		}
	}

	if l.runner != nil {
		// The heartbeat must never start on an already-expired context: if
		// the work leg did not finalize or the overall budget expired before
		// FinalFlush (e.g. a slow upload consumed the remaining time), fall
		// back to a fresh, short finalHeartbeatBudget so recording.stop and
		// the other buffered events are still delivered before exit.
		hbCtx := budgetCtx
		var hbCancel context.CancelFunc
		if !finalized || budgetCtx.Err() != nil {
			hbCtx, hbCancel = context.WithTimeout(base, finalHeartbeatBudget)
		}
		if err := l.runner.FinalFlush(hbCtx); err != nil {
			slog.Error("recordings: the final heartbeat failed, recording.stop may not have reached the backend", "error", err)
		}
		if hbCancel != nil {
			hbCancel()
		}
	}
}
