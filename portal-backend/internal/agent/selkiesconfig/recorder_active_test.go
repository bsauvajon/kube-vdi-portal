package selkiesconfig

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// --- F4: the active segment must survive an agent restart ---

// A segment Selkies is still writing when the agent restarts was started by a
// PREVIOUS agent life, so this process never recorded its name. Without a
// persisted mark the uploader's active-segment guard is inoperative and only
// the 30 s mtime grace protects the file: a static screen (no write for 30 s)
// makes it a candidate, and it is then uploaded truncated and DELETED after
// the ack. The recorder must re-adopt the name from the mark on disk.
func TestRecorder_AdoptsTheActiveSegmentOfAPreviousLife(t *testing.T) {
	fs := newFakeSelkies()
	fs.setActive(true) // Selkies is still recording a segment this process never started
	srv := fs.server(t)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".active-segment"), []byte("s1-1798065964.mp4"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Selkies is writing the segment, so its file is on disk.
	if err := os.WriteFile(filepath.Join(dir, "s1-1798065964.mp4"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	rc := newTestRecorder(t, fs, srv, dir)
	rc.SetDesired(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	waitFor(t, func() bool {
		name, ok := rc.ActiveName()
		return ok && name == "s1-1798065964.mp4"
	})

	starts, stops, _ := fs.snapshot()
	if len(starts) != 0 {
		t.Errorf("starts = %v, want none (a segment is already active)", starts)
	}
	if stops != 0 {
		t.Errorf("stops = %d, want none (desired=true, nothing to finalize)", stops)
	}
	if !rc.IsRecordingActive() {
		t.Error("IsRecordingActive() = false, want true while Selkies declares an active recording")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// The adopted name must never be a foreign segment: a mark left by another
// session (or a corrupted file) is ignored, and the recorder stays in the
// "active but unnamed" state, which makes the uploader keep every
// non-notified candidate.
func TestRecorder_IgnoresAMarkThatIsNotThisSessionsSegment(t *testing.T) {
	for _, content := range []string{"s2-1798065964.mp4", "not-a-segment", "", "s1-1798065964.mkv"} {
		fs := newFakeSelkies()
		fs.setActive(true)
		srv := fs.server(t)

		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".active-segment"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		rc := newTestRecorder(t, fs, srv, dir)
		rc.SetDesired(true)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- rc.Run(ctx) }()

		// Wait for at least one full tick AFTER the status poll answered
		// (the poll itself is done before the tick calls adoptActiveMark),
		// so the absence of adoption is observed on the recorder's own loop
		// and not merely the conservative pre-tick default.
		waitFor(t, func() bool { return fs.statusCheckCount() >= 2 })
		if name, ok := rc.ActiveName(); ok {
			t.Errorf("mark %q: ActiveName() = (%q, true), want no adopted name", content, name)
		}

		cancel()
		<-done
	}
}

// The mark must be written when THIS life starts a segment, so the next
// restart can adopt it.
func TestRecorder_MarksTheSegmentItStartsOnDisk(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	dir := t.TempDir()
	rc := newTestRecorder(t, fs, srv, dir)
	rc.SetDesired(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) == 1 })
	starts, _, _ := fs.snapshot()

	raw, err := os.ReadFile(filepath.Join(dir, ".active-segment"))
	if err != nil {
		t.Fatalf("the active-segment mark was not written: %v", err)
	}
	if string(raw) != starts[0] {
		t.Errorf("mark = %q, want the started segment %q", raw, starts[0])
	}

	// Finalizing the segment clears the mark: the file is now uploadable.
	rc.SetDesired(false)
	waitFor(t, func() bool { _, stops, _ := fs.snapshot(); return stops >= 1 })
	waitFor(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, ".active-segment"))
		return os.IsNotExist(err)
	})

	cancel()
	<-done
}

// A mark naming a file that no longer exists (Selkies restarted and started a
// new segment) must not make the uploader protect a finalized file forever:
// the name is adopted only while the file is still on disk.
func TestRecorder_DropsAMarkWhoseSegmentIsGone(t *testing.T) {
	fs := newFakeSelkies()
	fs.setActive(true)
	srv := fs.server(t)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".active-segment"), []byte("s1-1798065964.mp4"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The segment named by the mark is not on disk anymore.

	rc := newTestRecorder(t, fs, srv, dir)
	rc.SetDesired(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	// Prove Run executed its tick loop (and therefore adoptActiveMark) before
	// asserting no adoption: IsRecordingActive() alone is true by default.
	waitFor(t, func() bool { return fs.statusCheckCount() >= 2 })
	if name, ok := rc.ActiveName(); ok {
		t.Errorf("ActiveName() = (%q, true), want no adopted name for a vanished segment", name)
	}

	cancel()
	<-done
}

// IsRecordingActive must be conservative before any status query succeeded:
// an unknown state is treated as "recording", so the uploader keeps every
// non-notified candidate instead of risking a truncated upload + deletion.
func TestRecorder_IsRecordingActiveIsConservativeUntilObserved(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	rc := newTestRecorder(t, fs, srv, t.TempDir())
	if !rc.IsRecordingActive() {
		t.Fatal("IsRecordingActive() = false before any observation, want true (conservative)")
	}

	rc.SetDesired(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	// Selkies reports inactive, so the recorder starts a segment: still active.
	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) == 1 })
	if !rc.IsRecordingActive() {
		t.Error("IsRecordingActive() = false after a segment was started, want true")
	}

	// Policy disabled → the segment is finalized and nothing is active.
	rc.SetDesired(false)
	waitFor(t, func() bool { _, stops, _ := fs.snapshot(); return stops >= 1 })
	waitFor(t, func() bool { return !rc.IsRecordingActive() })

	cancel()
	<-done
}

// The mark must never be mistaken for a segment by the uploader: it does not
// match the <session>-<unix>.mp4 shape.
func TestActiveMarkIsNotASegmentName(t *testing.T) {
	if filepath.Ext(activeMarkName) == ".mp4" {
		t.Fatalf("activeMarkName %q looks like a segment", activeMarkName)
	}
	if activeMarkName != filepath.Base(activeMarkName) {
		t.Fatalf("activeMarkName %q must be a plain basename", activeMarkName)
	}
}

// The mark is written with restrictive permissions: it lives in the
// 0700 vdi-selkies directory but must not be world-readable anyway.
func TestRecorder_MarkIsWrittenWithRestrictivePermissions(t *testing.T) {
	fs := newFakeSelkies()
	srv := fs.server(t)
	dir := t.TempDir()
	rc := newTestRecorder(t, fs, srv, dir)
	rc.SetDesired(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()

	waitFor(t, func() bool { starts, _, _ := fs.snapshot(); return len(starts) == 1 })
	info, err := os.Stat(filepath.Join(dir, ".active-segment"))
	if err != nil {
		t.Fatalf("mark not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("mark permissions = %o, want no group/other access", perm)
	}

	cancel()
	<-done
	_ = time.Now
}
