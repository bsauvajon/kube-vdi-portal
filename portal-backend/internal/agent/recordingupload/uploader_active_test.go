package recordingupload

import (
	"context"
	"os"
	"testing"
	"time"
)

// --- F4: a segment of a previous agent life must never be uploaded nor deleted ---

// The recorder only knows the name of the segment IT started. After an agent
// restart the segment Selkies is still writing was started by a previous life,
// so ActiveName() returns ("", false) and the name guard is inoperative. The
// mtime grace period alone cannot protect it: a static screen writes nothing
// for 30 s, so the segment would be uploaded TRUNCATED and then deleted after
// the ack (loss of the end of the recording).
//
// While Selkies declares an active recording, the sweep must therefore skip
// every candidate that was not explicitly notified as finalized.
func TestUploader_SkipsEveryNonNotifiedCandidateWhileRecordingIsActive(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	// A segment of a previous agent life: idle for far longer than the grace
	// period, and this process never started it.
	up.GracePeriod = time.Second
	up.ActiveName = func() (string, bool) { return "", false } // unknown to this life
	up.RecordingActive = func() bool { return true }

	stale := writeSegment(t, dir, "s1-1798065964.mp4", []byte("truncated-so-far"), time.Now().Add(-time.Hour))

	res := up.RunOnce(context.Background())
	if res.Uploaded != 0 || res.Failed != 0 {
		t.Fatalf("result = %+v, want nothing attempted while a recording is active", res)
	}
	if got := len(backend.snapshot()); got != 0 {
		t.Errorf("requests = %d, want 0", got)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Errorf("the in-progress segment was removed: %v", err)
	}
}

// A segment explicitly notified as finalized (the recording.stop webhook) is
// still uploaded while another recording is in progress: the guard protects
// only files whose finalization is unknown.
func TestUploader_NotifiedSegmentIsUploadedEvenWhileAnotherRecordingIsActive(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Second
	up.ActiveName = func() (string, bool) { return "s1-1798065965.mp4", true }
	up.RecordingActive = func() bool { return true }

	previous := writeSegment(t, dir, "s1-1798065964.mp4", []byte("finalized"), time.Now().Add(-time.Hour))
	active := writeSegment(t, dir, "s1-1798065965.mp4", []byte("in-progress"), time.Now().Add(-time.Hour))
	up.Notify("s1-1798065964.mp4", 42)

	res := up.RunOnce(context.Background())
	if res.Uploaded != 1 {
		t.Fatalf("result = %+v, want the notified segment uploaded", res)
	}
	if _, err := os.Stat(previous); !os.IsNotExist(err) {
		t.Errorf("the notified segment was not deleted after the ack: %v", err)
	}
	if _, err := os.Stat(active); err != nil {
		t.Errorf("the active segment was touched: %v", err)
	}
}

// A previous segment finalized before a Selkies restart (never notified) must
// still be caught up by the periodic sweep while a NEW segment is actively
// recording, as long as this process knows the active segment's name (the
// name guard protects it). The old global skip starved it until the end of
// the current recording (spec §4.2).
func TestUploader_CatchesUpPreviousFinalizedSegmentWhileAKnownSegmentIsActive(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Second
	up.ActiveName = func() (string, bool) { return "s1-1798065965.mp4", true }
	up.RecordingActive = func() bool { return true }

	previous := writeSegment(t, dir, "s1-1798065964.mp4", []byte("finalized-before-restart"), time.Now().Add(-time.Hour))
	active := writeSegment(t, dir, "s1-1798065965.mp4", []byte("in-progress"), time.Now().Add(-time.Hour))

	res := up.RunOnce(context.Background())
	if res.Uploaded != 1 {
		t.Fatalf("result = %+v, want the previous finalized segment uploaded", res)
	}
	if _, err := os.Stat(previous); !os.IsNotExist(err) {
		t.Errorf("the previous finalized segment was not deleted after the ack: %v", err)
	}
	if _, err := os.Stat(active); err != nil {
		t.Errorf("the known active segment was touched: %v", err)
	}
}

// Once Selkies reports no active recording, the stale catch-up sweep resumes.
func TestUploader_ResumesCatchUpWhenNoRecordingIsActive(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Second
	up.ActiveName = func() (string, bool) { return "", false }
	up.RecordingActive = func() bool { return false }

	stale := writeSegment(t, dir, "s1-1798065964.mp4", []byte("finalized-while-down"), time.Now().Add(-time.Hour))

	res := up.RunOnce(context.Background())
	if res.Uploaded != 1 {
		t.Fatalf("result = %+v, want the stale segment uploaded", res)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the stale segment was not deleted after the ack: %v", err)
	}
}

// A nil RecordingActive provider keeps the previous behaviour (name guard +
// grace period only), so an uploader wired without a recorder is unchanged.
func TestUploader_NilRecordingActiveKeepsThePreviousBehaviour(t *testing.T) {
	dir := t.TempDir()
	backend := &fakeBackend{}
	srv := backend.server(t)
	up := newTestUploader(t, srv, dir)
	up.GracePeriod = time.Second

	writeSegment(t, dir, "s1-1798065964.mp4", []byte("old"), time.Now().Add(-time.Hour))

	if res := up.RunOnce(context.Background()); res.Uploaded != 1 {
		t.Fatalf("result = %+v, want the stale segment uploaded", res)
	}
}
