package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseShellHistory_Basic(t *testing.T) {
	lines := []string{"ls -la", "", "#1725638400", "  git status  ", "echo secret"}
	got := ParseShellHistory(lines, time.Now())
	if len(got) != 3 {
		t.Fatalf("got %+v, want 3 events (empty + #ts skipped)", got)
	}
	if got[0].Type != EventShellFallback || got[0].Command != "ls -la" || got[0].Source != "bash_history" {
		t.Fatalf("first = %+v", got[0])
	}
	if got[1].Command != "git status" {
		t.Fatalf("second not trimmed: %+v", got[1])
	}
}

func TestParseShellHistory_Cap(t *testing.T) {
	var lines []string
	for i := 0; i < maxShellHistoryLines+20; i++ {
		lines = append(lines, "cmd")
	}
	if got := ParseShellHistory(lines, time.Now()); len(got) != maxShellHistoryLines {
		t.Fatalf("got %d events, want cap %d", len(got), maxShellHistoryLines)
	}
}

func TestTailFile_MissingIsEmpty(t *testing.T) {
	lines, off, err := TailFile(filepath.Join(t.TempDir(), "nope.log"), 42)
	if err != nil || len(lines) != 0 || off != 42 {
		t.Fatalf("lines=%v off=%d err=%v, want empty/42/nil", lines, off, err)
	}
}

func TestTailFile_AppendsOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "h")
	if err := os.WriteFile(path, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, off, err := TailFile(path, 0)
	if err != nil || len(lines) != 2 || lines[0] != "a" {
		t.Fatalf("lines=%v err=%v", lines, err)
	}
	if err := os.WriteFile(path, []byte("a\nb\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, _, err = TailFile(path, off)
	if err != nil || len(lines) != 1 || lines[0] != "c" {
		t.Fatalf("incremental lines=%v err=%v", lines, err)
	}
}

func TestFindKasmLog_Newest(t *testing.T) {
	dir := t.TempDir()
	vnc := filepath.Join(dir, ".vnc")
	if err := os.MkdirAll(vnc, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(vnc, "host:1.log")
	newer := filepath.Join(vnc, "host:2.log")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Force distinct mtimes.
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if got := FindKasmLog(dir); got != newer {
		t.Fatalf("FindKasmLog = %q, want %q", got, newer)
	}
	if got := FindKasmLog(t.TempDir()); got != "" {
		t.Fatalf("FindKasmLog empty dir = %q, want empty", got)
	}
}
