package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseAuditLog_Fixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	got := ParseAuditLog(strings.NewReader(string(raw)), time.Now())
	if len(got) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(got), got)
	}
	first := got[0]
	if first.Type != EventExec || first.Binary != "ls" || first.Argv != "ls -la /tmp" {
		t.Fatalf("first event = %+v, want ls/ls -la /tmp", first)
	}
	if first.UID != 1000 || first.CWD != "/home/kasm-user" {
		t.Fatalf("first event ctx = %+v, want uid 1000 cwd /home/kasm-user", first)
	}
	second := got[1]
	if second.Binary != "sudo" || second.UID != 1000 {
		t.Fatalf("second event = %+v, want sudo uid 1000", second)
	}
	third := got[2]
	if third.Binary != "echo" || third.Argv != `/bin/echo hello "world"` {
		t.Fatalf("third event = %+v, want echo with unescaped quotes", third)
	}
	if third.UID != 1001 || third.CWD != "" {
		t.Fatalf("third event ctx = %+v, want uid 1001 empty cwd", third)
	}
}

func TestParseAuditLog_MalformedIgnored(t *testing.T) {
	got := ParseAuditLog(strings.NewReader("garbage\ntype=EXECVE without envelope\n"), time.Now())
	if len(got) != 0 {
		t.Fatalf("got %+v, want empty", got)
	}
}

func TestCollectAuditLog_MissingFile(t *testing.T) {
	_, _, err := CollectAuditLog(filepath.Join("testdata", "does-not-exist.log"), 0, time.Now())
	if !errors.Is(err, ErrAuditdUnavailable) {
		t.Fatalf("err = %v, want ErrAuditdUnavailable", err)
	}
}

func TestCollectAuditLog_OffsetTracking(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	content := "type=SYSCALL msg=audit(1.0:1): uid=1000 comm=\"a\"\n" +
		"type=EXECVE msg=audit(1.0:1): argc=1 a0=\"/bin/a\"\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	evts, off, err := CollectAuditLog(path, 0, time.Now())
	if err != nil || len(evts) != 1 || evts[0].Binary != "a" {
		t.Fatalf("first collect = %+v, off %d, err %v", evts, off, err)
	}
	// Second collect with the returned offset yields nothing new.
	evts, off2, err := CollectAuditLog(path, off, time.Now())
	if err != nil || len(evts) != 0 {
		t.Fatalf("second collect = %+v, err %v, want empty", evts, err)
	}
	if off2 != off {
		t.Fatalf("offset moved without new data: %d -> %d", off, off2)
	}
	// Rotation (file shrunk) restarts from zero.
	if err := os.WriteFile(path, []byte("type=EXECVE msg=audit(2.0:2): argc=1 a0=\"/bin/b\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	evts, _, err = CollectAuditLog(path, off, time.Now())
	if err != nil || len(evts) != 1 || evts[0].Binary != "b" {
		t.Fatalf("post-rotation collect = %+v, err %v", evts, err)
	}
}
