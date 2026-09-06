package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeAuditFixture(t *testing.T, dir string) (home string) {
	t.Helper()
	home = filepath.Join(dir, "home")
	vnc := filepath.Join(home, ".vnc")
	if err := os.MkdirAll(vnc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vnc, "host:1.log"),
		[]byte("noise\nDLP: client 10.0.0.5: sent 100 (100 requested) clipboard bytes, id 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".bash_history"), []byte("ls\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.log"),
		[]byte("type=SYSCALL msg=audit(1.0:1): uid=1000 comm=\"x\"\ntype=CWD msg=audit(1.0:1): cwd=\"/tmp\"\ntype=EXECVE msg=audit(1.0:1): argc=1 a0=\"/bin/x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestCollector_AuditdPreferred(t *testing.T) {
	dir := t.TempDir()
	home := writeAuditFixture(t, dir)
	c := &Collector{HomeDir: home, AuditLogPath: filepath.Join(dir, "audit.log")}
	got := c.Collect(time.Now())
	var clip, exec, shell int
	for _, e := range got {
		switch e.Type {
		case EventClipboard:
			clip++
			if e.Direction != "out" || e.Bytes != 100 {
				t.Fatalf("clipboard = %+v", e)
			}
		case EventExec:
			exec++
			if e.Binary != "x" || e.UID != 1000 {
				t.Fatalf("exec = %+v", e)
			}
		case EventShellFallback:
			shell++
		}
	}
	if clip != 1 || exec != 1 || shell != 0 {
		t.Fatalf("clip=%d exec=%d shell=%d, want 1/1/0: %+v", clip, exec, shell, got)
	}
	// Second tick: nothing new.
	if got := c.Collect(time.Now()); len(got) != 0 {
		t.Fatalf("second collect = %+v, want empty", got)
	}
}

func TestCollector_ShellFallbackWithoutAuditd(t *testing.T) {
	dir := t.TempDir()
	home := writeAuditFixture(t, dir)
	c := &Collector{HomeDir: home, AuditLogPath: filepath.Join(dir, "missing.log")}
	got := c.Collect(time.Now())
	var clip, shell int
	for _, e := range got {
		switch e.Type {
		case EventClipboard:
			clip++
		case EventShellFallback:
			shell++
			if e.Source != "bash_history" || e.Command != "ls" {
				t.Fatalf("shell = %+v", e)
			}
		case EventExec:
			t.Fatalf("exec without auditd: %+v", e)
		}
	}
	if clip != 1 || shell != 1 {
		t.Fatalf("clip=%d shell=%d, want 1/1: %+v", clip, shell, got)
	}
}

func TestCollector_NothingToRead(t *testing.T) {
	c := &Collector{HomeDir: t.TempDir(), AuditLogPath: filepath.Join(t.TempDir(), "missing.log")}
	if got := c.Collect(time.Now()); len(got) != 0 {
		t.Fatalf("got %+v, want empty", got)
	}
}
