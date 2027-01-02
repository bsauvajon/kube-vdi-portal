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
	if err := os.MkdirAll(home, 0o755); err != nil {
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
	var exec, shell int
	for _, e := range got {
		switch e.Type {
		case EventExec:
			exec++
			if e.Binary != "x" || e.UID != 1000 {
				t.Fatalf("exec = %+v", e)
			}
		case EventShellFallback:
			shell++
		}
	}
	if exec != 1 || shell != 0 {
		t.Fatalf("exec=%d shell=%d, want 1/0: %+v", exec, shell, got)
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
	var shell int
	for _, e := range got {
		switch e.Type {
		case EventShellFallback:
			shell++
			if e.Source != "bash_history" || e.Command != "ls" {
				t.Fatalf("shell = %+v", e)
			}
		case EventExec:
			t.Fatalf("exec without auditd: %+v", e)
		}
	}
	if shell != 1 {
		t.Fatalf("shell=%d, want 1: %+v", shell, got)
	}
}

func TestCollector_NothingToRead(t *testing.T) {
	c := &Collector{HomeDir: t.TempDir(), AuditLogPath: filepath.Join(t.TempDir(), "missing.log")}
	if got := c.Collect(time.Now()); len(got) != 0 {
		t.Fatalf("got %+v, want empty", got)
	}
}
