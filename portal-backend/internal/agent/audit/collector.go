package audit

import (
	"log/slog"
	"os"
	"strings"
	"time"
)

// Collector gathers in-VM trace events from the guest's local sources
// (SNDS §7 phase 2). It owns the tail offsets so each line is collected
// exactly once across heartbeat ticks, and it never returns an error:
// every source is best-effort, failures are debug-logged, and an auditd
// miss degrades to shell history (documented as circumventable).
type Collector struct {
	// HomeDir is the desktop user's home (KasmVNC log + shell history).
	HomeDir string
	// AuditLogPath overrides DefaultAuditLogPath (images, tests).
	AuditLogPath string

	auditOffset int64
	kasmLog     string
	kasmOffset  int64
	shellOffset int64
}

// Collect reads every source newer than the last call and returns the new
// events. Safe to call every heartbeat tick; never fails.
func (c *Collector) Collect(now time.Time) []InVmEvent {
	var out []InVmEvent
	out = append(out, c.collectClipboard(now)...)
	out = append(out, c.collectExec(now)...)
	return out
}

func (c *Collector) auditPath() string {
	if c.AuditLogPath != "" {
		return c.AuditLogPath
	}
	return DefaultAuditLogPath
}

func (c *Collector) collectClipboard(now time.Time) []InVmEvent {
	if c.kasmLog == "" {
		c.kasmLog = FindKasmLog(c.HomeDir)
		if c.kasmLog == "" {
			return nil
		}
	}
	// The instance log path is stable per boot; re-resolve if it vanished
	// (log rotation renames the file).
	if _, err := os.Stat(c.kasmLog); err != nil {
		c.kasmLog = FindKasmLog(c.HomeDir)
		c.kasmOffset = 0
		if c.kasmLog == "" {
			return nil
		}
	}
	lines, off, err := TailFile(c.kasmLog, c.kasmOffset)
	if err != nil {
		slog.Debug("audit: clipboard tail failed", "path", c.kasmLog, "error", err)
		return nil
	}
	c.kasmOffset = off
	return ParseDLPLog(strings.NewReader(strings.Join(lines, "\n")), now)
}

func (c *Collector) collectExec(now time.Time) []InVmEvent {
	events, off, err := CollectAuditLog(c.auditPath(), c.auditOffset, now)
	if err == nil {
		c.auditOffset = off
		return events
	}
	if err != ErrAuditdUnavailable {
		slog.Debug("audit: auditd read failed", "path", c.auditPath(), "error", err)
	}
	return c.collectShellFallback(now)
}

func (c *Collector) collectShellFallback(now time.Time) []InVmEvent {
	path := ShellHistoryPath(c.HomeDir)
	lines, off, err := TailFile(path, c.shellOffset)
	if err != nil {
		slog.Debug("audit: shell history tail failed", "path", path, "error", err)
		return nil
	}
	c.shellOffset = off
	return ParseShellHistory(lines, now)
}
