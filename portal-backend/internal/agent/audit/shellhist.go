package audit

import (
	"path/filepath"
	"strings"
	"time"
)

// maxShellHistoryLines bounds how many trailing history lines a single
// collection turns into events.
const maxShellHistoryLines = 50

// ParseShellHistory converts trailing bash history lines into
// shell_fallback events, each marked Source "bash_history". Empty lines
// and history timestamps ("#1234567890" control lines) are skipped.
// Callers pass only the lines appended since the last tick (offset-tracked
// tail), so repeats are the caller's concern, not the parser's.
//
// This source is inherently circumventable (HISTFILE unset, alternate
// shells, prefix-space HISTCONTROL) — every event carries its source so
// the SIEM never mistakes it for tamper-proof evidence.
func ParseShellHistory(lines []string, now time.Time) []InVmEvent {
	var out []InVmEvent
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") && isUnixTs(line[1:]) {
			continue
		}
		out = append(out, InVmEvent{
			Type:    EventShellFallback,
			Ts:      now,
			Command: line,
			Source:  "bash_history",
		})
		if len(out) >= maxShellHistoryLines {
			break
		}
	}
	return out
}

// ShellHistoryPath returns the desktop user's bash history location.
func ShellHistoryPath(homeDir string) string {
	return filepath.Join(homeDir, ".bash_history")
}

func isUnixTs(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
