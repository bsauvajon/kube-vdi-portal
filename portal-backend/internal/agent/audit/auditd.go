package audit

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrAuditdUnavailable signals that no audit trail could be read (auditd
// not running, log absent or unreadable). It is never fatal: the caller
// falls back to shell history (see shellhist.go) and documents the
// degraded mode.
var ErrAuditdUnavailable = errors.New("audit: auditd trail unavailable")

// DefaultAuditLogPath is the auditd log carrying execve records once the
// image enables the rule `-a always,exit -F arch=b64 -S execve -k vdi-exec`
// (see docs/audit-in-vm.md). Injectable for tests via ParseAuditLog.
const DefaultAuditLogPath = "/var/log/audit/audit.log"

var (
	auditSerial = regexp.MustCompile(`msg=audit\((\d+\.\d+:\d+)\)`)
	auditType   = regexp.MustCompile(`type=(\w+)`)
	auditUID    = regexp.MustCompile(`\buid=(\d+)`)
	auditCWD    = regexp.MustCompile(`\bcwd="([^"]*)"`)
	auditArg    = regexp.MustCompile(`\ba(\d+)="((?:[^"\\]|\\.)*)"`)
)

// ParseAuditLog groups Linux audit records by their msg=audit(serial)
// envelope and emits one exec event per EXECVE group: the basename of a0,
// the full argv (truncated), the acting uid (from the SYSCALL record) and
// the cwd (from the CWD record). Groups without EXECVE, unreadable args,
// or kernel threads (auid 4294967295 with uid 0 and no SYSCALL context)
// are still emitted when an EXECVE record exists — the backend treats the
// uid as advisory. Malformed lines are skipped, never fatal.
func ParseAuditLog(r io.Reader, now time.Time) []InVmEvent {
	type group struct {
		uid  string
		cwd  string
		args map[int]string
	}
	groups := map[string]*group{}
	var order []string

	for _, line := range readLines(r) {
		mSerial := auditSerial.FindStringSubmatch(line)
		if mSerial == nil {
			continue
		}
		id := mSerial[1]
		g, ok := groups[id]
		if !ok {
			g = &group{args: map[int]string{}}
			groups[id] = g
			order = append(order, id)
		}
		typ := ""
		if m := auditType.FindStringSubmatch(line); m != nil {
			typ = m[1]
		}
		switch typ {
		case "SYSCALL":
			if m := auditUID.FindStringSubmatch(line); m != nil {
				g.uid = m[1]
			}
		case "CWD":
			if m := auditCWD.FindStringSubmatch(line); m != nil {
				g.cwd = unescape(m[1])
			}
		case "EXECVE":
			for _, m := range auditArg.FindAllStringSubmatch(line, -1) {
				i, err := strconv.Atoi(m[1])
				if err != nil {
					continue
				}
				g.args[i] = unescape(m[2])
			}
		}
	}

	var out []InVmEvent
	for _, id := range order {
		g := groups[id]
		a0, ok := g.args[0]
		if !ok || a0 == "" {
			continue
		}
		argv := make([]string, 0, len(g.args))
		for i := 0; ; i++ {
			a, ok := g.args[i]
			if !ok {
				break
			}
			argv = append(argv, a)
		}
		var uid int64
		if g.uid != "" {
			uid, _ = strconv.ParseInt(g.uid, 10, 64)
		}
		out = append(out, InVmEvent{
			Type:   EventExec,
			Ts:     now,
			Binary: filepath.Base(a0),
			Argv:   strings.Join(argv, " "),
			UID:    uid,
			CWD:    g.cwd,
		})
	}
	return out
}

// CollectAuditLog tails path (offset-tracked) and parses new records.
// A missing file yields ErrAuditdUnavailable so the caller can degrade to
// shell history.
func CollectAuditLog(path string, offset int64, now time.Time) (events []InVmEvent, newOffset int64, err error) {
	if _, statErr := os.Stat(path); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, offset, ErrAuditdUnavailable
		}
		return nil, offset, statErr
	}
	lines, newOffset, err := TailFile(path, offset)
	if err != nil {
		return nil, offset, err
	}
	return ParseAuditLog(strings.NewReader(strings.Join(lines, "\n")), now), newOffset, nil
}

// unescape decodes auditd's quoted-string escapes (\" and \\).
func unescape(s string) string {
	s = strings.ReplaceAll(s, `\\`, "\x00")
	s = strings.ReplaceAll(s, `\"`, `"`)
	return strings.ReplaceAll(s, "\x00", `\`)
}
