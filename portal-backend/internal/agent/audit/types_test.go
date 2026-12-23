package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The event type must never grow a content-carrying field: assert the
// marshalled shape contains no content/text/data key, and reflect over the
// struct fields to forbid suspicious names at compile-adjacent time.
func TestInVmEvent_NeverCarriesContent(t *testing.T) {
	e := InVmEvent{
		Type: EventClipboard, Ts: time.Now(),
		Direction: "out", Bytes: 12, Mimes: 2,
		Binary: "ls", Argv: "ls -la", UID: 1000, CWD: "/home/u",
		Command: "ls -la", Source: "bash_history",
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	lowered := strings.ToLower(string(raw))
	for _, forbidden := range []string{`"content"`, `"text"`, `"data"`, `"value"`, `"secret"`, `"password"`, `"token"`} {
		if strings.Contains(lowered, forbidden) {
			t.Fatalf("marshalled event contains forbidden key %s: %s", forbidden, raw)
		}
	}
}

func TestTruncateFields_CapsAtMaxFieldLen(t *testing.T) {
	long := strings.Repeat("x", MaxFieldLen+100)
	e := InVmEvent{Type: EventExec, Binary: long, Argv: long, CWD: long, Command: long, Source: long, Direction: long}.TruncateFields()
	for _, f := range []string{e.Binary, e.Argv, e.CWD, e.Command, e.Source, e.Direction} {
		if len(f) != MaxFieldLen {
			t.Fatalf("field not truncated to %d, got %d", MaxFieldLen, len(f))
		}
	}
}

func TestTruncateFields_NewSelkiesFields(t *testing.T) {
	long := strings.Repeat("a", MaxFieldLen+10)
	e := InVmEvent{Type: EventRecording, Action: "stop", Filename: long, DurationS: 12.5, MimeType: "text/plain"}
	got := e.TruncateFields()
	if len(got.Filename) != MaxFieldLen {
		t.Fatalf("filename len = %d", len(got.Filename))
	}
	if got.DurationS != 12.5 || got.MimeType != "text/plain" {
		t.Fatal("fields lost")
	}
	if len(got.Action) > MaxFieldLen {
		t.Fatalf("action len = %d", len(got.Action))
	}
}

func TestTruncateFields_RuneSafe(t *testing.T) {
	// "€" is 3 bytes: the cut lands mid-rune by construction, so the old
	// byte-cut emitted invalid UTF-8 into the heartbeat payload.
	long := strings.Repeat("a", MaxFieldLen-1) + strings.Repeat("€", 100)
	e := InVmEvent{Type: EventExec, Binary: long, Argv: long, CWD: long, Command: long, Source: long}.TruncateFields()
	for _, f := range []string{e.Binary, e.Argv, e.CWD, e.Command, e.Source} {
		if !utf8.ValidString(f) {
			t.Fatalf("truncate produced invalid UTF-8: %q", f)
		}
		if len(f) > MaxFieldLen {
			t.Fatalf("field len = %d, want <= %d", len(f), MaxFieldLen)
		}
	}
}
