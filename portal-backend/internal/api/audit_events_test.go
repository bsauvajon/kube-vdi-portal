package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestValidateInVmEvents_Empty(t *testing.T) {
	now := time.Now()
	for _, raw := range []string{"", "null"} {
		valid, dropped := ValidateInVmEvents(json.RawMessage(raw), "ns", "sess", "user", now)
		if len(valid) != 0 || dropped != 0 {
			t.Fatalf("raw %q: valid=%d dropped=%d, want 0/0", raw, len(valid), dropped)
		}
	}
}

func TestValidateInVmEvents_MalformedArray(t *testing.T) {
	valid, dropped := ValidateInVmEvents(json.RawMessage(`"boom"`), "ns", "sess", "user", time.Now())
	if len(valid) != 0 || dropped != 1 {
		t.Fatalf("valid=%d dropped=%d, want 0/1", len(valid), dropped)
	}
}

func TestValidateInVmEvents_ValidAndIdentityInjected(t *testing.T) {
	now := time.Now()
	raw := `[
	  {"type":"clipboard","ts":"` + now.Format(time.RFC3339) + `","direction":"out","bytes":482},
	  {"type":"exec","binary":"ls","argv":"ls -la","uid":1000,"cwd":"/home/u"},
	  {"type":"shell_fallback","command":"git status","source":"bash_history"}
	]`
	valid, dropped := ValidateInVmEvents(json.RawMessage(raw), "ns1", "sess1", "user1", now)
	if len(valid) != 3 || dropped != 0 {
		t.Fatalf("valid=%d dropped=%d, want 3/0", len(valid), dropped)
	}
	for _, v := range valid {
		if v.Namespace != "ns1" || v.Name != "sess1" || v.UserID != "user1" {
			t.Fatalf("identity not server-injected: %+v", v)
		}
	}
	if valid[0].Direction != "out" || valid[0].Bytes != 482 {
		t.Fatalf("clipboard = %+v", valid[0])
	}
}

func TestValidateInVmEvents_SelkiesClipboardWithMime(t *testing.T) {
	raw := json.RawMessage(`[{"type":"clipboard","ts":"2026-12-23T10:00:00Z","direction":"out","bytes":42,"mimeType":"text/plain"}]`)
	valid, dropped := ValidateInVmEvents(raw, "vdi-x", "s1", "u1", time.Date(2026, 12, 23, 10, 0, 1, 0, time.UTC))
	if dropped != 0 || len(valid) != 1 || valid[0].MimeType != "text/plain" || valid[0].Bytes != 42 {
		t.Fatalf("valid=%+v dropped=%d", valid, dropped)
	}
}

func TestValidateInVmEvents_Recording(t *testing.T) {
	raw := json.RawMessage(`[{"type":"recording","ts":"2026-12-23T10:00:00Z","action":"stop","filename":"../../etc/s1-1.mp4","bytes":2048,"durationSeconds":9.5}]`)
	valid, dropped := ValidateInVmEvents(raw, "vdi-x", "s1", "u1", time.Date(2026, 12, 23, 10, 0, 1, 0, time.UTC))
	if dropped != 0 || len(valid) != 1 {
		t.Fatalf("valid=%+v dropped=%d", valid, dropped)
	}
	if valid[0].Filename != "s1-1.mp4" {
		t.Errorf("filename = %q, want basename", valid[0].Filename)
	}
	if valid[0].Action != "stop" || valid[0].DurationS != 9.5 {
		t.Errorf("got %+v", valid[0])
	}
}

func TestValidateInVmEvents_RejectsBadRecordingAndMime(t *testing.T) {
	raw := json.RawMessage(`[{"type":"recording","action":"delete","filename":"x"},{"type":"clipboard","direction":"out","bytes":1,"mimeType":"` + strings.Repeat("a", 200) + `"},{"type":"clipboard","direction":"sideways","bytes":1}]`)
	valid, dropped := ValidateInVmEvents(raw, "vdi-x", "s1", "u1", time.Now())
	if len(valid) != 0 || dropped != 3 {
		t.Fatalf("valid=%+v dropped=%d", valid, dropped)
	}
}

// The guest must not be able to forge identity: userId/session fields in
// the payload are ignored, server values win.
func TestValidateInVmEvents_GuestIdentityIgnored(t *testing.T) {
	now := time.Now()
	raw := `[{"type":"exec","binary":"ls","userId":"victim","namespace":"other","session":"other"}]`
	valid, dropped := ValidateInVmEvents(json.RawMessage(raw), "real-ns", "real-sess", "real-user", now)
	if len(valid) != 1 || dropped != 0 {
		t.Fatalf("valid=%d dropped=%d, want 1/0", len(valid), dropped)
	}
	if valid[0].UserID != "real-user" || valid[0].Namespace != "real-ns" || valid[0].Name != "real-sess" {
		t.Fatalf("forged identity survived: %+v", valid[0])
	}
}

func TestValidateInVmEvents_DropsBadTypeAndShapes(t *testing.T) {
	now := time.Now()
	raw := `[
	  {"type":"keylog","command":"x"},
	  {"type":"clipboard","direction":"sideways","bytes":3},
	  {"type":"exec","argv":"no binary"},
	  {"type":"shell_fallback","command":"   "},
	  {"type":"exec","binary":"ls","ts":"2000-01-01T00:00:00Z"},
	  {"type":"exec","binary":"ls","ts":"2999-01-01T00:00:00Z"}
	]`
	valid, dropped := ValidateInVmEvents(json.RawMessage(raw), "ns", "s", "u", now)
	if len(valid) != 0 || dropped != 6 {
		t.Fatalf("valid=%d dropped=%d, want 0/6", len(valid), dropped)
	}
}

func TestValidateInVmEvents_CapAndTruncate(t *testing.T) {
	now := time.Now()
	var items []string
	for i := 0; i < maxInVmEventsPerHeartbeat+5; i++ {
		items = append(items, `{"type":"exec","binary":"`+strings.Repeat("b", maxInVmFieldLen+10)+`"}`)
	}
	valid, dropped := ValidateInVmEvents(json.RawMessage("["+strings.Join(items, ",")+"]"), "ns", "s", "u", now)
	if len(valid) != maxInVmEventsPerHeartbeat || dropped != 5 {
		t.Fatalf("valid=%d dropped=%d, want %d/5", len(valid), dropped, maxInVmEventsPerHeartbeat)
	}
	if len(valid[0].Binary) != maxInVmFieldLen {
		t.Fatalf("binary len = %d, want %d", len(valid[0].Binary), maxInVmFieldLen)
	}
}

func TestValidateInVmEvents_ZeroTsBecomesNow(t *testing.T) {
	now := time.Now()
	valid, dropped := ValidateInVmEvents(json.RawMessage(`[{"type":"exec","binary":"ls"}]`), "ns", "s", "u", now)
	if len(valid) != 1 || dropped != 0 {
		t.Fatalf("valid=%d dropped=%d, want 1/0", len(valid), dropped)
	}
	if !valid[0].Ts.Equal(now) {
		t.Fatalf("ts = %v, want %v", valid[0].Ts, now)
	}
}

func TestHasCandidateInVmEvents(t *testing.T) {
	for raw, want := range map[string]bool{
		"":                                false,
		"   ":                             false,
		"null":                            false,
		"[]":                              false,
		"[ ]":                             true, // non-canonical but non-empty: validation decides (== nil,0)
		`[{"type":"exec","binary":"ls"}]`: true,
		`"boom"`:                          true, // malformed: validation drops+warns
	} {
		if got := hasCandidateInVmEvents(json.RawMessage(raw)); got != want {
			t.Errorf("hasCandidateInVmEvents(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestTruncInVm_RuneSafe(t *testing.T) {
	// "é" is 2 bytes in UTF-8: 511 ASCII bytes + "é…" splits the first é
	// exactly at the byte limit — the old byte-cut left a dangling lead
	// byte (invalid UTF-8) in the SIEM line.
	s := strings.Repeat("a", maxInVmFieldLen-1) + strings.Repeat("é", 100)
	got := truncInVm(s)
	if !utf8.ValidString(got) {
		t.Fatalf("truncInVm produced invalid UTF-8: %q", got)
	}
	if len(got) > maxInVmFieldLen {
		t.Fatalf("truncInVm len = %d, want <= %d", len(got), maxInVmFieldLen)
	}
	if got != strings.Repeat("a", maxInVmFieldLen-1) {
		t.Fatalf("truncInVm should drop only the split rune, got %q", got)
	}
	// Short strings pass through untouched.
	if truncInVm("héllo") != "héllo" {
		t.Fatalf("short string altered: %q", truncInVm("héllo"))
	}
}
