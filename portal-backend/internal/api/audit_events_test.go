package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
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
