package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseDLPLog_SentLine(t *testing.T) {
	now := time.Now()
	line := "2026-09-06 12:00:00 DLP: client 10.0.0.5: sent 482 (482 requested) clipboard bytes, id 7"
	got := ParseDLPLog(strings.NewReader(line), now)
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	e := got[0]
	if e.Type != EventClipboard || e.Direction != "out" || e.Bytes != 482 {
		t.Fatalf("unexpected event %+v", e)
	}
	if !e.Ts.Equal(now) {
		t.Fatalf("ts = %v, want collection time %v", e.Ts, now)
	}
}

func TestParseDLPLog_ReceivedLine(t *testing.T) {
	now := time.Now()
	line := "DLP: client 10.0.0.5: received 3 clipboard mimes, id 8"
	got := ParseDLPLog(strings.NewReader(line), now)
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if got[0].Direction != "in" || got[0].Mimes != 3 || got[0].Bytes != 0 {
		t.Fatalf("unexpected event %+v", got[0])
	}
}

// A verbose-level suffix (URL-encoded content) must never become an event
// field: the parser stops at the id and drops the tail.
func TestParseDLPLog_VerboseSuffixIgnored(t *testing.T) {
	line := "DLP: client 10.0.0.5: sent 9 (9 requested) clipboard bytes, id 9: 's3cr3t%20data'"
	got := ParseDLPLog(strings.NewReader(line), time.Now())
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if got[0].Bytes != 9 {
		t.Fatalf("unexpected event %+v", got[0])
	}
	raw, _ := json.Marshal(got[0])
	if strings.Contains(string(raw), "s3cr3t") {
		t.Fatalf("content leaked into event: %s", raw)
	}
}

func TestParseDLPLog_IgnoresNoise(t *testing.T) {
	log := strings.Join([]string{
		"Xvnc version output, listening on :1",
		"DLP: client 10.0.0.5: refused to send binary clipboard, too large",
		"DLP: client 10.0.0.5: keyboard bytes: 'a%20b'",
		"DLP: client 10.0.0.5: refused keyboard event, too soon (5 ms vs 100)",
		"comparing clipboard notes without marker",
		"DLP: client 10.0.0.5: sent broken line clipboard bytes",
	}, "\n")
	if got := ParseDLPLog(strings.NewReader(log), time.Now()); len(got) != 0 {
		t.Fatalf("got %d events from noise, want 0: %+v", len(got), got)
	}
}
