package selkiesconfig

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kube-vdi/backend/internal/agent/audit"
)

func TestMapWebhookEvent_ClipboardSend(t *testing.T) {
	raw := []byte(`{"event":"clipboard.send","mime_type":"text/plain","size_bytes":42,"ts":"2026-12-23T10:00:00.000Z"}`)
	ev, ok := MapWebhookEvent(raw, time.Now())
	if !ok {
		t.Fatal("expected event")
	}
	if ev.Type != audit.EventClipboard || ev.Direction != "out" || ev.Bytes != 42 || ev.MimeType != "text/plain" {
		t.Fatalf("got %+v", ev)
	}
	if ev.Ts.UTC().Format(time.RFC3339) != "2026-12-23T10:00:00Z" {
		t.Errorf("ts = %v", ev.Ts)
	}
}

func TestMapWebhookEvent_ClipboardReceive(t *testing.T) {
	ev, ok := MapWebhookEvent([]byte(`{"event":"clipboard.receive","mime_type":"image/png","size_bytes":1000,"multipart":true}`), time.Now())
	if !ok || ev.Direction != "in" || ev.Bytes != 1000 || ev.MimeType != "image/png" {
		t.Fatalf("got %+v ok=%v", ev, ok)
	}
}

func TestMapWebhookEvent_RecordingStop(t *testing.T) {
	ev, ok := MapWebhookEvent([]byte(`{"event":"recording.stop","filename":"/var/lib/vdi/recordings/s1-1.mp4","size_bytes":2048,"duration_s":9.5}`), time.Now())
	if !ok || ev.Type != audit.EventRecording || ev.Action != "stop" || ev.Filename != "s1-1.mp4" || ev.DurationS != 9.5 || ev.Bytes != 2048 {
		t.Fatalf("got %+v ok=%v", ev, ok)
	}
}

func TestMapWebhookEvent_RecordingStart(t *testing.T) {
	ev, ok := MapWebhookEvent([]byte(`{"event":"recording.start","filename":"/var/lib/vdi/recordings/s1-1.mp4"}`), time.Now())
	if !ok || ev.Type != audit.EventRecording || ev.Action != "start" || ev.Filename != "s1-1.mp4" || ev.DurationS != 0 || ev.Bytes != 0 {
		t.Fatalf("got %+v ok=%v", ev, ok)
	}
}

func TestMapWebhookEvent_IgnoresFileAndUnknown(t *testing.T) {
	for _, raw := range []string{`{"event":"file.download","filename":"a","size_bytes":1}`, `{"event":"session.connect","role":"controller"}`, `not json`} {
		if _, ok := MapWebhookEvent([]byte(raw), time.Now()); ok {
			t.Errorf("expected ignore for %s", raw)
		}
	}
}

func TestReceiver_RequiresBearerAndBuffers(t *testing.T) {
	buf := &audit.Buffer{}
	r := &Receiver{Addr: "127.0.0.1:0", TokenSource: func() string { return "audit-tok" }, Buffer: buf}
	srv := httptest.NewServer(r.handler())
	defer srv.Close()
	resp, _ := http.Post(srv.URL+"/audit", "application/json", strings.NewReader(`{"event":"clipboard.send","size_bytes":1}`))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	resp.Body.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/audit", strings.NewReader(`{"event":"clipboard.send","mime_type":"text/plain","size_bytes":7}`))
	req.Header.Set("Authorization", "Bearer audit-tok")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	resp.Body.Close()
	if got := buf.Drain(); len(got) != 1 || got[0].Bytes != 7 {
		t.Fatalf("buffer = %+v", got)
	}
}

func TestReceiver_EmptyTokenRefusesEverything(t *testing.T) {
	buf := &audit.Buffer{}
	r := &Receiver{TokenSource: func() string { return "" }, Buffer: buf}
	srv := httptest.NewServer(r.handler())
	defer srv.Close()
	for _, auth := range []string{"", "Bearer "} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/audit", strings.NewReader(`{"event":"clipboard.send","size_bytes":1}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth %q: status = %d, want 401", auth, resp.StatusCode)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("buffer unexpectedly has %d events", buf.Len())
	}
}

func TestReceiver_StatusCodes(t *testing.T) {
	buf := &audit.Buffer{}
	r := &Receiver{TokenSource: func() string { return "audit-tok" }, Buffer: buf}
	srv := httptest.NewServer(r.handler())
	defer srv.Close()

	do := func(method, path, auth, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := do(http.MethodGet, "/audit", "Bearer audit-tok", ""); got != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", got)
	}
	if got := do(http.MethodPost, "/other", "Bearer audit-tok", `{}`); got != http.StatusNotFound {
		t.Errorf("wrong path status = %d, want 404", got)
	}
	if got := do(http.MethodPost, "/audit", "Bearer audit-tok", `not json`); got != http.StatusBadRequest {
		t.Errorf("malformed status = %d, want 400", got)
	}
	if got := do(http.MethodPost, "/audit", "Bearer audit-tok", `{"event":"file.download","filename":"a"}`); got != http.StatusNoContent {
		t.Errorf("ignored event status = %d, want 204", got)
	}
	if got := do(http.MethodPost, "/audit", "Bearer wrong", `{"event":"clipboard.send","size_bytes":1}`); got != http.StatusUnauthorized {
		t.Errorf("wrong bearer status = %d, want 401", got)
	}
	// Oversized body (64 KiB cap) must not be buffered.
	huge := `{"event":"clipboard.send","mime_type":"` + strings.Repeat("a", 70*1024) + `"}`
	if got := do(http.MethodPost, "/audit", "Bearer audit-tok", huge); got == http.StatusNoContent {
		t.Errorf("oversized body status = %d, want non-204", got)
	}
	if buf.Len() != 0 {
		t.Fatalf("buffer = %d events, want 0", buf.Len())
	}

	if got := do(http.MethodPost, "/audit", "Bearer audit-tok", `{"event":"clipboard.send","size_bytes":3}`); got != http.StatusNoContent {
		t.Fatalf("valid status = %d, want 204", got)
	}
	if got := buf.Drain(); len(got) != 1 || got[0].Bytes != 3 {
		t.Fatalf("buffer = %+v", got)
	}
}

func TestAcceptsOnlyLoopbackDefaultAddr(t *testing.T) {
	if DefaultAddr != "127.0.0.1:19001" {
		t.Fatalf("DefaultAddr = %q, want loopback 127.0.0.1:19001", DefaultAddr)
	}
}
