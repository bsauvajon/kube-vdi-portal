package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"kube-vdi/backend/internal/recordings"
)

// captureAccessLog redirects gin's access log to a buffer for the duration of
// the test. gin.Logger snapshots DefaultWriter when the middleware is BUILT
// (inside SetupRouter), so the writer must be installed before the router is
// created and restored afterwards.
func captureAccessLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	old := gin.DefaultWriter
	gin.DefaultWriter = buf
	t.Cleanup(func() { gin.DefaultWriter = old })
	return buf
}

// The signed content URL carries an HMAC token that authorises reading a
// session video for 300 s. gin.Logger snapshots RawQuery BEFORE the handler
// runs, so the token must be scrubbed from the request URL before the logger
// middleware is reached — otherwise anyone with access to the backend logs can
// replay it. No `?token=` may appear in any access-log line.
func TestRecordingContent_TokenNeverReachesTheAccessLog(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	token := issueTokenFor(t, nil, key, "view")
	logBuf := captureAccessLog(t)

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(token), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	line := logBuf.String()
	if !strings.Contains(line, "[GIN]") {
		t.Fatalf("no [GIN] access-log line was produced, the probe would be vacuous: %q", line)
	}
	if strings.Contains(line, token) {
		t.Errorf("the access log leaked the full signed token: %q", line)
	}
	if strings.Contains(line, "token=") {
		t.Errorf("the access log still carries a token query parameter: %q", line)
	}
	// The payload alone (base64 of the signed claims) is what a partial scrub
	// would leave behind, and it names the object the signature authorises.
	payload, _, _ := strings.Cut(token, ".")
	if len(payload) > 8 && strings.Contains(line, payload) {
		t.Errorf("the access log leaked the token payload: %q", line)
	}
}

// The redaction must not break the route: the handler reads the token from the
// stash the redaction middleware left behind, so the object is still streamed.
func TestRecordingContent_RedactionKeepsTheStreamWorking(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	token := issueTokenFor(t, nil, key, "view")
	captureAccessLog(t)

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(token), nil)
	req.Header.Set("Range", "bytes=2-5")
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)

	if w.Code != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Body.String() != "2345" {
		t.Errorf("body = %q, want the ranged bytes", w.Body.String())
	}
}

// A tampered token must still be refused after the redaction (the scrub is a
// logging concern, never an authorisation shortcut).
func TestRecordingContent_RedactionStillRejectsATamperedToken(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	token := issueTokenFor(t, nil, key, "view")
	captureAccessLog(t)

	req, _ := http.NewRequest(http.MethodGet, contentURLFor(token+"x"), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on a tampered token, got %d (%s)", w.Code, w.Body.String())
	}
}

// Non-token query parameters of the recordings routes must stay in the access
// log: only the credential is scrubbed.
func TestRecordingsListing_KeepsNonTokenQueryInTheAccessLog(t *testing.T) {
	withFakeRecordingsStore(t)
	logBuf := captureAccessLog(t)

	req, _ := http.NewRequest(http.MethodGet, "/api/v1/operator/recordings?limit=5&userId=alice", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	operatorRecordingsRouter(t, "brice").ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if line := logBuf.String(); !strings.Contains(line, "limit=5") {
		t.Errorf("the access log dropped a non-secret query parameter: %q", line)
	}
}

// A percent-encoded parameter key (`?%74oken=…`) is decoded by net/url into
// the `token` parameter, so it must be scrubbed too — otherwise the credential
// reaches the gin access log in clear.
func TestRecordingContent_PercentEncodedTokenKeyIsScrubbedAndStillWorks(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "signing-key")
	key := recordings.ObjectKey(HashUserNamespace("alice"), "s1", "s1-1798065964.mp4")
	fake.seed(key, []byte("0123456789"), nil, time.Now().UTC())

	token := issueTokenFor(t, nil, key, "view")
	logBuf := captureAccessLog(t)

	req, _ := http.NewRequest(http.MethodGet, "/api/v1/operator-recordings/content?%74oken="+url.QueryEscape(token), nil)
	w := httptest.NewRecorder()
	SetupRouter().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	line := logBuf.String()
	if !strings.Contains(line, "[GIN]") {
		t.Fatalf("no [GIN] access-log line was produced, the probe would be vacuous: %q", line)
	}
	if strings.Contains(line, token) {
		t.Errorf("the access log leaked the token via a percent-encoded key: %q", line)
	}
	if strings.Contains(line, "oken=") {
		t.Errorf("the access log still carries the percent-encoded token parameter: %q", line)
	}
}

func TestStripQueryToken_RemovesOnlyTheTokenParameter(t *testing.T) {
	cases := map[string]string{
		"token=abc":                     "",
		"token=abc&limit=5":             "limit=5",
		"limit=5&token=abc":             "limit=5",
		"limit=5&token=abc&pageToken=x": "limit=5&pageToken=x",
		"limit=5":                       "limit=5",
		"":                              "",
		"token":                         "",
		"token=abc&token=def":           "",
		"%74oken=abc":                   "",
		"limit=5&%74oken=abc":           "limit=5",
		"%74oken=abc&pageToken=x":       "pageToken=x",
	}
	for raw, want := range cases {
		if got := stripQueryToken(raw); got != want {
			t.Errorf("stripQueryToken(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestQueryToken_DecodesAndIgnoresOtherKeys(t *testing.T) {
	cases := map[string]string{
		"token=abc":           "abc",
		"token=a%2Bb&limit=5": "a+b",
		"limit=5&token=abc":   "abc",
		"pageToken=x":         "",
		"":                    "",
		"token":               "",
		"token=abc&token=def": "abc",
		"%74oken=abc":         "abc",
		"%74oken=a%2Bb":       "a+b",
	}
	for raw, want := range cases {
		if got := queryToken(raw); got != want {
			t.Errorf("queryToken(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestIsRecordingsPath_CoversTheRecordingsRoutesOnly(t *testing.T) {
	covered := []string{
		"/api/v1/operator-recordings/content",
		"/api/v1/operator/recordings",
		"/api/v1/operator/recordings/recordings/vdi-abc/s1/s1-1798065964.mp4/url",
	}
	for _, p := range covered {
		if !isRecordingsPath(p) {
			t.Errorf("isRecordingsPath(%q) = false, want true", p)
		}
	}
	for _, p := range []string{
		"/api/v1/vdi-sessions",
		"/__vdi/auth",
		"/api/v1/operator/recordingsX",
		"/api/v1/operator-recordings/contentX",
		"/api/v1/operator/transfer-cases",
	} {
		if isRecordingsPath(p) {
			t.Errorf("isRecordingsPath(%q) = true, want false", p)
		}
	}
}
