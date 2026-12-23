package selkies

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &Client{
		Origin:      srv.URL,
		Subfolder:   "/api/v1/vdi-sessions/s1/vnc",
		MasterToken: "master-xyz",
		HTTP:        srv.Client(),
	}, srv
}

func TestSetTokens_PostsTableUnderSubfolderWithBearer(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	})
	c.HTTP.Timeout = 2 * time.Second
	err := c.SetTokens(context.Background(), map[string]Token{"tok-1": {Role: "controller"}})
	if err != nil {
		t.Fatalf("SetTokens: %v", err)
	}
	if gotPath != "/api/v1/vdi-sessions/s1/vnc/api/tokens" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer master-xyz" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	var table map[string]Token
	if err := json.Unmarshal([]byte(gotBody), &table); err != nil || table["tok-1"].Role != "controller" {
		t.Errorf("body = %q (err %v)", gotBody, err)
	}
}

func TestSetTokens_Non2xxIsError(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	})
	if err := c.SetTokens(context.Background(), map[string]Token{}); err == nil {
		t.Fatal("expected error on 401")
	}
}

func TestNilHTTPDefaultsToDefaultClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sub/api/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	c := &Client{Origin: srv.URL, Subfolder: "/sub", MasterToken: "m"}
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health with nil HTTP: %v", err)
	}
}

func TestRecordingLifecycle(t *testing.T) {
	var calls []string
	var recPath string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/vdi-sessions/s1/vnc/api/recording":
			_, _ = w.Write([]byte(`{"active":false}`))
		case r.Method == http.MethodPost:
			var body struct{ Path string `json:"path"` }
			_ = json.NewDecoder(r.Body).Decode(&body)
			recPath = body.Path
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})
	active, err := c.RecordingActive(context.Background())
	if err != nil || active {
		t.Fatalf("RecordingActive = %v, %v", active, err)
	}
	if err := c.StartRecording(context.Background(), "/var/lib/vdi/recordings/s1-1.mp4"); err != nil {
		t.Fatalf("StartRecording: %v", err)
	}
	if err := c.StopRecording(context.Background()); err != nil {
		t.Fatalf("StopRecording: %v", err)
	}
	if recPath != "/var/lib/vdi/recordings/s1-1.mp4" {
		t.Errorf("recording path = %q", recPath)
	}
	if len(calls) != 3 {
		t.Errorf("calls = %v", calls)
	}
}
