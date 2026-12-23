package selkiesconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kube-vdi/backend/internal/desktop/selkies"
)

func TestRecorder_StartsWhenInactiveAndStopsOnCancel(t *testing.T) {
	var mu sync.Mutex
	var starts, stops []string
	active := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			fmt.Fprintf(w, `{"active":%t}`, active)
		case http.MethodPost:
			var b struct {
				Path string `json:"path"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			starts = append(starts, b.Path)
			active = true
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			stops = append(stops, "stop")
			active = false
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	rc := &Recorder{
		Client:   &selkies.Client{Origin: srv.URL, Subfolder: "/api/v1/vdi-sessions/s1/vnc", MasterToken: "m", HTTP: srv.Client()},
		Dir:      t.TempDir(),
		Session:  "s1",
		Interval: 10 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(starts)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	if len(starts) == 0 || !strings.HasPrefix(starts[0], rc.Dir) || !strings.HasSuffix(starts[0], ".mp4") {
		t.Fatalf("starts = %v", starts)
	}
	mu.Unlock()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	mu.Lock()
	if len(stops) != 1 {
		t.Fatalf("stops = %v", stops)
	}
	mu.Unlock()
}

// A transient /api/health failure must be tolerated: no panic, no crash, and
// the recorder starts the recording on a later tick once the server is back.
func TestRecorder_ToleratesTransientHealthError(t *testing.T) {
	var mu sync.Mutex
	var starts []string
	var healthCalls int32
	active := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if r.URL.Path == "/api/health" {
				if atomic.AddInt32(&healthCalls, 1) == 1 {
					http.Error(w, "warming up", http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			fmt.Fprintf(w, `{"active":%t}`, active)
		case http.MethodPost:
			var b struct {
				Path string `json:"path"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			starts = append(starts, b.Path)
			active = true
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			active = false
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	rc := &Recorder{
		Client:   &selkies.Client{Origin: srv.URL, Subfolder: "/api/v1/vdi-sessions/s1/vnc", MasterToken: "m", HTTP: srv.Client()},
		Dir:      t.TempDir(),
		Session:  "s1",
		Interval: 10 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(starts)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	if len(starts) != 1 {
		mu.Unlock()
		cancel()
		<-done
		t.Fatalf("starts = %v, want exactly one after health recovery", starts)
	}
	mu.Unlock()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}
