package selkiesconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	if len(starts) == 0 || strings.HasPrefix(starts[0], "/") || !strings.HasPrefix(starts[0], "s1-") || !strings.HasSuffix(starts[0], ".mp4") {
		t.Fatalf("starts = %v (attendu un nom relatif s1-<unix>.mp4)", starts)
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

// A transient health failure must be tolerated: no panic, no crash, no
// recording start while the server is unhealthy, and the recorder starts the
// recording on a later tick once health recovers.
func TestRecorder_ToleratesTransientHealthError(t *testing.T) {
	const subfolder = "/api/v1/vdi-sessions/s1/vnc"
	healthPath := subfolder + "/api/health"
	statusPath := subfolder + "/api/recording"

	var mu sync.Mutex
	var starts []string
	var healthCalls, healthErrorsServed int
	var healthOK, startWhileUnhealthy, statusWhileUnhealthy bool
	active := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if r.URL.Path == healthPath {
				healthCalls++
				if healthCalls <= 3 {
					healthErrorsServed++
					http.Error(w, "warming up", http.StatusServiceUnavailable)
					return
				}
				healthOK = true
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.URL.Path == statusPath && !healthOK {
				statusWhileUnhealthy = true
			}
			fmt.Fprintf(w, `{"active":%t}`, active)
		case http.MethodPost:
			if !healthOK {
				startWhileUnhealthy = true
			}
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
		Client:   &selkies.Client{Origin: srv.URL, Subfolder: subfolder, MasterToken: "m", HTTP: srv.Client()},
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
	if healthErrorsServed == 0 {
		mu.Unlock()
		cancel()
		<-done
		t.Fatal("health 503 branch was never served: test is not exercising health errors")
	}
	if startWhileUnhealthy {
		mu.Unlock()
		cancel()
		<-done
		t.Fatal("recording started while health was still failing")
	}
	if statusWhileUnhealthy {
		mu.Unlock()
		cancel()
		<-done
		t.Fatal("recording status polled while health was still failing")
	}
	mu.Unlock()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}
