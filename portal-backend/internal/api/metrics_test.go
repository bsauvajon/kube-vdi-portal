package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kube-vdi/backend/internal/metrics"
)

func TestMetricsEndpoint_ReturnsOKWithoutAuthorizationHeader(t *testing.T) {
	metrics.Reset()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatal("test setup error: request unexpectedly carries an Authorization header")
	}
}

func TestMetricsEndpoint_ExposesKPIMetricNames(t *testing.T) {
	metrics.Reset()
	r := SetupRouter()

	// Drive one request through the router so the HTTP metrics have a sample,
	// and touch every other KPI collector directly - an unobserved Vec metric
	// emits nothing, same caveat as internal/metrics's own contract test.
	req, _ := http.NewRequest("GET", "/api/v1/health", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	metrics.ObserveSessionBootLatency("golang-dev-standard", 5)
	metrics.ObserveImageBuildDuration("Completed", 60)
	metrics.ObserveBatchJobDuration("Completed", 60)
	metrics.AddIdleReclaimedSeconds("cpu", 60)
	metrics.IncSessionAutoStop("inactivity")
	metrics.IncEnvParityMismatch("session_image_pull_fallback")
	metrics.SetActiveSessions(1)
	metrics.SetPendingBatchJobs(1)
	metrics.SetBuildsInProgress(1)

	metricsReq, _ := http.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, metricsReq)

	body := w.Body.String()
	for _, name := range metrics.KPINames {
		if !strings.Contains(body, name) {
			t.Errorf("expected /metrics body to contain %q, it did not", name)
		}
	}
}

func TestMetricsEndpoint_RecordsRouteTemplateNotRawPath(t *testing.T) {
	metrics.Reset()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/health", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)

	metricsReq, _ := http.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, metricsReq)

	body := w.Body.String()
	if !strings.Contains(body, `route="/api/v1/health"`) {
		t.Errorf("expected route label to be the route template \"/api/v1/health\", body:\n%s", body)
	}
}

func TestMetricsEndpoint_UnknownPathRecordsUnmatchedRoute(t *testing.T) {
	metrics.Reset()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/this-route-does-not-exist", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", w.Code)
	}

	metricsReq, _ := http.NewRequest("GET", "/metrics", nil)
	mw := httptest.NewRecorder()
	r.ServeHTTP(mw, metricsReq)

	body := mw.Body.String()
	if !strings.Contains(body, `route="unmatched"`) {
		t.Errorf("expected route label \"unmatched\" for a 404, body:\n%s", body)
	}
	if strings.Contains(body, `route="/api/v1/this-route-does-not-exist"`) {
		t.Errorf("raw unmatched request path leaked into a metric label, body:\n%s", body)
	}
}
