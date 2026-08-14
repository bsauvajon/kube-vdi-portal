package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestExposedMetricNamesContract is the CI non-regression gate
// (.github/workflows/ci.yml) for the KPI SPEC metric surface: every name in
// KPINames must actually be registered and gatherable. Renaming or dropping
// one of these silently breaks any Grafana panel/PromQL alert built on it.
func TestExposedMetricNamesContract(t *testing.T) {
	Reset()

	// Touch every collector once so it appears in Gather() output - an
	// unobserved Vec metric with no label values yet emits nothing.
	ObserveHTTPRequest("GET", "/api/v1/health", "200", 0.01)
	ObserveSessionBootLatency(5)
	ObserveImageBuildDuration("Completed", 60)
	ObserveBatchJobDuration("Completed", 60)
	AddIdleReclaimedSeconds("cpu", 60)
	IncSessionAutoStop("inactivity")
	IncEnvParityMismatch("session_image_pull_fallback")
	SetActiveSessions(1)
	SetPendingBatchJobs(1)
	SetBuildsInProgress(1)

	families, err := Registry.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}

	seen := make(map[string]bool, len(families))
	for _, fam := range families {
		seen[fam.GetName()] = true
	}

	for _, name := range KPINames {
		if !seen[name] {
			t.Errorf("expected metric %q to be exposed, but it was not found in Gather() output", name)
		}
	}
}

func TestReset_ClearsCounters(t *testing.T) {
	Reset()
	IncSessionAutoStop("inactivity")
	if got := testutil.ToFloat64(SessionAutoStopTotal.WithLabelValues("inactivity")); got != 1 {
		t.Fatalf("expected 1 after Inc, got %v", got)
	}

	Reset()
	if count := testutil.CollectAndCount(SessionAutoStopTotal); count != 0 {
		t.Errorf("expected 0 series after Reset(), got %d", count)
	}
}

func TestReset_ClearsGauges(t *testing.T) {
	Reset()
	SetActiveSessions(42)
	if got := testutil.ToFloat64(ActiveSessions); got != 42 {
		t.Fatalf("expected 42 after Set, got %v", got)
	}

	Reset()
	if got := testutil.ToFloat64(ActiveSessions); got != 0 {
		t.Errorf("expected 0 after Reset(), got %v", got)
	}
}

func TestAddIdleReclaimedSeconds_IgnoresNonPositive(t *testing.T) {
	Reset()
	AddIdleReclaimedSeconds("cpu", 0)
	AddIdleReclaimedSeconds("cpu", -5)
	if count := testutil.CollectAndCount(IdleReclaimedSecondsTotal); count != 0 {
		t.Errorf("expected no series recorded for non-positive deltas, got %d", count)
	}

	AddIdleReclaimedSeconds("cpu", 120)
	if got := testutil.ToFloat64(IdleReclaimedSecondsTotal.WithLabelValues("cpu")); got != 120 {
		t.Errorf("expected 120, got %v", got)
	}
}

func TestObserveHTTPRequest_IncrementsCounterAndHistogram(t *testing.T) {
	Reset()
	ObserveHTTPRequest("GET", "/api/v1/health", "200", 0.05)

	if got := testutil.ToFloat64(HTTPRequestsTotal.WithLabelValues("200", "/api/v1/health", "GET")); got != 1 {
		t.Errorf("expected requests_total = 1, got %v", got)
	}
	if count := testutil.CollectAndCount(HTTPRequestDuration); count != 1 {
		t.Errorf("expected 1 duration series, got %d", count)
	}
}
