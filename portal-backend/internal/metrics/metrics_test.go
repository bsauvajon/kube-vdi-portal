package metrics

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// goldenKPINames is the FROZEN reference list of KPI metric names. Renaming
// or dropping a metric must update KPINames AND this list together: a
// coherent code+KPINames rename would silently break Grafana
// dashboards/PromQL alerts while passing a one-way "KPINames ⊆ exposed"
// check, so the contract test compares both directions against this list.
var goldenKPINames = []string{
	"vdi_session_boot_latency_seconds",
	"vdi_image_build_duration_seconds",
	"vdi_batch_job_duration_seconds",
	"vdi_idle_reclaimed_seconds_total",
	"vdi_session_auto_stop_total",
	"vdi_env_parity_mismatch_total",
	"vdi_active_sessions",
	"vdi_pending_batch_jobs",
	"vdi_builds_in_progress",
	"vdi_http_requests_total",
	"vdi_http_request_duration_seconds",
	"vdi_session_starts_total",
	"vdi_batch_job_starts_total",
	"vdi_provisioned_cpu_cores",
	"vdi_provisioned_gpu_cores",
}

// sameStringSet reports whether a and b contain the same strings (order
// insensitive).
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]bool, len(a))
	for _, s := range a {
		m[s] = true
	}
	for _, s := range b {
		if !m[s] {
			return false
		}
	}
	return true
}

// TestExposedMetricNamesContract is the CI non-regression gate
// (.github/workflows/ci.yml) for the KPI SPEC metric surface, checked in
// BOTH directions:
//   - KPINames must match goldenKPINames exactly (a rename that stays
//     "coherent" inside the code but breaks dashboards fails here);
//   - every exposed metric must be declared in KPINames or be a standard
//     runtime/process metric (go_*, process_* from the Go/process
//     collectors) - an accidental metric addition fails here too.
func TestExposedMetricNamesContract(t *testing.T) {
	Reset()

	if !sameStringSet(KPINames, goldenKPINames) {
		t.Errorf("KPINames drifted from goldenKPINames:\n got:  %v\n want: %v", KPINames, goldenKPINames)
	}

	// Touch every collector once so it appears in Gather() output - an
	// unobserved Vec metric with no label values yet emits nothing.
	ObserveHTTPRequest("GET", "/api/v1/health", "200", 0.01)
	ObserveSessionBootLatency("golang-dev-standard", 5)
	ObserveImageBuildDuration("Completed", 60)
	ObserveBatchJobDuration("Completed", 60)
	AddIdleReclaimedSeconds("cpu", 60)
	IncSessionAutoStop("inactivity")
	IncEnvParityMismatch("session_image_pull_fallback")
	IncSessionStarts()
	IncBatchJobStarts()
	SetProvisionedCPUCores(16)
	SetProvisionedGPUCores(2)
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

	// Reverse direction: no undeclared metric may be exposed, except the
	// standard runtime/process series from the Go/process collectors.
	declared := make(map[string]bool, len(KPINames))
	for _, name := range KPINames {
		declared[name] = true
	}
	for _, fam := range families {
		name := fam.GetName()
		if declared[name] {
			continue
		}
		if strings.HasPrefix(name, "go_") || strings.HasPrefix(name, "process_") {
			continue
		}
		t.Errorf("unexpected exposed metric %q: not in KPINames and not a go_*/process_* runtime metric; add it to KPINames AND goldenKPINames if it is a deliberate KPI", name)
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

func TestObserveSessionBootLatency_CarriesProfileLabel(t *testing.T) {
	Reset()
	ObserveSessionBootLatency("golang-dev-standard", 5)

	families, err := Registry.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}
	var found bool
	for _, fam := range families {
		if fam.GetName() != "vdi_session_boot_latency_seconds" {
			continue
		}
		for _, m := range fam.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "profile" && l.GetValue() == "golang-dev-standard" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("expected a vdi_session_boot_latency_seconds sample carrying profile=\"golang-dev-standard\"")
	}
}
