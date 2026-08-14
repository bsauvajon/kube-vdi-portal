// Package metrics defines the KPI SPEC observability signals (Chantier 4):
// the boot-latency, image/batch build duration, idle-reclaim, environment-
// parity, and in-flight-count metrics referenced by docs/observability.md,
// plus the generic HTTP request instrumentation for the API surface.
//
// Every collector lives on a dedicated Registry rather than the global
// prometheus.DefaultRegisterer, and is (re)created by register() — called
// once from init() and again from Reset(). Registration therefore never
// happens in internal/api.SetupRouter, which tests call repeatedly: calling
// prometheus.MustRegister more than once on the same collector instance
// panics, so SetupRouter must only ever read the package vars, never
// register them.
package metrics

import "github.com/prometheus/client_golang/prometheus"

// KPINames lists every metric name this package exposes, kept in sync by
// TestExposedMetricNamesContract. CI runs that test on every PR
// (.github/workflows/ci.yml) as a non-regression guard: renaming or dropping
// a KPI metric here without updating a Grafana/PromQL dependent is a common
// silent-breakage class this catches early.
var KPINames = []string{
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
}

var (
	Registry *prometheus.Registry

	HTTPRequestsTotal   *prometheus.CounterVec
	HTTPRequestDuration *prometheus.HistogramVec

	SessionBootLatency prometheus.Histogram
	ImageBuildDuration *prometheus.HistogramVec
	BatchJobDuration   *prometheus.HistogramVec

	IdleReclaimedSecondsTotal *prometheus.CounterVec
	SessionAutoStopTotal      *prometheus.CounterVec
	EnvParityMismatchTotal    *prometheus.CounterVec

	ActiveSessions   prometheus.Gauge
	PendingBatchJobs prometheus.Gauge
	BuildsInProgress prometheus.Gauge
)

func init() {
	register()
}

// Reset rebuilds every collector on a fresh Registry, for test isolation.
// It is not a value reset on the existing collectors (Counter/Histogram
// expose no public reset) - it replaces the package vars outright. Callers
// never hold onto a collector reference across a Reset(); they always go
// through the exported vars/helpers, which read the current value on every
// call, so this swap is safe even mid-test-suite.
func Reset() {
	register()
}

func register() {
	Registry = prometheus.NewRegistry()

	HTTPRequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vdi_http_requests_total",
		Help: "Total HTTP requests served by the portal-backend API, by status code, route template, and method.",
	}, []string{"code", "route", "method"})

	HTTPRequestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vdi_http_request_duration_seconds",
		Help:    "HTTP request latency in seconds, by status code, route template, and method.",
		Buckets: prometheus.DefBuckets,
	}, []string{"code", "route", "method"})

	// SPEC KPI: "Latence de démarrage VDI : boot-à-bureau < 15 s (profils en
	// cache)." Buckets bracket the 15s target closely enough to read p50/p90
	// against it directly from a Grafana histogram_quantile panel.
	SessionBootLatency = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "vdi_session_boot_latency_seconds",
		Help:    "Seconds between VMI creation and the guest agent's first successful heartbeat (boot-to-desktop latency).",
		Buckets: []float64{1, 2, 3, 5, 7, 10, 12, 15, 20, 30, 60},
	})

	// SPEC KPI: "Compilation d'image personnalisée (apt + pip) < 5 min."
	ImageBuildDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vdi_image_build_duration_seconds",
		Help:    "Seconds from VdiBuildJob creation to a terminal Completed/Failed status.",
		Buckets: []float64{15, 30, 60, 90, 120, 180, 240, 300, 360, 480, 600, 900},
	}, []string{"result"})

	BatchJobDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vdi_batch_job_duration_seconds",
		Help:    "Seconds from VdiBatchJob status.startTime to a terminal Completed/Failed status.",
		Buckets: []float64{5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200},
	}, []string{"result"})

	// SPEC contre-signal: "Fuite de ressources : les heures CPU/GPU récupérées
	// (arrêt auto d'inactivité) doivent représenter ≥ 30 % de la capacité
	// totale."
	IdleReclaimedSecondsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vdi_idle_reclaimed_seconds_total",
		Help: "Cumulative CPU/GPU-seconds recovered by auto-stopping idle VdiSessions, by resource.",
	}, []string{"resource"})

	SessionAutoStopTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vdi_session_auto_stop_total",
		Help: "Count of VdiSessions automatically stopped, by reason.",
	}, []string{"reason"})

	// SPEC KPI: "Parité d'environnement : 100 % de correspondance des versions
	// de paquets entre sessions actives et jobs batch." Every increment here
	// is a concrete parity gap: a session or batch job that fell back off its
	// intended custom image.
	EnvParityMismatchTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vdi_env_parity_mismatch_total",
		Help: "Count of environment-parity gaps: sessions or batch jobs that fell back off their intended custom image, by reason.",
	}, []string{"reason"})

	ActiveSessions = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_active_sessions",
		Help: "Current count of VdiSessions in the Running state.",
	})

	PendingBatchJobs = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_pending_batch_jobs",
		Help: "Current count of VdiBatchJobs in the Pending state.",
	})

	BuildsInProgress = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_builds_in_progress",
		Help: "Current count of VdiBuildJobs that have not reached a terminal Completed/Failed status.",
	})

	Registry.MustRegister(
		HTTPRequestsTotal,
		HTTPRequestDuration,
		SessionBootLatency,
		ImageBuildDuration,
		BatchJobDuration,
		IdleReclaimedSecondsTotal,
		SessionAutoStopTotal,
		EnvParityMismatchTotal,
		ActiveSessions,
		PendingBatchJobs,
		BuildsInProgress,
	)
}

// ObserveHTTPRequest records one served HTTP request. route must be a route
// template (gin's c.FullPath(), or "unmatched" when none matched) - never a
// raw request path, which would carry unbounded-cardinality user/session IDs
// into a Prometheus label.
func ObserveHTTPRequest(method, route, code string, seconds float64) {
	HTTPRequestsTotal.WithLabelValues(code, route, method).Inc()
	HTTPRequestDuration.WithLabelValues(code, route, method).Observe(seconds)
}

// ObserveSessionBootLatency records one VMI's boot-to-first-heartbeat
// duration. Callers must only invoke this once per boot (guarded by
// status.firstAgentHeartbeatTime being unset) - see internal/api's
// recordFirstAgentHeartbeat.
func ObserveSessionBootLatency(seconds float64) {
	SessionBootLatency.Observe(seconds)
}

// ObserveImageBuildDuration records one VdiBuildJob's terminal duration.
// result is "Completed" or "Failed"; callers must only invoke this on the
// tick where the status actually transitions into that terminal state, not
// on every subsequent reconcile of an already-terminal job.
func ObserveImageBuildDuration(result string, seconds float64) {
	ImageBuildDuration.WithLabelValues(result).Observe(seconds)
}

// ObserveBatchJobDuration records one VdiBatchJob's terminal duration. Same
// transition-only contract as ObserveImageBuildDuration.
func ObserveBatchJobDuration(result string, seconds float64) {
	BatchJobDuration.WithLabelValues(result).Observe(seconds)
}

// AddIdleReclaimedSeconds accrues CPU/GPU-seconds recovered by an idle
// auto-stop. resource is "cpu" or "gpu". Negative/zero deltas are dropped
// silently (a Counter cannot decrease).
func AddIdleReclaimedSeconds(resource string, seconds float64) {
	if seconds <= 0 {
		return
	}
	IdleReclaimedSecondsTotal.WithLabelValues(resource).Add(seconds)
}

// IncSessionAutoStop records one automatic session stop, by reason (e.g.
// "inactivity").
func IncSessionAutoStop(reason string) {
	SessionAutoStopTotal.WithLabelValues(reason).Inc()
}

// IncEnvParityMismatch records one environment-parity gap, by reason (e.g.
// "session_image_pull_fallback", "batch_base_image_fallback").
func IncEnvParityMismatch(reason string) {
	EnvParityMismatchTotal.WithLabelValues(reason).Inc()
}

// SetActiveSessions overwrites the current Running-VdiSession count.
func SetActiveSessions(n float64) { ActiveSessions.Set(n) }

// SetPendingBatchJobs overwrites the current Pending-VdiBatchJob count.
func SetPendingBatchJobs(n float64) { PendingBatchJobs.Set(n) }

// SetBuildsInProgress overwrites the current non-terminal-VdiBuildJob count.
func SetBuildsInProgress(n float64) { BuildsInProgress.Set(n) }
