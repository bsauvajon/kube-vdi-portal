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

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// KPINames lists every metric name this package exposes, kept in sync by
// TestExposedMetricNamesContract. CI runs that test on every PR
// (.github/workflows/ci.yml) as a non-regression guard: renaming or dropping
// a KPI metric here without updating a Grafana/PromQL dependent is a common
// silent-breakage class this catches early.
//
// The frozen reference list is goldenKPINames in metrics_test.go: a rename
// must touch KPINames AND goldenKPINames together, so a coherent
// code+KPINames rename that would silently break dashboards still fails CI.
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
	// Denominators for the percentage KPIs (see docs/observability.md):
	// the reclaim ratio's capacity side and the environment-parity ratio's
	// "environments started" side.
	"vdi_session_starts_total",
	"vdi_batch_job_starts_total",
	"vdi_provisioned_cpu_cores",
	"vdi_provisioned_gpu_cores",
}

var (
	Registry *prometheus.Registry

	HTTPRequestsTotal   *prometheus.CounterVec
	HTTPRequestDuration *prometheus.HistogramVec

	SessionBootLatency *prometheus.HistogramVec
	ImageBuildDuration *prometheus.HistogramVec
	BatchJobDuration   *prometheus.HistogramVec

	IdleReclaimedSecondsTotal *prometheus.CounterVec
	SessionAutoStopTotal      *prometheus.CounterVec
	EnvParityMismatchTotal    *prometheus.CounterVec

	SessionStartsTotal  prometheus.Counter
	BatchJobStartsTotal prometheus.Counter

	ProvisionedCPUCores prometheus.Gauge
	ProvisionedGPUCores prometheus.Gauge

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
	// against it directly from a Grafana histogram_quantile panel. The
	// profile label is bounded by the operator-managed profile catalog
	// (never a user/session id) and lets the KPI be filtered per profile;
	// whether the boot was cache-warm or cold is not measurable server-side,
	// see docs/observability.md.
	SessionBootLatency = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vdi_session_boot_latency_seconds",
		Help:    "Seconds between VMI creation and the guest agent's first successful heartbeat (boot-to-desktop latency), by session profile.",
		Buckets: []float64{1, 2, 3, 5, 7, 10, 12, 15, 20, 30, 60},
	}, []string{"profile"})

	// SPEC KPI: "Compilation d'image personnalisée (apt + pip) < 5 min."
	ImageBuildDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vdi_image_build_duration_seconds",
		Help:    "Seconds from VdiBuildJob creation to a terminal Completed/Failed status.",
		Buckets: []float64{15, 30, 60, 90, 120, 180, 240, 300, 360, 480, 600, 900},
	}, []string{"result"})

	// SPEC KPI: "Durée job batch." Last bucket at 24h so long GPU jobs stay
	// in bounded quantiles instead of piling into +Inf.
	BatchJobDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vdi_batch_job_duration_seconds",
		Help:    "Seconds from VdiBatchJob status.startTime to a terminal Completed/Failed status.",
		Buckets: []float64{5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200, 14400, 28800, 86400},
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

	// Denominators for the percentage KPIs: the number of environments
	// (sessions + batch jobs) that started, against which the parity
	// mismatch counters are read as a ratio.
	SessionStartsTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "vdi_session_starts_total",
		Help: "Total number of VdiSessions that transitioned into Running (one per boot).",
	})

	BatchJobStartsTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "vdi_batch_job_starts_total",
		Help: "Total number of VdiBatchJobs whose underlying headless VirtualMachineInstance was created.",
	})

	// Denominator for the idle-reclaim ratio: the CPU/GPU cores currently
	// provisioned by the portal (active sessions + queued/running batch
	// jobs). The SPEC's "total capacity" is an infra-level figure
	// (node_exporter) that /metrics alone cannot know; this is the closest
	// in-portal denominator, see docs/observability.md.
	ProvisionedCPUCores = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_provisioned_cpu_cores",
		Help: "Total CPU cores currently provisioned by the portal (active sessions + queued/running batch jobs).",
	})

	ProvisionedGPUCores = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_provisioned_gpu_cores",
		Help: "Total GPU cores currently provisioned by the portal (active sessions + queued/running batch jobs).",
	})

	ActiveSessions = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_active_sessions",
		Help: "Current count of VdiSessions in the Running state.",
	})

	PendingBatchJobs = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_pending_batch_jobs",
		Help: "Current count of VdiBatchJobs in the Pending or Scheduled state.",
	})

	BuildsInProgress = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "vdi_builds_in_progress",
		Help: "Current count of VdiBuildJobs that have not reached a terminal Completed/Failed status.",
	})

	Registry.MustRegister(
		// Runtime/process visibility at zero KPI-cardinality cost: the
		// backend's goroutine/GC heap and RSS show up in the same scrape.
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		HTTPRequestsTotal,
		HTTPRequestDuration,
		SessionBootLatency,
		ImageBuildDuration,
		BatchJobDuration,
		IdleReclaimedSecondsTotal,
		SessionAutoStopTotal,
		EnvParityMismatchTotal,
		SessionStartsTotal,
		BatchJobStartsTotal,
		ProvisionedCPUCores,
		ProvisionedGPUCores,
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
	// prometheus.Labels{} instead of positional WithLabelValues: the
	// function's parameter order (method, route, code) intentionally differs
	// from the metric's label order (code, route, method), and a positional
	// call would silently swap values on a future reorder.
	labels := prometheus.Labels{"code": code, "route": route, "method": method}
	HTTPRequestsTotal.With(labels).Inc()
	HTTPRequestDuration.With(labels).Observe(seconds)
}

// ObserveSessionBootLatency records one VMI's boot-to-first-heartbeat
// duration. profile is the session's spec.profileName (bounded by the
// operator-managed profile catalog, never a user/session id). Callers must
// only invoke this once per boot (guarded by status.firstAgentHeartbeatTime
// being unset) - see internal/api's recordFirstAgentHeartbeat.
func ObserveSessionBootLatency(profile string, seconds float64) {
	SessionBootLatency.WithLabelValues(profile).Observe(seconds)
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

// IncSessionStarts records one VdiSession boot (transition into Running) -
// the session-side denominator of the environment-parity ratio.
func IncSessionStarts() { SessionStartsTotal.Inc() }

// IncBatchJobStarts records one VdiBatchJob whose underlying headless
// VirtualMachineInstance was created - the batch-side denominator of the
// environment-parity ratio.
func IncBatchJobStarts() { BatchJobStartsTotal.Inc() }

// SetProvisionedCPUCores overwrites the portal-provisioned CPU core count.
func SetProvisionedCPUCores(n float64) { ProvisionedCPUCores.Set(n) }

// SetProvisionedGPUCores overwrites the portal-provisioned GPU core count.
func SetProvisionedGPUCores(n float64) { ProvisionedGPUCores.Set(n) }

// SetActiveSessions overwrites the current Running-VdiSession count.
func SetActiveSessions(n float64) { ActiveSessions.Set(n) }

// SetPendingBatchJobs overwrites the current Pending-VdiBatchJob count.
func SetPendingBatchJobs(n float64) { PendingBatchJobs.Set(n) }

// SetBuildsInProgress overwrites the current non-terminal-VdiBuildJob count.
func SetBuildsInProgress(n float64) { BuildsInProgress.Set(n) }
