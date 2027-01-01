package controllers

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

func makeSession(ns, name string, statusFields map[string]interface{}, specFields map[string]interface{}, meta map[string]interface{}) map[string]interface{} {
	m := map[string]interface{}{
		"metadata": map[string]interface{}{
			"namespace": ns,
			"name":      name,
		},
		"spec":   map[string]interface{}{"running": true},
		"status": map[string]interface{}{"status": v1alpha1.VdiSessionStatusRunning},
	}
	for k, v := range meta {
		m["metadata"].(map[string]interface{})[k] = v
	}
	for k, v := range specFields {
		m["spec"].(map[string]interface{})[k] = v
	}
	for k, v := range statusFields {
		m["status"].(map[string]interface{})[k] = v
	}
	return m
}

func makeBatchJob(ns, name, status string) map[string]interface{} {
	return map[string]interface{}{
		"metadata": map[string]interface{}{"namespace": ns, "name": name},
		"status":   map[string]interface{}{"status": status},
	}
}

func TestSweepingController_IssuesWarningAt90MinIdle(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-91 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if status["inactivityWarningTime"] == "" || status["inactivityWarningTime"] == nil {
		t.Error("expected inactivityWarningTime to be set after 91 min idle")
	}
	if status["inactivityDeadline"] == "" || status["inactivityDeadline"] == nil {
		t.Error("expected inactivityDeadline to be set after 91 min idle")
	}
}

func TestSweepingController_NoWarningBeforeThreshold(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-89 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected no inactivity warning at 89 min idle (threshold is 90 min)")
	}
}

func TestSweepingController_StopsSessionAtDeadline(t *testing.T) {
	now := time.Now()
	pastDeadline := now.Add(-1 * time.Minute).Format(time.RFC3339)
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime":        now.Add(-121 * time.Minute).Format(time.RFC3339),
			"inactivityWarningTime": now.Add(-31 * time.Minute).Format(time.RFC3339),
			"inactivityDeadline":    pastDeadline,
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	spec := sessions["vdi-test/session-1"]["spec"].(map[string]interface{})
	if running, _ := spec["running"].(bool); running {
		t.Error("expected spec.running to be false after deadline elapsed")
	}
	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected inactivityWarningTime to be cleared after stop")
	}
	if _, ok := status["inactivityDeadline"]; ok {
		t.Error("expected inactivityDeadline to be cleared after stop")
	}
}

func TestSweepingController_SkipsIfBatchJobRunning(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-121 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}
	batchJobs := map[string]map[string]interface{}{
		"vdi-test/job-1": makeBatchJob("vdi-test", "job-1", "Running"),
	}

	ReconcileMockSweeperData(sessions, batchJobs, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected no inactivity warning when batch job is running in same namespace")
	}
}

func TestSweepingController_BatchJobInOtherNamespaceDoesNotBlock(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-user1/session-1": makeSession("vdi-user1", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-91 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}
	batchJobs := map[string]map[string]interface{}{
		"vdi-user2/job-1": makeBatchJob("vdi-user2", "job-1", "Running"),
	}

	ReconcileMockSweeperData(sessions, batchJobs, now)

	status := sessions["vdi-user1/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; !ok {
		t.Error("expected warning to be issued — batch job is in a different namespace")
	}
}

func TestSweepingController_ClearsWarningOnFreshHeartbeat(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime":        now.Add(-5 * time.Minute).Format(time.RFC3339),
			"inactivityWarningTime": now.Add(-25 * time.Minute).Format(time.RFC3339),
			"inactivityDeadline":    now.Add(5 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	spec := sessions["vdi-test/session-1"]["spec"].(map[string]interface{})
	if running, _ := spec["running"].(bool); !running {
		t.Error("expected session to remain running — deadline has not elapsed")
	}
}

func TestSweepingController_GraceWindowForNewSession(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", nil, nil, map[string]interface{}{
			"creationTimestamp": now.Add(-5 * time.Minute).Format(time.RFC3339),
		}),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected no warning for session within 10-minute grace window")
	}
}

func TestSweepingController_OldSessionNoLastActiveAfterGrace(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", nil, nil, map[string]interface{}{
			"creationTimestamp": now.Add(-15 * time.Minute).Format(time.RFC3339),
		}),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; !ok {
		t.Error("expected warning for session with no lastActiveTime beyond grace window")
	}
}

func TestSweepingController_CustomTimeout(t *testing.T) {
	now := time.Now()

	t.Run("no warning at 25 min idle with 30 min timeout", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-25 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no warning at 25 min idle with 30 min timeout")
		}
	})

	t.Run("no warning at 1 min idle with 30 min timeout", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-1 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no warning at 1 min idle with 30 min timeout")
		}
	})

	t.Run("stops at 31 min idle with 30 min timeout (no warning)", func(t *testing.T) {
		// timeout=30min ≤ inactivityWarningLead=30min → shortTimeout path: stop directly, no warning
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-31 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		spec := sessions["vdi-test/session-1"]["spec"].(map[string]interface{})
		if running, _ := spec["running"].(bool); running {
			t.Error("expected spec.running=false: session should be stopped directly at 31 min with 30 min timeout")
		}
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no inactivityWarningTime set: shortTimeout skips warning phase")
		}
	})
}

func TestSweepingController_MalformedLastActiveTimeWarns(t *testing.T) {
	now := time.Now()

	t.Run("warns after grace window when lastActiveTime is malformed", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": "not-a-date",
			}, nil, map[string]interface{}{
				"creationTimestamp": now.Add(-15 * time.Minute).Format(time.RFC3339),
			}),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; !ok {
			t.Error("expected inactivityWarningTime set: malformed lastActiveTime should follow daemon-offline path")
		}
	})

	t.Run("no warning within grace window when lastActiveTime is malformed", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": "not-a-date",
			}, nil, map[string]interface{}{
				"creationTimestamp": now.Add(-5 * time.Minute).Format(time.RFC3339),
			}),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no warning: session within 10-minute grace window despite malformed lastActiveTime")
		}
	})
}

func TestSweeper_StopSession_SetsStopReasonAndIncrementsAutoStop(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, true, "spec", "running")

	client := newTestFakeClient(scheme, sess)
	ctrl := NewSweepingController(client)

	ctrl.stopSession(context.Background(), "vdi-brice", "session-test")

	updated, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(context.Background(), "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session after stop: %v", err)
	}
	if running, _, _ := unstructured.NestedBool(updated.Object, "spec", "running"); running {
		t.Error("expected spec.running=false after stopSession")
	}
	if reason, _, _ := unstructured.NestedString(updated.Object, "status", "stopReason"); reason != "inactivity" {
		t.Errorf("expected status.stopReason=\"inactivity\", got %q", reason)
	}
	if got := testutil.ToFloat64(metrics.SessionAutoStopTotal.WithLabelValues("inactivity")); got != 1 {
		t.Errorf("expected vdi_session_auto_stop_total{reason=inactivity}=1, got %v", got)
	}
}

func TestSweeper_ReconcileAccruesIdleReclaimOverTicks(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	now := time.Now()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, false, "spec", "running")
	_ = unstructured.SetNestedField(sess.Object, "4", "spec", "resources", "cpu")
	_ = unstructured.SetNestedField(sess.Object, "inactivity", "status", "stopReason")
	_ = unstructured.SetNestedField(sess.Object, now.Format(time.RFC3339), "status", "lastActiveTime")

	client := newTestFakeClient(scheme, sess)
	ctrl := NewSweepingController(client)
	ctx := context.Background()

	// First tick only establishes the baseline sample - no prior delta to accrue.
	ctrl.reconcile(ctx, now)
	if got := testutil.ToFloat64(metrics.IdleReclaimedSecondsTotal.WithLabelValues("cpu")); got != 0 {
		t.Fatalf("expected 0 accrual on the first tick, got %v", got)
	}

	for i := 0; i < 3; i++ {
		now = now.Add(sweeperTickInterval)
		ctrl.reconcile(ctx, now)
	}

	want := 3 * sweeperTickInterval.Seconds() * 4 // 3 ticks * 60s * 4 cores
	if got := testutil.ToFloat64(metrics.IdleReclaimedSecondsTotal.WithLabelValues("cpu")); got != want {
		t.Errorf("expected cpu accrual = %v, got %v", want, got)
	}
}

func TestSweeper_ReconcileSkipsAccrualBeyond24hReclaimWindow(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	now := time.Now()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, false, "spec", "running")
	_ = unstructured.SetNestedField(sess.Object, "4", "spec", "resources", "cpu")
	_ = unstructured.SetNestedField(sess.Object, "inactivity", "status", "stopReason")
	_ = unstructured.SetNestedField(sess.Object, now.Add(-25*time.Hour).Format(time.RFC3339), "status", "lastActiveTime")

	client := newTestFakeClient(scheme, sess)
	ctrl := NewSweepingController(client)
	ctx := context.Background()

	ctrl.reconcile(ctx, now)
	now = now.Add(sweeperTickInterval)
	ctrl.reconcile(ctx, now)

	if got := testutil.ToFloat64(metrics.IdleReclaimedSecondsTotal.WithLabelValues("cpu")); got != 0 {
		t.Errorf("expected no accrual for a session stopped more than 24h ago, got %v", got)
	}
}

// TestSweeper_ReconcileProvisionedCapacity_ExcludesFutureScheduledJobs
// pins the review CAP-10 decision: a batch job Scheduled far in the future
// (scheduledAt >> now) must NOT count toward provisionedCPU/provisionedGPU —
// it would reserve GPU capacity today and block immediate jobs. A Scheduled
// job whose deadline already passed (about to start) still counts.
func TestSweeper_ReconcileProvisionedCapacity_ExcludesFutureScheduledJobs(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	now := time.Now()

	// Scheduled 30 days ahead with heavy GPU — must not reserve capacity now.
	future := newUnstructuredBatchJob("vdi-brice", "future-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(future.Object, "Scheduled", "status", "status")
	_ = unstructured.SetNestedField(future.Object, now.Add(30*24*time.Hour).Format(time.RFC3339), "spec", "scheduledAt")
	_ = unstructured.SetNestedField(future.Object, "8", "spec", "resources", "cpu")
	_ = unstructured.SetNestedField(future.Object, "2", "spec", "resources", "gpu")

	// Scheduled, deadline already passed — about to start, holds capacity.
	elapsed := newUnstructuredBatchJob("vdi-brice", "elapsed-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(elapsed.Object, "Scheduled", "status", "status")
	_ = unstructured.SetNestedField(elapsed.Object, now.Add(-time.Minute).Format(time.RFC3339), "spec", "scheduledAt")
	_ = unstructured.SetNestedField(elapsed.Object, "4", "spec", "resources", "cpu")
	_ = unstructured.SetNestedField(elapsed.Object, "1", "spec", "resources", "gpu")

	client := newTestFakeClient(scheme, future, elapsed)
	ctrl := NewSweepingController(client)
	ctrl.reconcile(context.Background(), now)

	// Only the elapsed job counts: 4 CPU / 1 GPU, not 12 CPU / 3 GPU.
	if got := testutil.ToFloat64(metrics.ProvisionedCPUCores); got != 4 {
		t.Errorf("expected vdi_provisioned_cpu_cores=4 (future Scheduled excluded), got %v", got)
	}
	if got := testutil.ToFloat64(metrics.ProvisionedGPUCores); got != 1 {
		t.Errorf("expected vdi_provisioned_gpu_cores=1 (future Scheduled excluded), got %v", got)
	}
}

func TestSweeper_ReconcileSetsActiveSessionsAndPendingBatchJobsGauges(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	now := time.Now()

	running := newUnstructuredSession("vdi-brice", "running-session", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(running.Object, true, "spec", "running")
	_ = unstructured.SetNestedField(running.Object, v1alpha1.VdiSessionStatusRunning, "status", "status")

	stopped := newUnstructuredSession("vdi-brice", "stopped-session", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(stopped.Object, false, "spec", "running")

	pendingJob := newUnstructuredBatchJob("vdi-brice", "pending-job", "brice", "echo hi")
	runningJob := newUnstructuredBatchJob("vdi-brice", "running-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(runningJob.Object, "Running", "status", "status")

	client := newTestFakeClient(scheme, running, stopped, pendingJob, runningJob)
	ctrl := NewSweepingController(client)

	ctrl.reconcile(context.Background(), now)

	if got := testutil.ToFloat64(metrics.ActiveSessions); got != 1 {
		t.Errorf("expected vdi_active_sessions=1, got %v", got)
	}
	if got := testutil.ToFloat64(metrics.PendingBatchJobs); got != 1 {
		t.Errorf("expected vdi_pending_batch_jobs=1, got %v", got)
	}
}

func TestReconcileMockSweeperData_SetsStopReasonOnAutoStop(t *testing.T) {
	now := time.Now()

	t.Run("deadline elapsed", func(t *testing.T) {
		pastDeadline := now.Add(-1 * time.Minute).Format(time.RFC3339)
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime":        now.Add(-121 * time.Minute).Format(time.RFC3339),
				"inactivityWarningTime": now.Add(-31 * time.Minute).Format(time.RFC3339),
				"inactivityDeadline":    pastDeadline,
			}, nil, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if status["stopReason"] != "inactivity" {
			t.Errorf("expected status.stopReason=\"inactivity\", got %v", status["stopReason"])
		}
	})

	t.Run("short timeout direct stop", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-31 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if status["stopReason"] != "inactivity" {
			t.Errorf("expected status.stopReason=\"inactivity\", got %v", status["stopReason"])
		}
	})
}

func TestEffectiveInactivityTimeout(t *testing.T) {
	cases := []struct {
		input    int64
		expected time.Duration
	}{
		{0, 120 * time.Minute},
		{30, 30 * time.Minute},
		{10, 15 * time.Minute},   // below min → clamped to 15
		{300, 240 * time.Minute}, // above max → clamped to 240
		{120, 120 * time.Minute},
	}
	for _, tc := range cases {
		got := effectiveInactivityTimeout(tc.input)
		if got != tc.expected {
			t.Errorf("effectiveInactivityTimeout(%d) = %v, want %v", tc.input, got, tc.expected)
		}
	}
}

// --- CAP-25 review fix: controller-side git grant revocation coverage ------

// TestSweeperStopSession_RevokesGitGrant is the missing mirror of
// TestGitToken_RevokedOnStop (review fix): the inactivity auto-stop path
// (sweeper's stopSession) must revoke any live git credential grant, exactly
// like the HTTP stop handler does - otherwise a session restarted within the
// grant's TTL would silently re-deliver it.
func TestSweeperStopSession_RevokesGitGrant(t *testing.T) {
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)

	ns := security.HashUserNamespace("brice")
	fakeScheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvr.Session: "VdiSessionList",
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(fakeScheme, gvrToListKind,
		&unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiSession",
				"metadata":   map[string]interface{}{"name": "sess-sweep", "namespace": ns},
				"spec":       map[string]interface{}{"running": true, "user": "brice"},
				"status": map[string]interface{}{
					"status":                string(v1alpha1.VdiSessionStatusRunning),
					"inactivityWarningTime": "2026-01-01T00:00:00Z",
					"inactivityDeadline":    time.Now().Add(-time.Minute).Format(time.RFC3339),
				},
			},
		},
	)
	c := &SweepingController{DynamicClient: dyn}

	if _, err := security.GitCredentials.Issue("brice", ns, "sess-sweep", "vdi-brice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if _, ok := security.GitCredentials.Deliver(ns, "sess-sweep"); !ok {
		t.Fatal("expected a live grant before the auto-stop")
	}

	c.stopSession(context.Background(), ns, "sess-sweep")

	if _, ok := security.GitCredentials.Deliver(ns, "sess-sweep"); ok {
		t.Error("expected the sweeper's auto-stop to revoke the git credential grant")
	}
}
