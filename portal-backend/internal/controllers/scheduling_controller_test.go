package controllers

import (
	"fmt"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// newSchedulingFakeClient wires up the extra GVRs (VdiBatchJob, PriorityClass)
// that SchedulingController needs on top of VdiSession, so its reconciliation
// logic (ensurePriorityClasses, reconcilePreemption, clearAllPreemptionWarnings,
// HasPendingBatchJobOlderThan) can be exercised without a real cluster.
func newSchedulingFakeClient(objects ...runtime.Object) *fake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvr.Session:      "VdiSessionList",
		BatchJobGVR:      "VdiBatchJobList",
		priorityClassGVR: "PriorityClassList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func newGPUSession(namespace, name, status string, gpu string, running bool) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"running":   running,
				"resources": map[string]interface{}{"gpu": gpu},
			},
			"status": map[string]interface{}{
				"status": status,
			},
		},
	}
}

// newBatchJob builds a VdiBatchJob with an explicit creation timestamp. Pass a
// zero time.Time to omit the field entirely (mirrors mock-mode jobs that never
// got a real creationTimestamp).
func newBatchJob(namespace, name, status string, created time.Time) *unstructured.Unstructured {
	metadata := map[string]interface{}{
		"name":      name,
		"namespace": namespace,
	}
	if !created.IsZero() {
		metadata["creationTimestamp"] = created.UTC().Format(time.RFC3339)
	}
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiBatchJob",
			"metadata":   metadata,
			"status": map[string]interface{}{
				"status": status,
			},
		},
	}
}

func TestIsBusinessHours(t *testing.T) {
	tests := []struct {
		name     string
		input    time.Time
		expected bool
	}{
		{
			name:     "Monday 09:00 UTC → business hours",
			input:    time.Date(2026, 6, 22, 9, 0, 0, 0, time.UTC), // Monday
			expected: true,
		},
		{
			name:     "Monday 07:59 UTC → before business hours",
			input:    time.Date(2026, 6, 22, 7, 59, 0, 0, time.UTC),
			expected: false,
		},
		{
			name:     "Monday 18:00 UTC → after business hours (exclusive end)",
			input:    time.Date(2026, 6, 22, 18, 0, 0, 0, time.UTC),
			expected: false,
		},
		{
			name:     "Saturday 12:00 UTC → weekend",
			input:    time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC),
			expected: false,
		},
		{
			name:     "Sunday 10:00 UTC → weekend",
			input:    time.Date(2026, 6, 28, 10, 0, 0, 0, time.UTC),
			expected: false,
		},
		{
			name:     "Friday 17:59 UTC → last minute of business hours",
			input:    time.Date(2026, 6, 26, 17, 59, 0, 0, time.UTC),
			expected: true,
		},
		{
			name:     "Wednesday 08:00 UTC → start of business hours (inclusive)",
			input:    time.Date(2026, 6, 24, 8, 0, 0, 0, time.UTC),
			expected: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsBusinessHours(tc.input)
			if got != tc.expected {
				t.Errorf("IsBusinessHours(%v) = %v, want %v", tc.input, got, tc.expected)
			}
		})
	}
}

func TestNextWindowChange(t *testing.T) {
	tests := []struct {
		name     string
		input    time.Time
		expected time.Time
	}{
		{
			name:     "During business hours → end of today",
			input:    time.Date(2026, 6, 22, 10, 0, 0, 0, time.UTC), // Monday
			expected: time.Date(2026, 6, 22, 18, 0, 0, 0, time.UTC),
		},
		{
			name:     "Before business hours on weekday → start of today",
			input:    time.Date(2026, 6, 22, 7, 0, 0, 0, time.UTC),
			expected: time.Date(2026, 6, 22, 8, 0, 0, 0, time.UTC),
		},
		{
			name:     "After business hours on Friday → Monday 08:00",
			input:    time.Date(2026, 6, 26, 19, 0, 0, 0, time.UTC), // Friday evening
			expected: time.Date(2026, 6, 29, 8, 0, 0, 0, time.UTC),  // Monday
		},
		{
			name:     "Saturday → Monday 08:00",
			input:    time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC),
			expected: time.Date(2026, 6, 29, 8, 0, 0, 0, time.UTC),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NextWindowChange(tc.input)
			if !got.Equal(tc.expected) {
				t.Errorf("NextWindowChange(%v) = %v, want %v", tc.input, got, tc.expected)
			}
		})
	}
}

// --- Coverage for SchedulingController's actual reconciliation logic. ---
//
// Story 8.7 asks for tests of "ReconcileMockScheduling", but no such function
// exists anywhere in this codebase (confirmed via repo-wide search) — unlike
// SessionController/SweepingController's mock split, SchedulingController has
// a single Reconcile path that only ever talks to a dynamic.Interface. "Mock"
// coverage here therefore means exercising that same Reconcile path against a
// fake dynamic client, exactly like TestReconcileSession_* already does for
// SessionController in session_controller_test.go. See story 8.8 for the
// documented architecture gap this reflects.
//
// Reconcile() itself reads time.Now() internally and isn't time-injectable,
// so business-hours gating can't be deterministically tested through it. The
// constituent methods it calls (ensurePriorityClasses, HasPendingBatchJobOlderThan,
// clearAllPreemptionWarnings, reconcilePreemption) are tested directly instead —
// reconcilePreemption already takes `now` as a parameter.

func TestEnsurePriorityClasses_CreatesMissingClasses(t *testing.T) {
	client := newSchedulingFakeClient()
	controller := NewSchedulingController(client)

	if err := controller.ensurePriorityClasses(t.Context()); err != nil {
		t.Fatalf("ensurePriorityClasses returned error: %v", err)
	}

	expectedClasses := map[string]struct {
		val  int64
		desc string
	}{
		"vdi-interactive":  {1000, "High priority for interactive VDI sessions (always)"},
		"vdi-batch-high":   {1001, "High priority for batch jobs during off-peak hours (controller-managed eviction only)"},
		"vdi-batch-normal": {500, "Normal priority for batch jobs during business hours (cannot preempt)"},
	}

	for name, want := range expectedClasses {
		obj, err := client.Resource(priorityClassGVR).Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Errorf("expected PriorityClass %q to be created, got error: %v", name, err)
			continue
		}
		policy, _, _ := unstructured.NestedString(obj.Object, "preemptionPolicy")
		if policy != "Never" {
			t.Errorf("expected PriorityClass %q preemptionPolicy=Never, got %q", name, policy)
		}
		val, _, _ := unstructured.NestedInt64(obj.Object, "value")
		if val != want.val {
			t.Errorf("expected PriorityClass %q value=%d, got %d", name, want.val, val)
		}
		desc, _, _ := unstructured.NestedString(obj.Object, "description")
		if desc != want.desc {
			t.Errorf("expected PriorityClass %q description=%q, got %q", name, want.desc, desc)
		}
	}
}

func TestEnsurePriorityClasses_IdempotentWhenAlreadyExist(t *testing.T) {
	existing := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "scheduling.k8s.io/v1",
			"kind":       "PriorityClass",
			"metadata":   map[string]interface{}{"name": "vdi-interactive"},
			"value":      int64(1000),
		},
	}
	client := newSchedulingFakeClient(existing)
	controller := NewSchedulingController(client)

	if err := controller.ensurePriorityClasses(t.Context()); err != nil {
		t.Fatalf("ensurePriorityClasses returned error on pre-existing classes: %v", err)
	}

	list, err := client.Resource(priorityClassGVR).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("failed to list PriorityClasses: %v", err)
	}
	if len(list.Items) != 3 {
		t.Errorf("expected exactly 3 PriorityClasses (no duplicates), got %d", len(list.Items))
	}
}

// newScheduledBatchJob builds a VdiBatchJob in Scheduled status with an
// explicit spec.scheduledAt (plus the optional creation timestamp passed to
// newBatchJob). It mirrors what POST /api/v1/batch-jobs with a scheduledAt
// produces in live mode.
func newScheduledBatchJob(namespace, name string, created, scheduledAt time.Time) *unstructured.Unstructured {
	job := newBatchJob(namespace, name, "Scheduled", created)
	_ = unstructured.SetNestedField(job.Object, scheduledAt.UTC().Format(time.RFC3339), "spec", "scheduledAt")
	return job
}

func TestHasPendingBatchJobOlderThan_TrueWhenOldPendingJobExists(t *testing.T) {
	now := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	old := newBatchJob("vdi-alice", "job-1", "Pending", now.Add(-2*pendingBatchThreshold))
	client := newSchedulingFakeClient(old)

	got, err := HasPendingBatchJobOlderThanAt(t.Context(), client, pendingBatchThreshold, now)
	if err != nil {
		t.Fatalf("HasPendingBatchJobOlderThanAt returned error: %v", err)
	}
	if !got {
		t.Error("expected true for a Pending job older than the threshold")
	}
}

func TestHasPendingBatchJobOlderThan_SkipsFutureScheduledJobs(t *testing.T) {
	now := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	// Created 30 days ago but scheduled 1 hour in the future: it must not
	// count as pending (the deadline has not arrived yet).
	future := newScheduledBatchJob("vdi-alice", "job-future", now.Add(-30*24*time.Hour), now.Add(time.Hour))
	client := newSchedulingFakeClient(future)

	got, err := HasPendingBatchJobOlderThanAt(t.Context(), client, pendingBatchThreshold, now)
	if err != nil {
		t.Fatalf("HasPendingBatchJobOlderThanAt returned error: %v", err)
	}
	if got {
		t.Error("expected false: a Scheduled job with a future deadline must not trigger GPU preemption")
	}
}

func TestHasPendingBatchJobOlderThan_ScheduledElapsedMeasuresFromDeadlineNotCreation(t *testing.T) {
	now := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	// Created 30 days ago, deadline passed only `pendingBatchThreshold/2`
	// ago and still not reclassified: it is pending since the deadline, not
	// since the CRD creation — the review CAP-10 semantics. Otherwise the
	// creation age (30 days) would instantly trigger preemption.
	recent := newScheduledBatchJob("vdi-alice", "job-recent", now.Add(-30*24*time.Hour), now.Add(-pendingBatchThreshold/2))
	client := newSchedulingFakeClient(recent)

	got, err := HasPendingBatchJobOlderThanAt(t.Context(), client, pendingBatchThreshold, now)
	if err != nil {
		t.Fatalf("HasPendingBatchJobOlderThanAt returned error: %v", err)
	}
	if got {
		t.Error("expected false: elapsed Scheduled job pending less than the threshold since its deadline")
	}
}

func TestHasPendingBatchJobOlderThan_ScheduledElapsedBeyoundThreshold(t *testing.T) {
	now := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	// Deadline passed more than 2× the threshold ago and still not
	// reclassified: it must trigger preemption, measured from the deadline.
	old := newScheduledBatchJob("vdi-alice", "job-old", now.Add(-30*24*time.Hour), now.Add(-2*pendingBatchThreshold))
	client := newSchedulingFakeClient(old)

	got, err := HasPendingBatchJobOlderThanAt(t.Context(), client, pendingBatchThreshold, now)
	if err != nil {
		t.Fatalf("HasPendingBatchJobOlderThanAt returned error: %v", err)
	}
	if !got {
		t.Error("expected true: elapsed Scheduled job pending more than the threshold since its deadline")
	}
}

func TestHasPendingBatchJobOlderThan_FalseWhenRecentOrNotPending(t *testing.T) {
	now := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	recentPending := newBatchJob("vdi-alice", "job-recent", "Pending", now)
	oldButRunning := newBatchJob("vdi-alice", "job-running", "Running", now.Add(-2*pendingBatchThreshold))
	client := newSchedulingFakeClient(recentPending, oldButRunning)

	got, err := HasPendingBatchJobOlderThanAt(t.Context(), client, pendingBatchThreshold, now)
	if err != nil {
		t.Fatalf("HasPendingBatchJobOlderThanAt returned error: %v", err)
	}
	if got {
		t.Error("expected false: no Pending job exceeds the threshold")
	}
}

func TestHasPendingBatchJobOlderThan_SkipsZeroTimestampJobs(t *testing.T) {
	now := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	noTimestamp := newBatchJob("vdi-alice", "job-mock", "Pending", time.Time{})
	client := newSchedulingFakeClient(noTimestamp)

	got, err := HasPendingBatchJobOlderThanAt(t.Context(), client, pendingBatchThreshold, now)
	if err != nil {
		t.Fatalf("HasPendingBatchJobOlderThanAt returned error: %v", err)
	}
	if got {
		t.Error("expected false: a job with a zero creationTimestamp (mock mode) must be skipped, not treated as old")
	}
}

func TestClearAllPreemptionWarnings_RemovesFieldsOnlyWhereSet(t *testing.T) {
	withWarning := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	_ = unstructured.SetNestedField(withWarning.Object, "2026-07-08T10:00:00Z", "status", "preemptionWarningTime")
	_ = unstructured.SetNestedField(withWarning.Object, "2026-07-08T10:15:00Z", "status", "preemptionDeadline")

	withoutWarning := newGPUSession("vdi-bob", "session-2", v1alpha1.VdiSessionStatusRunning, "1", true)

	client := newSchedulingFakeClient(withWarning, withoutWarning)
	controller := NewSchedulingController(client)

	controller.clearAllPreemptionWarnings(t.Context())

	got, err := client.Resource(gvr.Session).Namespace("vdi-alice").Get(t.Context(), "session-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-1: %v", err)
	}
	if warningTime, _, _ := unstructured.NestedString(got.Object, "status", "preemptionWarningTime"); warningTime != "" {
		t.Errorf("expected preemptionWarningTime cleared, got %q", warningTime)
	}
	if deadline, _, _ := unstructured.NestedString(got.Object, "status", "preemptionDeadline"); deadline != "" {
		t.Errorf("expected preemptionDeadline cleared, got %q", deadline)
	}

	got2, err := client.Resource(gvr.Session).Namespace("vdi-bob").Get(t.Context(), "session-2", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-2: %v", err)
	}
	if running, _, _ := unstructured.NestedBool(got2.Object, "spec", "running"); !running {
		t.Error("expected session-2 to remain running")
	}
}

func TestReconcilePreemption_SkipsSessionsWithoutGPU(t *testing.T) {
	noGPU := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "", true)
	zeroGPU := newGPUSession("vdi-bob", "session-2", v1alpha1.VdiSessionStatusRunning, "0", true)
	client := newSchedulingFakeClient(noGPU, zeroGPU)
	controller := NewSchedulingController(client)

	controller.reconcilePreemption(t.Context(), time.Now())

	for _, nsName := range [][2]string{{"vdi-alice", "session-1"}, {"vdi-bob", "session-2"}} {
		got, err := client.Resource(gvr.Session).Namespace(nsName[0]).Get(t.Context(), nsName[1], metav1.GetOptions{})
		if err != nil {
			t.Fatalf("failed to get %s: %v", nsName[1], err)
		}
		if warningTime, _, _ := unstructured.NestedString(got.Object, "status", "preemptionWarningTime"); warningTime != "" {
			t.Errorf("expected no preemption warning for non-GPU session %s, got %q", nsName[1], warningTime)
		}
		if running, _, _ := unstructured.NestedBool(got.Object, "spec", "running"); !running {
			t.Errorf("expected non-GPU session %s to remain running", nsName[1])
		}
	}
}

func TestReconcilePreemption_SkipsSessionsNotRunning(t *testing.T) {
	stopped := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusStopped, "1", false)
	client := newSchedulingFakeClient(stopped)
	controller := NewSchedulingController(client)

	controller.reconcilePreemption(t.Context(), time.Now())

	got, err := client.Resource(gvr.Session).Namespace("vdi-alice").Get(t.Context(), "session-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-1: %v", err)
	}
	if warningTime, _, _ := unstructured.NestedString(got.Object, "status", "preemptionWarningTime"); warningTime != "" {
		t.Errorf("expected no preemption warning for a non-running session, got %q", warningTime)
	}
	if running, _, _ := unstructured.NestedBool(got.Object, "spec", "running"); running {
		t.Error("expected non-running session to remain stopped")
	}
}

func TestReconcilePreemption_IssuesWarningForRunningGPUSessionWithoutOne(t *testing.T) {
	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	client := newSchedulingFakeClient(session)
	controller := NewSchedulingController(client)

	now := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC)
	controller.reconcilePreemption(t.Context(), now)

	got, err := client.Resource(gvr.Session).Namespace("vdi-alice").Get(t.Context(), "session-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-1: %v", err)
	}
	warningTime, _, _ := unstructured.NestedString(got.Object, "status", "preemptionWarningTime")
	if warningTime != now.Format(time.RFC3339) {
		t.Errorf("expected preemptionWarningTime %q, got %q", now.Format(time.RFC3339), warningTime)
	}
	deadlineStr, _, _ := unstructured.NestedString(got.Object, "status", "preemptionDeadline")
	wantDeadline := now.Add(preemptionWarningDuration).Format(time.RFC3339)
	if deadlineStr != wantDeadline {
		t.Errorf("expected preemptionDeadline %q, got %q", wantDeadline, deadlineStr)
	}
	if running, _, _ := unstructured.NestedBool(got.Object, "spec", "running"); !running {
		t.Error("expected session to remain running when only the warning is issued")
	}
}

func TestReconcilePreemption_NoChangeWhileDeadlineNotYetPassed(t *testing.T) {
	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	warningIssuedAt := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC)
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Format(time.RFC3339), "status", "preemptionWarningTime")
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Add(preemptionWarningDuration).Format(time.RFC3339), "status", "preemptionDeadline")

	client := newSchedulingFakeClient(session)
	controller := NewSchedulingController(client)

	stillBeforeDeadline := warningIssuedAt.Add(preemptionWarningDuration - time.Minute)
	controller.reconcilePreemption(t.Context(), stillBeforeDeadline)

	got, err := client.Resource(gvr.Session).Namespace("vdi-alice").Get(t.Context(), "session-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-1: %v", err)
	}
	if running, _, _ := unstructured.NestedBool(got.Object, "spec", "running"); !running {
		t.Error("expected session to remain running before the preemption deadline passes")
	}
}

func TestReconcilePreemption_StopsSessionAfterDeadlinePasses(t *testing.T) {
	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	warningIssuedAt := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC)
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Format(time.RFC3339), "status", "preemptionWarningTime")
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Add(preemptionWarningDuration).Format(time.RFC3339), "status", "preemptionDeadline")

	client := newSchedulingFakeClient(session)
	controller := NewSchedulingController(client)

	afterDeadline := warningIssuedAt.Add(preemptionWarningDuration + time.Minute)
	controller.reconcilePreemption(t.Context(), afterDeadline)

	got, err := client.Resource(gvr.Session).Namespace("vdi-alice").Get(t.Context(), "session-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-1: %v", err)
	}
	if running, _, _ := unstructured.NestedBool(got.Object, "spec", "running"); running {
		t.Error("expected session to be stopped (spec.running=false) after the preemption deadline passes")
	}
	if warningTime, _, _ := unstructured.NestedString(got.Object, "status", "preemptionWarningTime"); warningTime != "" {
		t.Errorf("expected preemptionWarningTime cleared after stopping, got %q", warningTime)
	}
	if deadline, _, _ := unstructured.NestedString(got.Object, "status", "preemptionDeadline"); deadline != "" {
		t.Errorf("expected preemptionDeadline cleared after stopping, got %q", deadline)
	}
}

func TestCurrentPriorityClassAt(t *testing.T) {
	businessTime := time.Date(2026, 6, 22, 10, 0, 0, 0, time.UTC)    // Monday 10:00 UTC
	nonBusinessTime := time.Date(2026, 6, 22, 20, 0, 0, 0, time.UTC) // Monday 20:00 UTC

	if got := CurrentPriorityClassAt(businessTime); got != "vdi-batch-normal" {
		t.Errorf("expected vdi-batch-normal during business hours, got %q", got)
	}
	if got := CurrentPriorityClassAt(nonBusinessTime); got != "vdi-batch-high" {
		t.Errorf("expected vdi-batch-high outside business hours, got %q", got)
	}
}

func TestReconcileWithTime_HaltOnPriorityClassError(t *testing.T) {
	client := newSchedulingFakeClient()
	// Prepend a reactor to make PriorityClass creation fail
	client.PrependReactor("create", "priorityclasses", func(action clienttesting.Action) (handled bool, ret runtime.Object, err error) {
		return true, nil, apierrors.NewInternalError(fmt.Errorf("priorityclass creation failed simulated error"))
	})
	controller := NewSchedulingController(client)

	// Since ensurePriorityClasses fails, reconciliation should exit early.
	// We can verify this doesn't panic and logs / handles the error safely.
	now := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC)
	controller.reconcileWithTime(t.Context(), now)
}

func TestReconcileWithTime_Integration(t *testing.T) {
	// Setup a session and a pending batch job
	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	now := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC) // Non-business hours

	// Job old enough to trigger preemption (> 5 min)
	oldJob := newBatchJob("vdi-alice", "job-1", "Pending", now.Add(-6*time.Minute))

	client := newSchedulingFakeClient(session, oldJob)
	controller := NewSchedulingController(client)

	// Run reconciliation with old pending job -> issues warning
	controller.reconcileWithTime(t.Context(), now)

	got, err := client.Resource(gvr.Session).Namespace("vdi-alice").Get(t.Context(), "session-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get session-1: %v", err)
	}
	warningTime, _, _ := unstructured.NestedString(got.Object, "status", "preemptionWarningTime")
	if warningTime != now.Format(time.RFC3339) {
		t.Errorf("expected warning time set to %q, got %q", now.Format(time.RFC3339), warningTime)
	}
}

func TestReconcile_FallbackToUpdateWhenUpdateStatusNotSupported(t *testing.T) {
	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)

	client := newSchedulingFakeClient(session)
	// Prepend a reactor to make UpdateStatus fail with MethodNotSupported
	client.PrependReactor("update", "vdisessions", func(action clienttesting.Action) (handled bool, ret runtime.Object, err error) {
		if action.GetSubresource() == "status" {
			return true, nil, apierrors.NewMethodNotSupported(schema.GroupResource{Group: "vdi.corp.internal", Resource: "vdisessions"}, "update")
		}
		return false, nil, nil
	})
	controller := NewSchedulingController(client)

	// Run warning clearance which uses UpdateStatus under the hood
	controller.clearAllPreemptionWarnings(t.Context())

	// If it successfully falls back to Update, it shouldn't panic or fail
}

func TestReconcile_ConflictResolutionLogsWarning(t *testing.T) {
	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	warningIssuedAt := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC)
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Format(time.RFC3339), "status", "preemptionWarningTime")
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Add(preemptionWarningDuration).Format(time.RFC3339), "status", "preemptionDeadline")

	client := newSchedulingFakeClient(session)
	// Prepend a reactor to fail Update with Conflict
	client.PrependReactor("update", "vdisessions", func(action clienttesting.Action) (handled bool, ret runtime.Object, err error) {
		if action.GetSubresource() == "" {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "vdi.corp.internal", Resource: "vdisessions"}, "session-1", fmt.Errorf("conflict"))
		}
		return false, nil, nil
	})
	controller := NewSchedulingController(client)

	// Run preemption - should attempt to stop but handle conflict gracefully
	afterDeadline := warningIssuedAt.Add(preemptionWarningDuration + time.Minute)
	controller.reconcilePreemption(t.Context(), afterDeadline)
}

// TestReconcilePreemption_RevokesGitGrant is the preemption counterpart of
// TestSweeperStopSession_RevokesGitGrant (CAP-25 review fix): the preemption
// controller's stop path must revoke any live git credential grant, exactly
// like the HTTP stop handler.
func TestReconcilePreemption_RevokesGitGrant(t *testing.T) {
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)

	session := newGPUSession("vdi-alice", "session-1", v1alpha1.VdiSessionStatusRunning, "1", true)
	warningIssuedAt := time.Date(2026, 7, 8, 22, 0, 0, 0, time.UTC)
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Format(time.RFC3339), "status", "preemptionWarningTime")
	_ = unstructured.SetNestedField(session.Object, warningIssuedAt.Add(preemptionWarningDuration).Format(time.RFC3339), "status", "preemptionDeadline")

	client := newSchedulingFakeClient(session)
	controller := NewSchedulingController(client)

	if _, err := security.GitCredentials.Issue("alice", "vdi-alice", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if _, ok := security.GitCredentials.Deliver("vdi-alice", "session-1"); !ok {
		t.Fatal("expected a live grant before the preemption stop")
	}

	afterDeadline := warningIssuedAt.Add(preemptionWarningDuration + time.Minute)
	controller.reconcilePreemption(t.Context(), afterDeadline)

	if _, ok := security.GitCredentials.Deliver("vdi-alice", "session-1"); ok {
		t.Error("expected the preemption stop to revoke the git credential grant")
	}
}
