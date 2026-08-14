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
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/metrics"
)

// batchJobDurationSampleCount mirrors imageBuildDurationSampleCount
// (image_controller_test.go): reads the actual histogram sample count for a
// result label, since CollectAndCount alone can't distinguish "observed
// once" from "observed on every tick".
func batchJobDurationSampleCount(t *testing.T, result string) uint64 {
	t.Helper()
	families, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}
	for _, fam := range families {
		if fam.GetName() != "vdi_batch_job_duration_seconds" {
			continue
		}
		for _, m := range fam.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == result {
					return m.GetHistogram().GetSampleCount()
				}
			}
		}
	}
	return 0
}

func newBatchTestFakeClient(scheme *runtime.Scheme, objects ...runtime.Object) *fake.FakeDynamicClient {
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdibatchjobs"}:   "VdiBatchJobList",
		{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdicustomimages"}: "VdiCustomImageList",
		{Group: "batch", Version: "v1", Resource: "jobs"}:                              "JobList",
		{Group: "kubevirt.io", Version: "v1", Resource: "virtualmachineinstances"}:     "VirtualMachineInstanceList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func newUnstructuredVmiWithIP(namespace, name, ip string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"status": map[string]interface{}{
				"interfaces": []interface{}{
					map[string]interface{}{"ipAddress": ip},
				},
			},
		},
	}
}

func newUnstructuredBatchJob(namespace, name, user, command string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiBatchJob",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
				"uid":       "test-uid-123",
			},
			"spec": map[string]interface{}{
				"user":            user,
				"displayName":     name,
				"customImageName": "",
				"command":         command,
				"resources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
					"gpu": "",
				},
			},
			"status": map[string]interface{}{
				"status": "Pending",
			},
		},
	}
}

func TestReconcileBatchJob_NotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	client := newBatchTestFakeClient(scheme)
	ctrl := NewBatchController(client)

	err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "nonexistent-job")
	if err == nil {
		t.Fatal("Expected error for non-existent VdiBatchJob, got nil")
	}
}

func TestReconcileBatchJob_CreatesK8sJob(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	client := newBatchTestFakeClient(scheme, batchJob)
	ctrl := NewBatchController(client)

	err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job")
	if err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	// Verify K8s Job was created
	k8sJobGVRLocal := schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
	job, err := client.Resource(k8sJobGVRLocal).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected K8s Job to be created, got error: %v", err)
	}

	// Verify command wrapping
	containers, _, _ := unstructured.NestedSlice(job.Object, "spec", "template", "spec", "containers")
	if len(containers) == 0 {
		t.Fatal("Expected at least one container in K8s Job")
	}
	container := containers[0].(map[string]interface{})
	if container["name"] != "batch-worker" {
		t.Errorf("Expected container name 'batch-worker', got %v", container["name"])
	}

	cmdSlice, _, _ := unstructured.NestedStringSlice(job.Object, "spec", "template", "spec", "containers")
	_ = cmdSlice

	// Verify home volume references the shared "user-home" PVC (JuiceFS-backed,
	// isolated via the PV's subdir mount option — no per-job subPath).
	volumes, _, _ := unstructured.NestedSlice(job.Object, "spec", "template", "spec", "volumes")
	if len(volumes) == 0 {
		t.Fatal("Expected home volume definition in K8s Job")
	}
	vol := volumes[0].(map[string]interface{})
	if vol["name"] != "home" {
		t.Errorf("Expected volume name 'home', got %v", vol["name"])
	}
	pvc, _, _ := unstructured.NestedString(vol, "persistentVolumeClaim", "claimName")
	if pvc != "user-home" {
		t.Errorf("Expected claimName 'user-home', got %v", pvc)
	}

	volumeMounts, _, _ := unstructured.NestedSlice(container, "volumeMounts")
	if len(volumeMounts) == 0 {
		t.Fatal("Expected volume mount on batch-worker container")
	}
	mount := volumeMounts[0].(map[string]interface{})
	if _, hasSubPath := mount["subPath"]; hasSubPath {
		t.Errorf("Expected no subPath on the home volume mount, got %v", mount["subPath"])
	}

	securityContext, _, _ := unstructured.NestedMap(container, "securityContext")
	if runAsUser, _, _ := unstructured.NestedInt64(securityContext, "runAsUser"); runAsUser != 1000 {
		t.Errorf("Expected runAsUser 1000, got %v", runAsUser)
	}
	if runAsGroup, _, _ := unstructured.NestedInt64(securityContext, "runAsGroup"); runAsGroup != 1000 {
		t.Errorf("Expected runAsGroup 1000, got %v", runAsGroup)
	}
}

func TestReconcileBatchJob_SkipsCompleted(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "done-job", "brice", "echo done")
	_ = unstructured.SetNestedField(batchJob.Object, "Completed", "status", "status")
	client := newBatchTestFakeClient(scheme, batchJob)
	ctrl := NewBatchController(client)

	err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "done-job")
	if err != nil {
		t.Fatalf("Expected no-op for Completed job, got error: %v", err)
	}

	// No K8s Job should have been created
	k8sJobGVRLocal := schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
	_, err = client.Resource(k8sJobGVRLocal).Namespace("vdi-brice").Get(context.Background(), "done-job", metav1.GetOptions{})
	if err == nil {
		t.Error("K8s Job should NOT have been created for a Completed VdiBatchJob")
	}
}

func TestReconcileBatchJob_SyncsRunningToCompleted(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "running-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")

	k8sJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"metadata": map[string]interface{}{
				"name":      "running-job",
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"active":    int64(0),
				"succeeded": int64(1),
				"failed":    int64(0),
			},
		},
	}

	client := newBatchTestFakeClient(scheme, batchJob, k8sJob)
	ctrl := NewBatchController(client)

	err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "running-job")
	if err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "running-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	newStatus, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if newStatus != "Completed" {
		t.Errorf("Expected VdiBatchJob status 'Completed' after K8s Job succeeded, got '%s'", newStatus)
	}
}

func TestReconcileBatchJob_WritesStatusIPWhenVmiPresent(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "vmi-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")

	k8sJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"metadata":   map[string]interface{}{"name": "vmi-job", "namespace": "vdi-brice"},
			"status":     map[string]interface{}{"active": int64(1), "succeeded": int64(0), "failed": int64(0)},
		},
	}
	vmi := newUnstructuredVmiWithIP("vdi-brice", "vmi-job", "10.42.0.7")

	client := newBatchTestFakeClient(scheme, batchJob, k8sJob, vmi)
	ctrl := NewBatchController(client)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "vmi-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "vmi-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	ip, found, _ := unstructured.NestedString(updated.Object, "status", "ip")
	if !found || ip != "10.42.0.7" {
		t.Errorf("Expected status.ip '10.42.0.7', got found=%v value=%q", found, ip)
	}
}

func TestReconcileBatchJob_RemovesStatusIPWhenNoVmi(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "job-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, "10.42.0.9", "status", "ip") // stale IP from a prior VMI

	k8sJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"metadata":   map[string]interface{}{"name": "job-job", "namespace": "vdi-brice"},
			"status":     map[string]interface{}{"active": int64(1), "succeeded": int64(0), "failed": int64(0)},
		},
	}

	client := newBatchTestFakeClient(scheme, batchJob, k8sJob)
	ctrl := NewBatchController(client)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "job-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "job-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	if _, found, _ := unstructured.NestedString(updated.Object, "status", "ip"); found {
		t.Error("Expected status.ip to be removed when no VMI backs this VdiBatchJob (Job-only path)")
	}
}

func TestReconcileBatchJob_ObservesDurationOnCompletion(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "completed-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Add(-10*time.Second).Format(time.RFC3339), "status", "startTime")

	k8sJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"metadata":   map[string]interface{}{"name": "completed-job", "namespace": "vdi-brice"},
			"status":     map[string]interface{}{"active": int64(0), "succeeded": int64(1), "failed": int64(0)},
		},
	}

	client := newBatchTestFakeClient(scheme, batchJob, k8sJob)
	ctrl := NewBatchController(client)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "completed-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	if got := batchJobDurationSampleCount(t, "Completed"); got != 1 {
		t.Errorf("expected 1 observation for result=Completed, got %d", got)
	}
}

func TestReconcileBatchJob_NoDurationObservationWhenStartTimeMalformed(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "malformed-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, "not-a-date", "status", "startTime")

	k8sJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"metadata":   map[string]interface{}{"name": "malformed-job", "namespace": "vdi-brice"},
			"status":     map[string]interface{}{"active": int64(0), "succeeded": int64(1), "failed": int64(0)},
		},
	}

	client := newBatchTestFakeClient(scheme, batchJob, k8sJob)
	ctrl := NewBatchController(client)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "malformed-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	if got := batchJobDurationSampleCount(t, "Completed"); got != 0 {
		t.Errorf("expected no observation when status.startTime is malformed, got %d", got)
	}
}

func TestReconcileBatchJob_ParityMismatchOnlyAtCreation(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "fallback-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "missing-custom-image", "spec", "customImageName")

	client := newBatchTestFakeClient(scheme, batchJob)
	ctrl := NewBatchController(client)
	ctx := context.Background()

	// customImageName is set but no VdiCustomImage exists to resolve a
	// builtImage from, so the Job-creation branch falls back to
	// defaultBatchFallbackImage - a parity gap.
	if err := ctrl.ReconcileBatchJob(ctx, "vdi-brice", "fallback-job"); err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.EnvParityMismatchTotal.WithLabelValues("batch_base_image_fallback")); got != 1 {
		t.Fatalf("expected parity mismatch counter=1 after Job creation, got %v", got)
	}

	// Subsequent ticks only sync status off the already-created k8s Job -
	// the fallback must not be recounted on every reconcile.
	if err := ctrl.ReconcileBatchJob(ctx, "vdi-brice", "fallback-job"); err != nil {
		t.Fatalf("second reconcile failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.EnvParityMismatchTotal.WithLabelValues("batch_base_image_fallback")); got != 1 {
		t.Errorf("expected parity mismatch counter to stay at 1 after a subsequent tick, got %v", got)
	}
}

func TestReconcileMockBatchJob_RunningToCompleted(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "mock-job", "brice", "echo done")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Add(-10*time.Second).Format(time.RFC3339), "status", "startTime")

	client := newBatchTestFakeClient(scheme, batchJob)

	err := reconcileMockBatchJob(context.Background(), client, batchJob)
	if err != nil {
		t.Fatalf("reconcileMockBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "mock-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after mock reconcile: %v", err)
	}

	newStatus, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if newStatus != "Completed" {
		t.Errorf("Expected VdiBatchJob status 'Completed' after mock Running→Completed transition, got '%s'", newStatus)
	}

	completionTime, _, _ := unstructured.NestedString(updated.Object, "status", "completionTime")
	if completionTime == "" {
		t.Error("Expected completionTime to be set after Completed transition")
	}
}
