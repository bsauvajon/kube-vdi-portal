package controllers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/pkg/gvr"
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
		BatchJobGVR:        "VdiBatchJobList",
		CustomImageGVR:     "VdiCustomImageList",
		ProfileGVR:         "VdiProfileList",
		WorkloadClusterGVR: "VdiWorkloadClusterList",
		gvr.Vmi:            "VirtualMachineInstanceList",
		{Group: "", Version: "v1", Resource: "secrets"}: "SecretList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func newTestBatchController(client dynamic.Interface, t *testing.T) *BatchController {
	return &BatchController{DynamicClient: client, NfsMountPath: t.TempDir(), NfsServerAddr: "10.0.0.10"}
}

func newUnstructuredVmi(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"status": map[string]interface{}{},
		},
	}
}

func withPhase(vmi *unstructured.Unstructured, phase string) *unstructured.Unstructured {
	_ = unstructured.SetNestedField(vmi.Object, phase, "status", "phase")
	return vmi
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

func newUnstructuredProfile(name, image string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": name,
			},
			"spec": map[string]interface{}{
				"image": image,
			},
		},
	}
}

func newUnstructuredBuiltCustomImage(namespace, name, builtImage, status string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiCustomImage",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"status": map[string]interface{}{
				"builtImage": builtImage,
				"status":     status,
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
				"username":        user,
				"displayName":     name,
				"customImageName": "",
				"profileName":     "default",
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

func batchCloudInitUserData(t *testing.T, client dynamic.Interface, namespace, jobName string) string {
	t.Helper()
	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	secret, err := client.Resource(secretGVR).Namespace(namespace).Get(context.Background(), jobName+"-cloudinit", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected cloud-init secret %s-cloudinit to exist: %v", jobName, err)
	}
	sd, _, _ := unstructured.NestedMap(secret.Object, "stringData")
	userData, _ := sd["userdata"].(string)
	return userData
}

func TestReconcileBatchJob_NotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	client := newBatchTestFakeClient(scheme)
	ctrl := newTestBatchController(client, t)

	err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "nonexistent-job")
	if err == nil {
		t.Fatal("Expected error for non-existent VdiBatchJob, got nil")
	}
}

func TestReconcileBatchJob_CreatesHeadlessVMI(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected VMI to be created, got error: %v", err)
	}
	if vmi.GetAPIVersion() != "kubevirt.io/v1" {
		t.Errorf("Expected apiVersion kubevirt.io/v1, got %s", vmi.GetAPIVersion())
	}

	owners := vmi.GetOwnerReferences()
	if len(owners) != 1 {
		t.Fatalf("Expected exactly one ownerReference, got %d", len(owners))
	}
	if owners[0].Kind != "VdiBatchJob" || owners[0].Controller == nil || !*owners[0].Controller ||
		owners[0].BlockOwnerDeletion == nil || !*owners[0].BlockOwnerDeletion {
		t.Errorf("Expected ownerReference to VdiBatchJob with controller:true/blockOwnerDeletion:true, got %+v", owners[0])
	}

	priorityClass, _, _ := unstructured.NestedString(vmi.Object, "spec", "priorityClassName")
	if priorityClass == "" {
		t.Error("Expected non-empty spec.priorityClassName")
	}

	cores, _, _ := unstructured.NestedInt64(vmi.Object, "spec", "domain", "cpu", "cores")
	if cores != 4 {
		t.Errorf("Expected spec.domain.cpu.cores == 4, got %d", cores)
	}

	volumes, _, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	if len(volumes) != 2 {
		t.Fatalf("Expected 2 volumes, got %d", len(volumes))
	}
	containerDiskImage, _, _ := unstructured.NestedString(volumes[0].(map[string]interface{}), "containerDisk", "image")
	if containerDiskImage != "kasmweb/ubuntu-sharing-desktop:1.14.0" {
		t.Errorf("Expected containerDisk.image to be the profile image, got %q", containerDiskImage)
	}
	cloudInitSecretName, _, _ := unstructured.NestedString(volumes[1].(map[string]interface{}), "cloudInitNoCloud", "secretRef", "name")
	if cloudInitSecretName != "train-job-cloudinit" {
		t.Errorf("Expected cloudinit secretRef name 'train-job-cloudinit', got %q", cloudInitSecretName)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}
	status, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if status != "Pending" {
		t.Errorf("Expected status 'Pending', got %q", status)
	}
	startTime, _, _ := unstructured.NestedString(updated.Object, "status", "startTime")
	if startTime == "" {
		t.Error("Expected status.startTime to be set")
	}
}

// TestReconcileBatchJob_IncBatchJobStartsOnce guards the batch-side
// denominator of the environment-parity ratio (D4): vdi_batch_job_starts_total
// is incremented exactly once, on the transition that actually creates the
// headless VMI - never on the status-sync ticks that follow, and never when
// the create is not reached (unresolvable image, already-completed job).
func TestReconcileBatchJob_IncBatchJobStartsOnce(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)
	ctx := context.Background()

	if err := ctrl.ReconcileBatchJob(ctx, "vdi-brice", "train-job"); err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.BatchJobStartsTotal); got != 1 {
		t.Fatalf("expected vdi_batch_job_starts_total = 1 after VMI creation, got %v", got)
	}

	// The VMI now exists: subsequent ticks only sync status, the denom
	// must not grow on every reconcile.
	if err := ctrl.ReconcileBatchJob(ctx, "vdi-brice", "train-job"); err != nil {
		t.Fatalf("second reconcile failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.BatchJobStartsTotal); got != 1 {
		t.Errorf("expected vdi_batch_job_starts_total to stay at 1 after a subsequent tick, got %v", got)
	}
}

func TestReconcileBatchJob_CreatesNoK8sJob(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	k8sJobGVR := schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
	_, err := client.Resource(k8sJobGVR).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected no batch/v1 Job to exist (AD-1), got err=%v", err)
	}
}

func TestReconcileBatchJob_UsesBuiltImage(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "custom-img", "spec", "customImageName")
	customImage := newUnstructuredBuiltCustomImage("vdi-brice", "custom-img", "registry.local/custom:v1", "Built")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, customImage, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected VMI to be created: %v", err)
	}
	volumes, _, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	containerDiskImage, _, _ := unstructured.NestedString(volumes[0].(map[string]interface{}), "containerDisk", "image")
	if containerDiskImage != "registry.local/custom:v1" {
		t.Errorf("Expected the built custom image, got %q", containerDiskImage)
	}
}

func TestReconcileBatchJob_FallsBackToProfileImage(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	profile := newUnstructuredProfile("default", "registry.local/base:v2")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected VMI to be created: %v", err)
	}
	volumes, _, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	containerDiskImage, _, _ := unstructured.NestedString(volumes[0].(map[string]interface{}), "containerDisk", "image")
	if containerDiskImage != "registry.local/base:v2" {
		t.Errorf("Expected the profile base image, got %q", containerDiskImage)
	}
	if strings.Contains(containerDiskImage, "kasmweb/") {
		t.Errorf("D2: no hardcoded kasmweb/ fallback expected, got %q", containerDiskImage)
	}
}

func TestReconcileBatchJob_FailsWithoutResolvableImage(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "does-not-exist", "spec", "profileName")
	client := newBatchTestFakeClient(scheme, batchJob) // no VdiProfile registered at all
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob should not return an error on unresolvable image, got: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob: %v", err)
	}
	status, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if status != "Failed" {
		t.Errorf("Expected status 'Failed', got %q", status)
	}
	logSummary, _, _ := unstructured.NestedString(updated.Object, "status", "logSummary")
	if logSummary == "" {
		t.Error("Expected a non-empty logSummary")
	}

	_, err = client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected no VMI to be created, got err=%v", err)
	}
}

func TestReconcileBatchJob_CloudInitIsHeadless(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	userData := batchCloudInitUserData(t, client, "vdi-brice", "train-job")

	for _, want := range []string{
		`VDI_BATCH_MODE="true"`,
		"VDI_BATCH_LOG_PATH",
		"AGENT_SECRET=",
		"python train.py",
		"jobs/train-job",
		"nfs4",
	} {
		if !strings.Contains(userData, want) {
			t.Errorf("expected cloud-init userData to contain %q, got:\n%s", want, userData)
		}
	}
	for _, unwanted := range []string{"VDI_VNC_TOKEN", "XAUTHORITY"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("did not expect desktop-only marker %q in headless userData", unwanted)
		}
	}
}

func TestReconcileBatchJob_CommandIsNotShellInterpolated(t *testing.T) {
	scheme := runtime.NewScheme()
	command := "echo 'a'; rm -rf /"
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", command)
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	userData := batchCloudInitUserData(t, client, "vdi-brice", "train-job")

	if !strings.Contains(userData, command) {
		t.Errorf("Expected command to appear verbatim in userData, got:\n%s", userData)
	}
	for _, unwanted := range []string{"sh -c", "bash -c"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("D5: command must not be shell-interpolated via %q, got:\n%s", unwanted, userData)
		}
	}
}

func TestReconcileBatchJob_PosixIdsFromSpec(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, int64(1001), "spec", "posixUid")
	_ = unstructured.SetNestedField(batchJob.Object, int64(1001), "spec", "posixGid")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	userData := batchCloudInitUserData(t, client, "vdi-brice", "train-job")

	// Chantier 1: the account carries the spec's uid, its primary group is
	// created with the spec's gid in bootcmd (cloud-init's users/groups
	// modules cannot pin a gid), and the unit runs the entrypoint as the
	// login name (runuser -u <username>).
	if !strings.Contains(userData, "uid: 1001") || !strings.Contains(userData, "groupadd --gid 1001 brice") {
		t.Errorf("Expected the guest account to carry the spec's uid/gid (1001), got:\n%s", userData)
	}
	if !strings.Contains(userData, "runuser -u brice") || !strings.Contains(userData, "ExecStartPost=/bin/systemctl poweroff") {
		t.Errorf("Expected the job's systemd unit to run via runuser -u brice with ExecStartPost poweroff, got:\n%s", userData)
	}
	if strings.Contains(userData, "\nUser=1001") || strings.Contains(userData, "\nGroup=1001") {
		t.Errorf("Did not expect User=/Group= at service level (should be via runuser), got:\n%s", userData)
	}
}

func TestReconcileBatchJob_ReservedIdentityRejected(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "vdi-selkies", "spec", "username")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	// The VMI must never be created; the job moves to Failed with an explicit summary.
	_, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected no VMI for a reserved username, got err=%v", err)
	}
	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}
	status, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if status != "Failed" {
		t.Errorf("Expected status 'Failed' for reserved username, got %q", status)
	}
	logSummary, _, _ := unstructured.NestedString(updated.Object, "status", "logSummary")
	if !strings.Contains(logSummary, "Identité invalide") {
		t.Errorf("Expected an explicit identity logSummary, got %q", logSummary)
	}
}

func TestReconcileBatchJob_SkipsCompleted(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "done-job", "brice", "echo done")
	_ = unstructured.SetNestedField(batchJob.Object, "Completed", "status", "status")
	client := newBatchTestFakeClient(scheme, batchJob)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "done-job"); err != nil {
		t.Fatalf("Expected no-op for Completed job, got error: %v", err)
	}

	_, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "done-job", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Error("VMI should NOT have been created for a Completed VdiBatchJob")
	}
}

func TestReconcileBatchJob_SyncsRunningToCompleted(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "running-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "running-job"), "Succeeded")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "running-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "running-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	newStatus, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if newStatus != "Completed" {
		t.Errorf("Expected VdiBatchJob status 'Completed' after VMI Succeeded, got '%s'", newStatus)
	}
}

func TestReconcileBatchJob_SyncsPhaseFailed(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "failing-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "failing-job"), "Failed")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "failing-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "failing-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	newStatus, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if newStatus != "Failed" {
		t.Errorf("Expected VdiBatchJob status 'Failed' after VMI Failed phase, got '%s'", newStatus)
	}
}

func TestBatchStatusFromVMI_UnknownPhaseIsNonTerminal(t *testing.T) {
	vmi := withPhase(newUnstructuredVmi("vdi-brice", "flaky-job"), "Unknown")
	status := batchStatusFromVMI(vmi, nil)
	if status == "Failed" || status == "Completed" {
		t.Fatalf("expected phase Unknown to map to a non-terminal status, got %q", status)
	}
}

// TestReconcileBatchJob_UnknownPhaseDoesNotTripAntiDoubleExecutionGuard
// pins the fix for the reviewed bug: KubeVirt's "Unknown" phase is transient
// (a node losing contact with virt-handler, a migration in flight) and must
// not be treated as a verdict on the job. Mapping it to "Failed" would set
// completionTime and permanently trip reconcileBatchJobAt's
// anti-double-execution guard (status.startTime set + VMI gone => never
// recreate) even though the VMI is still very much alive and could return to
// "Running" on the next tick.
func TestReconcileBatchJob_UnknownPhaseDoesNotTripAntiDoubleExecutionGuard(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "flaky-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "flaky-job"), "Unknown")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "flaky-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "flaky-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	newStatus, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if newStatus == "Failed" || newStatus == "Completed" {
		t.Errorf("Expected a transient VMI phase 'Unknown' to leave the job non-terminal, got status '%s'", newStatus)
	}
	if _, found, _ := unstructured.NestedString(updated.Object, "status", "completionTime"); found {
		t.Errorf("Expected status.completionTime to remain unset while phase is 'Unknown'")
	}

	// A subsequent tick where the VMI has recovered to "Running" must still
	// be able to proceed normally - this would be impossible if the first
	// tick had already marked the job terminal.
	live, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "flaky-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to fetch VMI: %v", err)
	}
	_ = unstructured.SetNestedField(live.Object, "Running", "status", "phase")
	if _, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Update(context.Background(), live, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("failed to update VMI phase: %v", err)
	}

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "flaky-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed on recovery tick: %v", err)
	}
	recovered, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "flaky-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after recovery reconcile: %v", err)
	}
	recoveredStatus, _, _ := unstructured.NestedString(recovered.Object, "status", "status")
	if recoveredStatus != "Running" {
		t.Errorf("Expected status 'Running' once the VMI recovered, got '%s'", recoveredStatus)
	}
}

func TestReconcileBatchJob_ExitCodeSentinelOverridesSucceeded(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "train-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "train-job"), "Succeeded")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

	sentinelDir := filepath.Join(ctrl.NfsMountPath, "users", "brice", "jobs", "train-job")
	if err := os.MkdirAll(sentinelDir, 0750); err != nil {
		t.Fatalf("failed to create sentinel dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sentinelDir, ".kube-vdi-exit-code"), []byte("3"), 0644); err != nil {
		t.Fatalf("failed to write sentinel: %v", err)
	}

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "train-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}
	newStatus, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if newStatus != "Failed" {
		t.Errorf("Expected VdiBatchJob status 'Failed' due to nonzero exit code, got '%s'", newStatus)
	}
	exitCode, found, _ := unstructured.NestedInt64(updated.Object, "status", "exitCode")
	if !found || exitCode != 3 {
		t.Errorf("Expected status.exitCode == 3, got found=%v value=%v", found, exitCode)
	}
}

func TestReconcileBatchJob_WritesStatusIPWhenVmiPresent(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "vmi-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")

	vmi := withPhase(newUnstructuredVmiWithIP("vdi-brice", "vmi-job", "10.42.0.7"), "Running")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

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

func TestReconcileBatchJob_RemovesStatusIPWhenVmiHasNoIP(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "job-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")
	_ = unstructured.SetNestedField(batchJob.Object, "10.42.0.9", "status", "ip") // stale IP from a prior VMI

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "job-job"), "Scheduled") // no interfaces yet
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "job-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "job-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}

	if _, found, _ := unstructured.NestedString(updated.Object, "status", "ip"); found {
		t.Error("Expected status.ip to be removed when the VMI has no interfaces")
	}
}

func TestReconcileBatchJob_DoesNotRecreateDisappearedVMI(t *testing.T) {
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "vanished-job", "brice", "python train.py")
	_ = unstructured.SetNestedField(batchJob.Object, "Pending", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")
	profile := newUnstructuredProfile("default", "kasmweb/ubuntu-sharing-desktop:1.14.0")

	// No VMI object registered - it "disappeared" after startTime was set.
	client := newBatchTestFakeClient(scheme, batchJob, profile)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.ReconcileBatchJob(context.Background(), "vdi-brice", "vanished-job"); err != nil {
		t.Fatalf("ReconcileBatchJob failed: %v", err)
	}

	updated, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(context.Background(), "vanished-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get VdiBatchJob after reconcile: %v", err)
	}
	status, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if status != "Failed" {
		t.Errorf("Expected status 'Failed' for a job whose VMI disappeared, got %q", status)
	}

	_, err = client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "vanished-job", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Error("Expected no VMI to have been (re-)created (anti-double-execution)")
	}
}

func TestReconcileBatchJob_KeepsVMIBeforeTTL(t *testing.T) {
	scheme := runtime.NewScheme()
	completion := time.Now().Add(-2 * time.Hour)
	batchJob := newUnstructuredBatchJob("vdi-brice", "old-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Completed", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, completion.Format(time.RFC3339), "status", "completionTime")

	vmi := newUnstructuredVmi("vdi-brice", "old-job")
	client := newBatchTestFakeClient(scheme, batchJob, vmi)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.reconcileBatchJobAt(context.Background(), "vdi-brice", "old-job", completion.Add(59*time.Minute)); err != nil {
		t.Fatalf("reconcileBatchJobAt failed: %v", err)
	}

	if _, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "old-job", metav1.GetOptions{}); err != nil {
		t.Errorf("Expected the VMI to still exist before the TTL elapses, got err=%v", err)
	}
}

func TestReconcileBatchJob_DeletesVMIAfterTTL(t *testing.T) {
	scheme := runtime.NewScheme()
	completion := time.Now().Add(-2 * time.Hour)
	batchJob := newUnstructuredBatchJob("vdi-brice", "old-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Completed", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, completion.Format(time.RFC3339), "status", "completionTime")

	vmi := newUnstructuredVmi("vdi-brice", "old-job")
	client := newBatchTestFakeClient(scheme, batchJob, vmi)
	ctrl := newTestBatchController(client, t)

	if err := ctrl.reconcileBatchJobAt(context.Background(), "vdi-brice", "old-job", completion.Add(61*time.Minute)); err != nil {
		t.Fatalf("reconcileBatchJobAt failed: %v", err)
	}

	_, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(context.Background(), "old-job", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected the VMI to be deleted after the TTL elapses, got err=%v", err)
	}
}

func TestReconcileBatchJob_ObservesDurationOnCompletion(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()
	batchJob := newUnstructuredBatchJob("vdi-brice", "completed-job", "brice", "echo hi")
	_ = unstructured.SetNestedField(batchJob.Object, "Running", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, time.Now().Add(-10*time.Second).Format(time.RFC3339), "status", "startTime")

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "completed-job"), "Succeeded")
	profile := newUnstructuredProfile("default", "registry.local/base:v2")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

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

	vmi := withPhase(newUnstructuredVmi("vdi-brice", "malformed-job"), "Succeeded")
	profile := newUnstructuredProfile("default", "registry.local/base:v2")

	client := newBatchTestFakeClient(scheme, batchJob, vmi, profile)
	ctrl := newTestBatchController(client, t)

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
	// The VdiBatchJob spec fixes profileName="default" (see
	// newUnstructuredBatchJob); the referenced VdiCustomImage exists but
	// has no Built status, so resolveBatchImage falls back to the default
	// VdiProfile - a parity gap.
	customImage := newUnstructuredCustomImage("vdi-brice", "missing-custom-image", "brice", "default")
	profile := newUnstructuredProfile("default", "registry.local/base:v2")
	client := newBatchTestFakeClient(scheme, batchJob, customImage, profile)
	ctrl := newTestBatchController(client, t)
	ctx := context.Background()

	// customImageName is set but no builtImage is resolved (the VdiCustomImage
	// never reached Built), so resolveBatchImage falls back to a VdiProfile -
	// a parity gap, observed at VMI creation.
	if err := ctrl.ReconcileBatchJob(ctx, "vdi-brice", "fallback-job"); err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.EnvParityMismatchTotal.WithLabelValues("batch_base_image_fallback")); got != 1 {
		t.Fatalf("expected parity mismatch counter=1 after VMI creation, got %v", got)
	}

	// Subsequent ticks only sync status off the already-created VMI - the
	// fallback must not be recounted on every reconcile.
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
