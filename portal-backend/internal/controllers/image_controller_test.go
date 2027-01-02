package controllers

import (
	"context"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/metrics"
)

// imageBuildDurationSampleCount returns how many observations landed in the
// vdi_image_build_duration_seconds histogram for the given result label -
// CollectAndCount alone only reports the number of distinct label
// combinations (always 1 once any observation lands), so this reads the
// histogram's actual sample count to verify the transition guard in
// ReconcileBuildJob (internal/controllers/image_controller.go) really
// observes once, not once per reconcile of an already-terminal job.
func imageBuildDurationSampleCount(t *testing.T, result string) uint64 {
	t.Helper()
	families, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}
	for _, fam := range families {
		if fam.GetName() != "vdi_image_build_duration_seconds" {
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

func newTestFakeClientForBuild(scheme *runtime.Scheme, objects ...runtime.Object) *fake.FakeDynamicClient {
	gvrToListKind := map[schema.GroupVersionResource]string{
		schema.GroupVersionResource{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdicustomimages"}: "VdiCustomImageList",
		schema.GroupVersionResource{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdibuildjobs"}:    "VdiBuildJobList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}:                             "ConfigMapList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}:                                "SecretList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}:                                   "PodList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func newUnstructuredBuildJob(namespace, name, customImageName, user string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiBuildJob",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"customImageName": customImageName,
				"user":            user,
			},
		},
	}
}

func newUnstructuredCustomImage(namespace, name, user, profileName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiCustomImage",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"user":        user,
				"profileName": profileName,
				"baseImage":   "registry.local/vdi/base-debian:latest",
				"aptPackages": []interface{}{"curl", "git"},
				"pipPackages": []interface{}{"numpy"},
				"envVariables": map[string]interface{}{
					"FOO": "BAR",
				},
			},
		},
	}
}

func TestReconcileBuildJob_NotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	client := newTestFakeClientForBuild(scheme)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test")
	if err == nil {
		t.Fatal("Expected error when reconciling a non-existent build job, got nil")
	}
}

func TestReconcileBuildJob_PodCreation(t *testing.T) {
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	client := newTestFakeClientForBuild(scheme, job, ci)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test")
	if err != nil {
		t.Fatalf("ReconcileBuildJob failed: %v", err)
	}

	// Verify ConfigMap was created
	cmName := "dockerfile-build-test"
	cm, err := client.Resource(ConfigMapGVR).Namespace("vdi-brice").Get(ctx, cmName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find ConfigMap: %v", err)
	}

	dockerfile, _, _ := unstructured.NestedString(cm.Object, "data", "Dockerfile")
	if !strings.Contains(dockerfile, "FROM scratch") {
		t.Errorf("Dockerfile missing FROM scratch instruction: %s", dockerfile)
	}
	if !strings.Contains(dockerfile, "COPY disk.img /disk/") {
		t.Errorf("Dockerfile missing containerDisk COPY instruction: %s", dockerfile)
	}

	// Verify Pod was created
	podName := "kaniko-build-test"
	_, err = client.Resource(PodGVR).Namespace("vdi-brice").Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find Kaniko Pod: %v", err)
	}

	// Verify BuildJob status is Running
	updatedJob, err := client.Resource(BuildJobGVR).Namespace("vdi-brice").Get(ctx, "build-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to fetch updated build job: %v", err)
	}

	status, _, _ := unstructured.NestedString(updatedJob.Object, "status", "status")
	if status != "Running" {
		t.Errorf("Expected status Running, got %s", status)
	}
}

func TestReconcileBuildJob_Success(t *testing.T) {
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	// Set annotations first to emulate prior check
	annotations := map[string]string{
		"vdi.corp.internal/built-image": "registry.local/vdi/brice:golang-dev-standard-20260621",
		"vdi.corp.internal/timestamp":   "20260621",
	}
	_ = unstructured.SetNestedStringMap(job.Object, annotations, "metadata", "annotations")

	// Create Pod in Succeeded phase
	podName := "kaniko-build-test"
	pod := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]interface{}{
				"name":      podName,
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"phase": "Succeeded",
			},
		},
	}

	client := newTestFakeClientForBuild(scheme, job, ci, pod)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test")
	if err != nil {
		t.Fatalf("ReconcileBuildJob failed: %v", err)
	}

	// Verify BuildJob status is Completed
	updatedJob, err := client.Resource(BuildJobGVR).Namespace("vdi-brice").Get(ctx, "build-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to fetch updated build job: %v", err)
	}

	status, _, _ := unstructured.NestedString(updatedJob.Object, "status", "status")
	if status != "Completed" {
		t.Errorf("Expected status Completed, got %s", status)
	}

	progress, _, _ := unstructured.NestedInt64(updatedJob.Object, "status", "progress")
	if progress != 100 {
		t.Errorf("Expected progress 100, got %d", progress)
	}

	// Verify CustomImage status is Built
	updatedCI, err := client.Resource(CustomImageGVR).Namespace("vdi-brice").Get(ctx, "custom-img", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to fetch updated custom image: %v", err)
	}

	ciStatus, _, _ := unstructured.NestedString(updatedCI.Object, "status", "status")
	if ciStatus != "Built" {
		t.Errorf("Expected custom image status Built, got %s", ciStatus)
	}
}

func TestReconcileBuildJob_Failed(t *testing.T) {
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	podName := "kaniko-build-test"
	pod := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]interface{}{
				"name":      podName,
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"phase": "Failed",
			},
		},
	}

	client := newTestFakeClientForBuild(scheme, job, ci, pod)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test")
	if err != nil {
		t.Fatalf("ReconcileBuildJob failed: %v", err)
	}

	// Verify BuildJob status is Failed
	updatedJob, err := client.Resource(BuildJobGVR).Namespace("vdi-brice").Get(ctx, "build-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to fetch updated build job: %v", err)
	}

	status, _, _ := unstructured.NestedString(updatedJob.Object, "status", "status")
	if status != "Failed" {
		t.Errorf("Expected status Failed, got %s", status)
	}

	// Verify CustomImage status is Failed
	updatedCI, err := client.Resource(CustomImageGVR).Namespace("vdi-brice").Get(ctx, "custom-img", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to fetch updated custom image: %v", err)
	}

	ciStatus, _, _ := unstructured.NestedString(updatedCI.Object, "status", "status")
	if ciStatus != "Failed" {
		t.Errorf("Expected custom image status Failed, got %s", ciStatus)
	}
}

func TestReconcileBuildJob_ObservesImageBuildDurationOnlyOnTransition(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	podName := "kaniko-build-test"
	pod := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   map[string]interface{}{"name": podName, "namespace": "vdi-brice"},
			"status":     map[string]interface{}{"phase": "Succeeded"},
		},
	}

	client := newTestFakeClientForBuild(scheme, job, ci, pod)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	if err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test"); err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	if err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test"); err != nil {
		t.Fatalf("second reconcile (already terminal) failed: %v", err)
	}

	if count := testutil.CollectAndCount(metrics.ImageBuildDuration); count != 1 {
		t.Errorf("expected 1 series for vdi_image_build_duration_seconds, got %d", count)
	}
	if got := imageBuildDurationSampleCount(t, "Completed"); got != 1 {
		t.Errorf("expected exactly 1 observation for result=Completed after reconciling an already-terminal job twice, got %d", got)
	}
}

func TestReconcileBuildJob_ObservesFailedResult(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	podName := "kaniko-build-test"
	pod := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   map[string]interface{}{"name": podName, "namespace": "vdi-brice"},
			"status":     map[string]interface{}{"phase": "Failed"},
		},
	}

	client := newTestFakeClientForBuild(scheme, job, ci, pod)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	if err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test"); err != nil {
		t.Fatalf("ReconcileBuildJob failed: %v", err)
	}

	if got := imageBuildDurationSampleCount(t, "Failed"); got != 1 {
		t.Errorf("expected exactly 1 observation for result=Failed, got %d", got)
	}
}

func TestReconcileBuildJob_MockSimulation(t *testing.T) {
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	client := newTestFakeClientForBuild(scheme, job, ci)

	ctx := context.Background()

	// First reconciliation -> transitions Pending to Running
	err := reconcileMockBuildJob(ctx, client, job)
	if err != nil {
		t.Fatalf("reconcileMockBuildJob failed: %v", err)
	}

	job, _ = client.Resource(BuildJobGVR).Namespace("vdi-brice").Get(ctx, "build-test", metav1.GetOptions{})
	status, _, _ := unstructured.NestedString(job.Object, "status", "status")
	progress, _, _ := unstructured.NestedInt64(job.Object, "status", "progress")
	if status != "Running" || progress != 10 {
		t.Errorf("Mock start status failed: status=%s, progress=%d", status, progress)
	}

	// Next reconciliations to advance progress to 100%
	for i := 0; i < 5; i++ {
		err = reconcileMockBuildJob(ctx, client, job)
		if err != nil {
			t.Fatalf("reconcileMockBuildJob iteration %d failed: %v", i, err)
		}
		job, _ = client.Resource(BuildJobGVR).Namespace("vdi-brice").Get(ctx, "build-test", metav1.GetOptions{})
	}

	status, _, _ = unstructured.NestedString(job.Object, "status", "status")
	progress, _, _ = unstructured.NestedInt64(job.Object, "status", "progress")
	if status != "Completed" || progress != 100 {
		t.Errorf("Mock completion failed: status=%s, progress=%d", status, progress)
	}

	// Verify CustomImage status
	ci, _ = client.Resource(CustomImageGVR).Namespace("vdi-brice").Get(ctx, "custom-img", metav1.GetOptions{})
	ciStatus, _, _ := unstructured.NestedString(ci.Object, "status", "status")
	if ciStatus != "Built" {
		t.Errorf("Expected custom image status Built, got %s", ciStatus)
	}
}

func TestGenerateContainerDiskDockerfile(t *testing.T) {
	dockerfile := generateContainerDiskDockerfile()
	expected := "FROM scratch\nCOPY disk.img /disk/\n"
	if dockerfile != expected {
		t.Errorf("Expected %q, got %q", expected, dockerfile)
	}
}

func TestGenerateProvisionerScript(t *testing.T) {
	t.Run("base only", func(t *testing.T) {
		script, err := generateProvisionerScript(nil, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(script, "#!/bin/bash\nset -euxo pipefail\n") {
			t.Errorf("Expected script to start with shebang + set -euxo pipefail, got %q", script)
		}
		if strings.Contains(script, "apt-get") || strings.Contains(script, "pip3") {
			t.Errorf("Expected no apt/pip commands with empty recipe, got %q", script)
		}
	})

	t.Run("apt packages", func(t *testing.T) {
		script, err := generateProvisionerScript(nil, []string{"curl", "git"}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(script, "apt-get install -y curl git") {
			t.Errorf("Expected apt-get install -y curl git in script, got %q", script)
		}
	})

	t.Run("pip packages auto-installs python3-pip", func(t *testing.T) {
		script, err := generateProvisionerScript(nil, nil, []string{"numpy"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(script, "apt-get install -y python3-pip") {
			t.Errorf("Expected python3-pip auto-dependency in script, got %q", script)
		}
		if !strings.Contains(script, "pip3 install --no-cache-dir --break-system-packages numpy") {
			t.Errorf("Expected pip3 install command in script, got %q", script)
		}
		if !strings.Contains(script, "export TMPDIR=/var/tmp/pip-tmp") {
			t.Errorf("Expected pip staging directory on the root disk (TMPDIR), got %q", script)
		}
	})

	t.Run("env variables", func(t *testing.T) {
		script, err := generateProvisionerScript(map[string]string{"FOO": "BAR"}, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(script, `FOO="BAR"`) {
			t.Errorf("Expected env variable FOO=\"BAR\" in script, got %q", script)
		}
	})

	t.Run("env value with single quote is safely escaped", func(t *testing.T) {
		script, err := generateProvisionerScript(map[string]string{"FOO": "bar'; rm -rf / #"}, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(script, `'\''`) {
			t.Errorf("Expected escaped single quote in script, got %q", script)
		}
	})

	t.Run("invalid apt package name", func(t *testing.T) {
		_, err := generateProvisionerScript(nil, []string{"curl; rm -rf /"}, nil)
		if err == nil {
			t.Fatal("Expected error for illegal package name, got nil")
		}
	})

	t.Run("invalid env key", func(t *testing.T) {
		_, err := generateProvisionerScript(map[string]string{"FOO=BAR": "baz"}, nil, nil)
		if err == nil {
			t.Fatal("Expected error for illegal env key, got nil")
		}
	})
}

func TestGenerateMetaData(t *testing.T) {
	metaData := generateMetaData("build-abc-123")
	if !strings.Contains(metaData, "instance-id: build-abc-123") {
		t.Errorf("Expected unique instance-id in meta-data, got %q", metaData)
	}

	other := generateMetaData("build-xyz-789")
	if metaData == other {
		t.Error("Expected different instance-id to produce different meta-data")
	}
}

func TestGenerateUserData(t *testing.T) {
	userData := generateUserData("ssh-ed25519 AAAATESTKEY user@build")
	if !strings.Contains(userData, "ssh-ed25519 AAAATESTKEY user@build") {
		t.Errorf("Expected injected SSH public key in user-data, got %q", userData)
	}
	if strings.Contains(userData, "chpasswd") || strings.Contains(userData, "password:") {
		t.Errorf("Expected no static password block in user-data, got %q", userData)
	}
	if !strings.Contains(userData, "ssh_pwauth: false") {
		t.Errorf("Expected password auth disabled in user-data, got %q", userData)
	}
	if !strings.Contains(userData, "growpart:") || !strings.Contains(userData, "resize_rootfs: true") {
		t.Errorf("Expected cloud-init growpart/resize_rootfs in user-data, got %q", userData)
	}
}

func TestGenerateSSHKeyPair(t *testing.T) {
	privateKey, publicKey, err := generateSSHKeyPair()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(privateKey, "PRIVATE KEY") {
		t.Errorf("Expected PEM-encoded private key, got %q", privateKey)
	}
	if !strings.HasPrefix(publicKey, "ssh-ed25519 ") {
		t.Errorf("Expected ssh-ed25519 authorized_keys line, got %q", publicKey)
	}

	otherPrivate, otherPublic, err := generateSSHKeyPair()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if privateKey == otherPrivate || publicKey == otherPublic {
		t.Error("Expected each call to generate a distinct keypair")
	}
}

func TestGeneratePackerTemplate(t *testing.T) {
	t.Run("points at the extracted disk instead of an ISO", func(t *testing.T) {
		tmpl, err := generatePackerTemplate("/workspace/disk.img", "/workspace/packer-output")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(tmpl, `iso_url        = "/workspace/disk.img"`) {
			t.Errorf("Expected iso_url to reference the extracted disk, got %q", tmpl)
		}
		if !strings.Contains(tmpl, "disk_image       = true") {
			t.Errorf("Expected disk_image = true, got %q", tmpl)
		}
		if !strings.Contains(tmpl, `disk_size        = "20480M"`) {
			t.Errorf("Expected the customization disk to be resized to %s, got %q", customDiskSize, tmpl)
		}
		if !strings.Contains(tmpl, `output_directory = "/workspace/packer-output"`) {
			t.Errorf("Expected the given output_directory, got %q", tmpl)
		}
		if !strings.Contains(tmpl, `script          = "/packer-config/provision-customize.sh"`) {
			t.Errorf("Expected the generated provisioner script to be referenced, got %q", tmpl)
		}
	})

	t.Run("empty disk path", func(t *testing.T) {
		_, err := generatePackerTemplate("", "/workspace/packer-output")
		if err == nil {
			t.Fatal("Expected error for empty diskPath, got nil")
		}
	})

	t.Run("accelerator follows isKvmEnabled", func(t *testing.T) {
		t.Setenv("KVM_ENABLED", "true")
		tmpl, err := generatePackerTemplate("/workspace/disk.img", "/workspace/packer-output")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(tmpl, `accelerator      = "kvm"`) {
			t.Errorf("Expected kvm accelerator when KVM_ENABLED=true, got %q", tmpl)
		}

		t.Setenv("KVM_ENABLED", "false")
		tmpl, err = generatePackerTemplate("/workspace/disk.img", "/workspace/packer-output")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(tmpl, `accelerator      = "tcg"`) {
			t.Errorf("Expected tcg accelerator when KVM_ENABLED=false, got %q", tmpl)
		}
	})
}

func TestReconcileBuildJob_PodSpecStructure(t *testing.T) {
	t.Setenv("KVM_ENABLED", "true")
	scheme := runtime.NewScheme()

	job := newUnstructuredBuildJob("vdi-brice", "build-test", "custom-img", "brice")
	ci := newUnstructuredCustomImage("vdi-brice", "custom-img", "brice", "golang-dev-standard")

	client := newTestFakeClientForBuild(scheme, job, ci)
	controller := NewImageController(client, "kaniko-builder")

	ctx := context.Background()
	err := controller.ReconcileBuildJob(ctx, "vdi-brice", "build-test")
	if err != nil {
		t.Fatalf("ReconcileBuildJob failed: %v", err)
	}

	pod, err := client.Resource(PodGVR).Namespace("vdi-brice").Get(ctx, "kaniko-build-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find build Pod: %v", err)
	}

	initContainers, _, _ := unstructured.NestedSlice(pod.Object, "spec", "initContainers")
	wantInitNames := []string{"prepare-tools", "extract-base-disk", "customize-disk"}
	if len(initContainers) != len(wantInitNames) {
		t.Fatalf("Expected %d initContainers, got %d", len(wantInitNames), len(initContainers))
	}
	for i, raw := range initContainers {
		c, ok := raw.(map[string]interface{})
		if !ok {
			t.Fatalf("initContainer %d is not a map", i)
		}
		name, _, _ := unstructured.NestedString(c, "name")
		if name != wantInitNames[i] {
			t.Errorf("Expected initContainer %d to be %q, got %q", i, wantInitNames[i], name)
		}
	}

	extractBaseDisk := initContainers[1].(map[string]interface{})
	baseImage, _, _ := unstructured.NestedString(extractBaseDisk, "image")
	if baseImage != "registry.local/vdi/base-debian:latest" {
		t.Errorf("Expected extract-base-disk to use the CustomImage's baseImage, got %s", baseImage)
	}

	customizeDisk := initContainers[2].(map[string]interface{})
	customizeImage, _, _ := unstructured.NestedString(customizeDisk, "image")
	if !strings.Contains(customizeImage, "packer-customizer") {
		t.Errorf("Expected customize-disk to use the packer-customizer tool image, got %s", customizeImage)
	}
	customizeCommand, _, _ := unstructured.NestedStringSlice(customizeDisk, "command")
	joinedCommand := strings.Join(customizeCommand, " ")
	if !strings.Contains(joinedCommand, "packer build -force /packer-config/customize.pkr.hcl") {
		t.Errorf("Expected customize-disk to run packer build against the generated template, got %v", customizeCommand)
	}
	if !strings.Contains(joinedCommand, "cp /workspace/packer-output/disk.img /workspace/disk.img") {
		t.Errorf("Expected customize-disk to copy the Packer output back over the extracted disk, got %v", customizeCommand)
	}

	containers, _, _ := unstructured.NestedSlice(pod.Object, "spec", "containers")
	if len(containers) != 1 {
		t.Fatalf("Expected exactly 1 regular container, got %d", len(containers))
	}
	kanikoContainer := containers[0].(map[string]interface{})
	kanikoName, _, _ := unstructured.NestedString(kanikoContainer, "name")
	if kanikoName != "kaniko-executor" {
		t.Errorf("Expected regular container to be kaniko-executor, got %s", kanikoName)
	}

	volumes, _, _ := unstructured.NestedSlice(pod.Object, "spec", "volumes")
	var foundKvm, foundDockerfileSrc, foundPackerConfig bool
	for _, raw := range volumes {
		v, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		name, _, _ := unstructured.NestedString(v, "name")
		switch name {
		case "kvm":
			foundKvm = true
			path, _, _ := unstructured.NestedString(v, "hostPath", "path")
			hostPathType, _, _ := unstructured.NestedString(v, "hostPath", "type")
			if path != "/dev/kvm" || hostPathType != "CharDevice" {
				t.Errorf("Expected kvm hostPath /dev/kvm (CharDevice), got path=%s type=%s", path, hostPathType)
			}
		case "dockerfile-src":
			foundDockerfileSrc = true
			cmName, _, _ := unstructured.NestedString(v, "configMap", "name")
			if cmName != "dockerfile-build-test" {
				t.Errorf("Expected dockerfile-src ConfigMap dockerfile-build-test, got %s", cmName)
			}
		case "packer-config":
			foundPackerConfig = true
			secretName, _, _ := unstructured.NestedString(v, "secret", "secretName")
			if secretName != "packer-config-build-test" {
				t.Errorf("Expected packer-config Secret packer-config-build-test, got %s", secretName)
			}
		}
	}
	if !foundKvm {
		t.Error("Expected a kvm hostPath volume for KVM-accelerated Packer build")
	}
	if !foundDockerfileSrc {
		t.Error("Expected a dockerfile-src ConfigMap volume")
	}
	if !foundPackerConfig {
		t.Error("Expected a packer-config Secret volume")
	}

	// Verify the packer-config Secret was created with the generated template,
	// cloud-init files, provisioner script and per-build SSH private key.
	secret, err := client.Resource(SecretGVR).Namespace("vdi-brice").Get(ctx, "packer-config-build-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find packer-config Secret: %v", err)
	}
	for _, key := range []string{"customize.pkr.hcl", "meta-data", "user-data", "provision-customize.sh", "id_ed25519"} {
		value, found, _ := unstructured.NestedString(secret.Object, "stringData", key)
		if !found || value == "" {
			t.Errorf("Expected non-empty packer-config Secret key %q", key)
		}
	}

	// Task 6.4 / AC 3: service account token scoping is unchanged.
	serviceAccountName, _, _ := unstructured.NestedString(pod.Object, "spec", "serviceAccountName")
	if serviceAccountName != "kaniko-builder" {
		t.Errorf("Expected Pod to run under the configured KanikoServiceAccount, got %s", serviceAccountName)
	}
}

func TestFailedBuildStage(t *testing.T) {
	t.Run("reports the failed init container", func(t *testing.T) {
		pod := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"status": map[string]interface{}{
					"initContainerStatuses": []interface{}{
						map[string]interface{}{
							"name": "prepare-tools",
							"state": map[string]interface{}{
								"terminated": map[string]interface{}{"exitCode": int64(0)},
							},
						},
						map[string]interface{}{
							"name": "customize-disk",
							"state": map[string]interface{}{
								"terminated": map[string]interface{}{"exitCode": int64(1)},
							},
						},
					},
				},
			},
		}
		if stage := failedBuildStage(pod); stage != "customize-disk" {
			t.Errorf("Expected customize-disk, got %s", stage)
		}
	})

	t.Run("defaults to kaniko-executor when no init container failed", func(t *testing.T) {
		pod := &unstructured.Unstructured{Object: map[string]interface{}{}}
		if stage := failedBuildStage(pod); stage != "kaniko-executor" {
			t.Errorf("Expected kaniko-executor, got %s", stage)
		}
	})
}
