package controllers

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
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
	sigyaml "sigs.k8s.io/yaml"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

func TestReconcileSession_NotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	client := newTestFakeClient(scheme)

	controller := NewSessionController(client, "/tmp/nfs", "192.168.122.24")

	ctx := context.Background()
	err := controller.ReconcileSession(ctx, "vdi-brice", "session-test")

	if err == nil {
		t.Fatal("Expected error when reconciling a non-existent session, got nil")
	}
}

func TestReconcileSession_InitHomeDir(t *testing.T) {
	scheme := runtime.NewScheme()

	// Create a test session resource
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}
	client := newTestFakeClient(scheme, sess, profile)

	// Create temp directories for NFS mount and skeleton templates
	nfsDir := t.TempDir()
	skelDir := t.TempDir()

	// Write a mock skeleton file
	mockFile := filepath.Join(skelDir, ".bashrc")
	err := os.WriteFile(mockFile, []byte("# mock bashrc"), 0644)
	if err != nil {
		t.Fatalf("Failed to write mock skeleton file: %v", err)
	}

	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	controller.SkelPath = skelDir

	ctx := context.Background()
	err = controller.ReconcileSession(ctx, "vdi-brice", "session-test")
	if err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	// Verify user home directory was created
	userHome := filepath.Join(nfsDir, "users", "brice")
	if stat, err := os.Stat(userHome); os.IsNotExist(err) {
		t.Fatalf("User home directory %s was not created", userHome)
	} else if !stat.IsDir() {
		t.Fatalf("User home %s is not a directory", userHome)
	}

	// Verify skeleton file was copied
	copiedFile := filepath.Join(userHome, ".bashrc")
	content, err := os.ReadFile(copiedFile)
	if err != nil {
		t.Fatalf("Failed to read copied file: %v", err)
	}
	if string(content) != "# mock bashrc" {
		t.Errorf("Expected content '# mock bashrc', got '%s'", string(content))
	}
}

func newUnstructuredSession(namespace, name, user, profileName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"user":        user,
				"displayName": name,
				"profileName": profileName,
				"resources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}
}

func newTestFakeClient(scheme *runtime.Scheme, objects ...runtime.Object) *fake.FakeDynamicClient {
	gvrToListKind := map[schema.GroupVersionResource]string{
		schema.GroupVersionResource{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdisessions"}: "VdiSessionList",
		schema.GroupVersionResource{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdiprofiles"}: "VdiProfileList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}:                            "SecretList",
		gvr.Vmi:            "VirtualMachineInstanceList",
		BatchJobGVR:        "VdiBatchJobList",
		WorkloadClusterGVR: "VdiWorkloadClusterList",
		schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}:              "JobList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}: "PersistentVolumeClaimList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func TestReconcileSession_CreateVmi(t *testing.T) {
	scheme := runtime.NewScheme()

	// Create a test session
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	// Add VdiProfile to fake client
	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	// Reconcile
	ctx := context.Background()
	err := controller.ReconcileSession(ctx, "vdi-brice", "session-test")
	if err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	// Check if VirtualMachineInstance was created (not a Pod, AC1)
	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}

	// Verify OwnerReferences
	ownerRefs := vmi.GetOwnerReferences()
	if len(ownerRefs) != 1 || ownerRefs[0].Name != "session-test" || ownerRefs[0].Kind != "VdiSession" {
		t.Errorf("Expected OwnerReference to point to VdiSession, got %v", ownerRefs)
	}

	// Verify boot volume references the profile's image via containerDisk
	volumes, found, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	if !found || len(volumes) == 0 {
		t.Fatalf("Expected volumes in VMI spec")
	}

	var bootImage string
	for _, v := range volumes {
		volMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		if cd, ok := volMap["containerDisk"].(map[string]interface{}); ok {
			bootImage, _ = cd["image"].(string)
		}
		if volMap["name"] == "home" {
			t.Errorf("Home must not be attached as a KubeVirt volume/device anymore (NFS is guest-mounted over the network), found: %v", volMap)
		}
	}
	cloudInitUserData := cloudInitUserDataFromVmi(t, client, vmi)
	if bootImage != "kasmweb/ubuntu-sharing-desktop:1.14.0" {
		t.Errorf("Expected VMI containerDisk image from profile, got %v", bootImage)
	}

	// Home must no longer be shared via virtiofs (permanently EPERM-broken since
	// KubeVirt v1.5.0, kubevirt/kubevirt#11997); the guest mounts NFS directly instead.
	if _, found, _ := unstructured.NestedSlice(vmi.Object, "spec", "domain", "devices", "filesystems"); found {
		t.Errorf("Expected no filesystems device in VMI spec (virtiofs retired)")
	}

	disks, found, _ := unstructured.NestedSlice(vmi.Object, "spec", "domain", "devices", "disks")
	if !found {
		t.Fatalf("Expected disks in VMI spec")
	}
	for _, d := range disks {
		diskMap, ok := d.(map[string]interface{})
		if !ok {
			continue
		}
		if diskMap["name"] == "home" {
			t.Errorf("Home volume must never be attached as a block disk, found disk entry: %v", diskMap)
		}
	}

	if !strings.Contains(cloudInitUserData, "nfs4") {
		t.Errorf("Expected cloud-init userData to mount home via nfs4, got: %s", cloudInitUserData)
	}
}

// KubeVirt's VMI admission webhook rejects any inline
// cloudInitNoCloud.userData over 2048 bytes ("Should use UserDataSecretRef for
// larger data"), and our bootstrap payload is already ~1.8 KB before a single
// user secret or AGENT_BINARY_URL runcmd is added — so the VMI must reference a
// Secret, never carry the payload inline. Without this the VMI is never created
// and the session stays stuck at "Arrêtée" with only a controller log to show
// for it.
func TestReconcileSession_CloudInitDeliveredViaSecretRef(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata":   map[string]interface{}{"name": "golang-dev-standard"},
			"spec":       map[string]interface{}{"image": "kasmweb/ubuntu-sharing-desktop:1.14.0"},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	controller := NewSessionController(client, t.TempDir(), "nfs-server.kube-vdi.svc.cluster.local")

	ctx := context.Background()
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}

	// Fails the test if the VMI carries inline userData instead of a secret ref.
	userData := cloudInitUserDataFromVmi(t, client, vmi)
	if !strings.HasPrefix(userData, "#cloud-config") {
		t.Errorf("Expected the secret to carry the #cloud-config payload, got:\n%s", userData)
	}

	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	secret, err := client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test"+CloudInitSecretSuffix, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected the cloud-init secret to be named after the session: %v", err)
	}

	// The session owns the secret, so deleting the session garbage-collects it.
	ownerRefs := secret.GetOwnerReferences()
	if len(ownerRefs) != 1 || ownerRefs[0].Kind != "VdiSession" || ownerRefs[0].Name != "session-test" {
		t.Errorf("Expected the cloud-init secret to be owned by the VdiSession, got %v", ownerRefs)
	}

	// It must not carry the user-secret label, or the projection loop would
	// sweep it up and re-inject the userData into itself on the next reconcile.
	if secret.GetLabels()["vdi.corp.internal/secret-type"] == "user-secret" {
		t.Errorf("Cloud-init secret must not be labelled as a user secret, got labels %v", secret.GetLabels())
	}

	// A second reconcile with unchanged input must not churn the secret.
	before := secret.GetResourceVersion()
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("Second ReconcileSession failed: %v", err)
	}
	after, err := client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test"+CloudInitSecretSuffix, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to re-read cloud-init secret: %v", err)
	}
	if after.GetResourceVersion() != before {
		t.Errorf("Expected an unchanged cloud-init secret to be left alone, resourceVersion went %s -> %s", before, after.GetResourceVersion())
	}
}

// Guests running systemd-resolved refuse to resolve *.svc.cluster.local at all
// (".local" is mDNS-reserved, RFC 6762), which silently breaks both the NFS home
// mount and the agent download. Assert the resolved fix ships in bootcmd — it has
// to run before cloud-init's "mounts" module, so runcmd is too late.
func TestBuildCloudInitUserData_FixesClusterLocalResolution(t *testing.T) {
	userData, err := buildCloudInitUserData(
		"/home/dev", "nfs-server.kube-vdi.svc.cluster.local", "/users/dev", "dev", nil, nil,
	)
	if err != nil {
		t.Fatalf("buildCloudInitUserData returned an error: %v", err)
	}

	// sigs.k8s.io/yaml routes through encoding/json, so these need json tags.
	var parsed struct {
		BootCmd []string `json:"bootcmd"`
		RunCmd  []string `json:"runcmd"`
	}
	if err := sigyaml.Unmarshal([]byte(userData), &parsed); err != nil {
		t.Fatalf("generated userData is not valid YAML: %v\n%s", err, userData)
	}

	boot := strings.Join(parsed.BootCmd, "\n")
	if !strings.Contains(boot, "Domains=~cluster.local") {
		t.Errorf("Expected bootcmd to register cluster.local as a resolved routing domain, got: %q", boot)
	}
	// A bare Domains= is not enough: DHCP attaches the nameserver to the link,
	// and a global routing domain only selects among global servers.
	if !strings.Contains(boot, "DNS=%s") {
		t.Errorf("Expected bootcmd to also set a global DNS= server, got: %q", boot)
	}
	if run := strings.Join(parsed.RunCmd, "\n"); strings.Contains(run, "cluster.local") {
		t.Errorf("The resolved fix must be in bootcmd, not runcmd (runcmd runs after the mounts module), got: %q", run)
	}
}

// TestBuildCloudInitUserData_DeclaresGitCredentialHelper covers CAP-25 step
// 8: cloud-init must drop the git-credential-vdi wrapper and point
// /etc/gitconfig's credential.helper at it, and neither file may contain a
// secret value - the wrapper only execs the agent's own subcommand, and the
// actual credential is delivered later, over the heartbeat leg, into tmpfs.
func TestBuildCloudInitUserData_DeclaresGitCredentialHelper(t *testing.T) {
	userData, err := buildCloudInitUserData(
		"/home/dev", "nfs-server.kube-vdi.svc.cluster.local", "/users/dev", "dev", nil, nil,
	)
	if err != nil {
		t.Fatalf("buildCloudInitUserData returned an error: %v", err)
	}

	var parsed struct {
		WriteFiles []CloudInitWriteFile `json:"write_files"`
	}
	if err := sigyaml.Unmarshal([]byte(userData), &parsed); err != nil {
		t.Fatalf("generated userData is not valid YAML: %v\n%s", err, userData)
	}

	var helper, gitconfig *CloudInitWriteFile
	for i := range parsed.WriteFiles {
		switch parsed.WriteFiles[i].Path {
		case "/usr/local/bin/git-credential-vdi":
			helper = &parsed.WriteFiles[i]
		case "/etc/gitconfig":
			gitconfig = &parsed.WriteFiles[i]
		}
	}

	if helper == nil {
		t.Fatalf("expected a write_files entry for /usr/local/bin/git-credential-vdi, got:\n%s", userData)
	}
	if helper.Permissions != "0755" {
		t.Errorf("expected the helper wrapper to be executable (0755), got %q", helper.Permissions)
	}
	if !strings.Contains(helper.Content, agentBinaryPath+" git-credential") {
		t.Errorf("expected the helper wrapper to exec %q git-credential, got:\n%s", agentBinaryPath, helper.Content)
	}

	if gitconfig == nil {
		t.Fatalf("expected a write_files entry for /etc/gitconfig, got:\n%s", userData)
	}
	// Review fix: /etc/gitconfig must be APPENDED to (a base image may
	// already provide one), and the helper declaration must be scoped to
	// forge URL prefixes rather than global.
	if !gitconfig.Append {
		t.Error("expected the /etc/gitconfig write_files entry to use append: true")
	}
	if !strings.Contains(gitconfig.Content, "[credential \"https://") {
		t.Errorf("expected scoped [credential \"https://...\"] sections in /etc/gitconfig, got:\n%s", gitconfig.Content)
	}

	// Neither file may contain anything that looks like a delivered
	// credential - they are static, secret-free, and inert without a live
	// heartbeat-delivered grant.
	for _, f := range []*CloudInitWriteFile{helper, gitconfig} {
		if strings.Contains(f.Content, "token") || strings.Contains(f.Content, "password") {
			t.Errorf("expected %s to carry no secret-shaped content, got:\n%s", f.Path, f.Content)
		}
	}
}

// bootcmd runs at cloud-init's init-network stage, which only waits for a
// usable link — the DHCP lease is routinely still in flight, so a single
// "resolvectl dns" attempt comes back empty and the fix writes nothing at all.
// That is exactly how a VM ends up booted with every *.cluster.local name
// unresolvable, no NFS home and no agent.
func TestClusterLocalResolvedFix_SurvivesLateDHCPLease(t *testing.T) {
	script := clusterLocalResolvedFix("")

	if !strings.Contains(script, "while [ -z \"$DNS\" ]") {
		t.Errorf("Expected the guest to retry DNS discovery rather than give up on the first empty read, got: %q", script)
	}
	if !strings.Contains(script, "sleep 1") {
		t.Errorf("Expected the retry loop to back off between attempts, got: %q", script)
	}
}

// When the backend knows the cluster resolver it hands it straight down, so the
// guest never has to race its own DHCP lease at all.
func TestClusterLocalResolvedFix_UsesInjectedResolver(t *testing.T) {
	script := clusterLocalResolvedFix("10.43.0.10")

	if !strings.Contains(script, "DNS='10.43.0.10'") {
		t.Errorf("Expected the injected resolver to be baked into the script, got: %q", script)
	}
	// The retry loop is guarded on an empty $DNS, so a pre-seeded address must
	// skip it entirely instead of sleeping through 30 pointless iterations.
	if !strings.Contains(script, "while [ -z \"$DNS\" ]") {
		t.Errorf("Expected the discovery loop to stay guarded on an empty $DNS, got: %q", script)
	}
}

// clusterDNSAddr interpolates its result into a shell snippet, so it must only
// ever return a literal IPv4 address — never a hostname or anything quotable.
func TestClusterDNSAddr_EmptyOutsideCluster(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	if got := clusterDNSAddr(); got != "" {
		t.Errorf("Expected no resolver to be handed down outside a pod (the host's resolver is not the cluster's), got %q", got)
	}
}

// Also doubles as the Story 3.3 (AD-3) regression check: status.builtImage is
// consumed here purely as an opaque containerDisk image reference, so this
// still passes unchanged now that the build pipeline emits a VM disk
// containerDisk instead of an OCI app image.
func TestReconcileSession_ImagePullFallback(t *testing.T) {
	scheme := runtime.NewScheme()

	// Create session with custom image
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, "custom-py310-torch", "spec", "customImageName")

	// Register CustomImage (status.builtImage = "registry.local/vdi/brice:custom-py310-torch-20260621", status = Built)
	customImg := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiCustomImage",
			"metadata": map[string]interface{}{
				"name":      "custom-py310-torch",
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"status":     "Built",
				"builtImage": "registry.local/vdi/brice:custom-py310-torch-20260621",
			},
		},
	}

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile, customImg)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	// First Reconcile to trigger pull check
	ctx := context.Background()
	err := controller.ReconcileSession(ctx, "vdi-brice", "session-test")
	if err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	// Healthy custom image build (no image-pull failure): fallback stays inactive
	// and no warning banner is shown (Story 1.8 AC1/AC2 negative case).
	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}

	fallbackActive, _, _ := unstructured.NestedBool(updatedSess.Object, "status", "imagePullFallbackActive")
	if fallbackActive {
		t.Errorf("Expected imagePullFallbackActive to be false")
	}

	_, found, _ := unstructured.NestedString(updatedSess.Object, "status", "warningMessage")
	if found {
		t.Errorf("Expected warningMessage to be absent from status")
	}

	// Verify VMI boot volume uses built custom image when available
	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}

	volumes, found, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	if !found || len(volumes) == 0 {
		t.Fatalf("Expected volumes in VMI spec")
	}
	var bootImage string
	for _, v := range volumes {
		volMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		if cd, ok := volMap["containerDisk"].(map[string]interface{}); ok {
			bootImage, _ = cd["image"].(string)
		}
	}
	if bootImage != "registry.local/vdi/brice:custom-py310-torch-20260621" {
		t.Errorf("Expected custom built image, got %v", bootImage)
	}
}

func TestReconcileSession_SecretProjection(t *testing.T) {
	scheme := runtime.NewScheme()

	// Create a test session
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	// Add VdiProfile
	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	// Add an env-style user secret
	envSecret := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      "api-token",
				"namespace": "vdi-brice",
				"labels": map[string]interface{}{
					"vdi.corp.internal/secret-type": "user-secret",
				},
				"annotations": map[string]interface{}{
					"vdi.corp.internal/secret-key-type": "env",
				},
			},
			"stringData": map[string]interface{}{
				"value": "mock-api-token",
			},
		},
	}

	// Add a file-style user secret
	fileSecret := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      "git-ssh-key",
				"namespace": "vdi-brice",
				"labels": map[string]interface{}{
					"vdi.corp.internal/secret-type": "user-secret",
				},
				"annotations": map[string]interface{}{
					"vdi.corp.internal/secret-key-type": "ssh",
				},
			},
			"stringData": map[string]interface{}{
				"value": "ssh-rsa mock-data",
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile, envSecret, fileSecret)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	// Reconcile
	ctx := context.Background()
	err := controller.ReconcileSession(ctx, "vdi-brice", "session-test")
	if err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}

	userData := cloudInitUserDataFromVmi(t, client, vmi)

	// Env-style secret must land as a KEY=VALUE line under /etc/vdi-env
	if !strings.Contains(userData, `API_TOKEN="mock-api-token"`) {
		t.Errorf("Expected cloud-init userData to contain env secret line 'API_TOKEN=\"mock-api-token\"', got:\n%s", userData)
	}

	// File-style secret must get its own write_files entry at its historical mount path
	if !strings.Contains(userData, "path: /run/secrets/git-ssh-key") {
		t.Errorf("Expected cloud-init userData to contain a write_files entry for '/run/secrets/git-ssh-key', got:\n%s", userData)
	}
	if !strings.Contains(userData, "ssh-rsa mock-data") {
		t.Errorf("Expected cloud-init userData to contain the file secret's content, got:\n%s", userData)
	}

	// CAP-25 (D4): the git-credential-vdi helper is additive, not a
	// replacement for the pre-existing user-secrets flow (including an SSH
	// key delivered exactly the way the file-style secret above is) - both
	// must be present in the same userData.
	if !strings.Contains(userData, "path: /usr/local/bin/git-credential-vdi") {
		t.Errorf("Expected cloud-init userData to still declare git-credential-vdi alongside user secrets, got:\n%s", userData)
	}
	if !strings.Contains(userData, "path: /etc/gitconfig") {
		t.Errorf("Expected cloud-init userData to still declare /etc/gitconfig alongside user secrets, got:\n%s", userData)
	}
}

func TestReconcileSession_AgentCredentialSecretCreatedAndProjected(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	ctx := context.Background()
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	// Story 2.6 Task 1: a per-VM agent credential Secret must be created,
	// owned by the VdiSession, and labeled distinctly from user secrets so
	// it is never swept into the user-secret projection loop.
	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	agentSecret, err := client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test-agent-credential", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected agent credential Secret to be created: %v", err)
	}

	if labelType := agentSecret.GetLabels()["vdi.corp.internal/secret-type"]; labelType != "agent-credential" {
		t.Errorf("Expected agent credential Secret to be labeled 'agent-credential', got %q", labelType)
	}

	ownerRefs := agentSecret.GetOwnerReferences()
	if len(ownerRefs) != 1 || ownerRefs[0].Name != "session-test" || ownerRefs[0].Kind != "VdiSession" {
		t.Errorf("Expected agent credential Secret to be owned by the VdiSession, got %v", ownerRefs)
	}

	secretVal := SecretValue(*agentSecret)
	if secretVal == "" {
		t.Fatalf("Expected agent credential Secret to carry a non-empty value")
	}

	// Must never be stored on VdiSession.status - that's returned verbatim to
	// the frontend by GetVdiSessions.
	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	statusMap, _, _ := unstructured.NestedMap(updatedSess.Object, "status")
	for k := range statusMap {
		if strings.Contains(strings.ToLower(k), "agentsecret") {
			t.Errorf("Agent secret must not be stored on VdiSession.status, found key %q", k)
		}
	}

	// Must be projected into cloud-init /etc/vdi-env alongside the session's
	// own namespace/name, so the guest agent can self-identify.
	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}
	userData := cloudInitUserDataFromVmi(t, client, vmi)

	if !strings.Contains(userData, `AGENT_SECRET="`+secretVal+`"`) {
		t.Errorf("Expected cloud-init userData to carry AGENT_SECRET, got:\n%s", userData)
	}
	if !strings.Contains(userData, `VDI_SESSION_NAMESPACE="vdi-brice"`) {
		t.Errorf("Expected cloud-init userData to carry VDI_SESSION_NAMESPACE, got:\n%s", userData)
	}
	if !strings.Contains(userData, `VDI_SESSION_NAME="session-test"`) {
		t.Errorf("Expected cloud-init userData to carry VDI_SESSION_NAME, got:\n%s", userData)
	}
	// Story 6.1 AC4: the raw userId must be projected so the activity leg can
	// send X-User-Id to /vdi-sessions/:id/heartbeat (namespace is a one-way hash).
	if !strings.Contains(userData, `VDI_USER_ID="brice"`) {
		t.Errorf("Expected cloud-init userData to carry VDI_USER_ID, got:\n%s", userData)
	}
	if !strings.Contains(userData, `DISPLAY=":1"`) {
		t.Errorf("Expected cloud-init userData to carry DISPLAY, got:\n%s", userData)
	}
	// The X cookie lives under the mounted home, not kasm-user's local one:
	// Xvnc runs with "-auth $HOME/.Xauthority" and $HOME is the NFS mount.
	// Pointing the detector elsewhere fails X auth on every tick, so a user
	// reading a document with no CPU load reads as idle to the sweeper.
	if !strings.Contains(userData, `XAUTHORITY="/home/brice/.Xauthority"`) {
		t.Errorf("Expected cloud-init userData to point XAUTHORITY at the mounted home, got:\n%s", userData)
	}
}

// TestReconcileSession_AgentSystemdUnitWiredAndEnabled covers Story 9.1 AC1:
// the kube-vdi-agent systemd unit must be dropped and enabled at boot,
// pointed at /etc/vdi-env, and the existing user-remap runcmd steps
// (Decision 2A) must still run before it.
func TestReconcileSession_AgentSystemdUnitWiredAndEnabled(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	ctx := context.Background()
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}
	userData := cloudInitUserDataFromVmi(t, client, vmi)

	if !strings.Contains(userData, "path: "+agentUnitPath) {
		t.Errorf("Expected cloud-init userData to write the agent systemd unit at %s, got:\n%s", agentUnitPath, userData)
	}
	if !strings.Contains(userData, "EnvironmentFile=-/etc/vdi-env") {
		t.Errorf("Expected the agent unit to reuse /etc/vdi-env, got:\n%s", userData)
	}
	if !strings.Contains(userData, "ExecStart="+agentBinaryPath) {
		t.Errorf("Expected the agent unit to exec %s, got:\n%s", agentBinaryPath, userData)
	}
	if !strings.Contains(userData, "systemctl daemon-reload") || !strings.Contains(userData, "systemctl enable --now kube-vdi-agent") {
		t.Errorf("Expected runcmd to enable the agent unit, got:\n%s", userData)
	}

}

// TestReconcileSession_AgentBinaryFetchOnlyWhenURLConfigured covers the
// Epic-3-not-yet-shipped seam: no AGENT_BINARY_URL means no fetch step is
// emitted (the unit is still wired, just assumes a pre-baked binary).
func TestReconcileSession_AgentBinaryFetchOnlyWhenURLConfigured(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	t.Run("no URL configured: no fetch step", func(t *testing.T) {
		client := newTestFakeClient(scheme, sess, profile)
		controller := NewSessionController(client, t.TempDir(), "192.168.122.24")

		ctx := context.Background()
		if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
			t.Fatalf("ReconcileSession failed: %v", err)
		}
		vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
		}
		userData := cloudInitUserDataFromVmi(t, client, vmi)
		if strings.Contains(userData, "curl") {
			t.Errorf("Expected no binary-fetch runcmd step without AGENT_BINARY_URL, got:\n%s", userData)
		}
	})

	t.Run("URL configured: fetch step present", func(t *testing.T) {
		t.Setenv("AGENT_BINARY_URL", "https://artifacts.internal/kube-vdi-agent")

		client := newTestFakeClient(scheme, sess, profile)
		controller := NewSessionController(client, t.TempDir(), "192.168.122.24")

		ctx := context.Background()
		if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
			t.Fatalf("ReconcileSession failed: %v", err)
		}
		vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
		}
		userData := cloudInitUserDataFromVmi(t, client, vmi)
		if !strings.Contains(userData, "curl") || !strings.Contains(userData, "https://artifacts.internal/kube-vdi-agent") {
			t.Errorf("Expected a binary-fetch runcmd step using AGENT_BINARY_URL, got:\n%s", userData)
		}
	})
}

func TestReconcileSession_AgentCredentialSecretStableAcrossReconciles(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	ctx := context.Background()

	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession (tick 1) failed: %v", err)
	}
	first, err := client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test-agent-credential", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected agent credential Secret after tick 1: %v", err)
	}

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession (tick 2) failed: %v", err)
	}
	second, err := client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test-agent-credential", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected agent credential Secret after tick 2: %v", err)
	}

	if SecretValue(*first) != SecretValue(*second) {
		t.Errorf("Expected agent credential to stay stable across reconciles, got %q then %q", SecretValue(*first), SecretValue(*second))
	}
}

func TestReconcileSession_VncTokenAndIp(t *testing.T) {
	scheme := runtime.NewScheme()

	// Create a test session
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	// Add VdiProfile
	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	// Create an existing VMI with an IP address status (AC7: read from
	// status.interfaces[0].ipAddress, not status.podIP)
	vmi := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]interface{}{
				"name":      "session-test",
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"phase": "Running",
				"interfaces": []interface{}{
					map[string]interface{}{
						"ipAddress": "10.244.1.25",
					},
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile, vmi)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	// Reconcile
	ctx := context.Background()
	err := controller.ReconcileSession(ctx, "vdi-brice", "session-test")
	if err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	// Verify updated session status fields
	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}

	vncToken, found, _ := unstructured.NestedString(updatedSess.Object, "status", "vncToken")
	if !found || vncToken == "" {
		t.Errorf("Expected vncToken to be generated in status")
	}

	vncPort, found, _ := unstructured.NestedInt64(updatedSess.Object, "status", "vncPort")
	if !found || vncPort != 6901 {
		t.Errorf("Expected vncPort to be 6901, got %v", vncPort)
	}

	ip, found, _ := unstructured.NestedString(updatedSess.Object, "status", "ip")
	if !found || ip != "10.244.1.25" {
		t.Errorf("Expected status.ip to be '10.244.1.25', got %v", ip)
	}
}

// TestReconcileSession_CloudInitNoLongerCarriesKasmVncConfig covers AD-4/Story
// 9.3 AC2: the VNC token/UID/GID remap no longer travel via cloud-init - they
// reach the guest through the heartbeat leg instead (internal/agent/kasmconfig).
func TestReconcileSession_CloudInitNoLongerCarriesKasmVncConfig(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	ctx := context.Background()
	err := controller.ReconcileSession(ctx, "vdi-brice", "session-test")
	if err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}

	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	vncToken, _, _ := unstructured.NestedString(updatedSess.Object, "status", "vncToken")
	if vncToken == "" {
		t.Fatalf("Expected vncToken to be generated in status")
	}

	userData := cloudInitUserDataFromVmi(t, client, vmi)

	if strings.Contains(userData, `VNC_PW="`+vncToken+`"`) {
		t.Errorf("Expected cloud-init userData to no longer carry the VNC token (AD-4: delivered via heartbeat instead), got:\n%s", userData)
	}
	if strings.Contains(userData, "RESOLUTION=") {
		t.Errorf("Expected cloud-init userData to no longer carry resolution (AD-4: delivered via heartbeat instead), got:\n%s", userData)
	}
	if strings.Contains(userData, "usermod -u") || strings.Contains(userData, "groupmod -g") {
		t.Errorf("Expected cloud-init userData to no longer perform the UID/GID remap (AD-4: applied by the guest agent instead), got:\n%s", userData)
	}
	if strings.Contains(userData, "systemctl restart kasmvnc") {
		t.Errorf("Expected cloud-init userData to no longer restart kasmvnc (AD-4: triggered by the guest agent instead), got:\n%s", userData)
	}
}

func TestReconcileSession_SelkiesMasterSecretAndDesktopStack(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata":   map[string]interface{}{"name": "golang-dev-standard"},
			"spec":       map[string]interface{}{"image": "kasmweb/ubuntu-sharing-desktop:1.14.0"},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	controller := NewSessionController(client, t.TempDir(), "192.168.122.24")
	ctx := context.Background()

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}
	userData := cloudInitUserDataFromVmi(t, client, vmi)

	if !strings.Contains(userData, `VDI_DESKTOP_STACK="selkies"`) {
		t.Errorf("Expected cloud-init userData to contain VDI_DESKTOP_STACK=\"selkies\", got:\n%s", userData)
	}

	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	master, err := client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test"+SelkiesMasterSecretSuffix, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected Selkies master Secret to be created: %v", err)
	}
	if labelType := master.GetLabels()["vdi.corp.internal/secret-type"]; labelType != "selkies-master" {
		t.Errorf("Expected Selkies master Secret label 'selkies-master', got %q", labelType)
	}
	if labelType := master.GetLabels()["vdi.corp.internal/secret-type"]; labelType == "user-secret" {
		t.Errorf("Selkies master Secret must never be labelled as a user secret")
	}
	ownerRefs := master.GetOwnerReferences()
	if len(ownerRefs) != 1 || ownerRefs[0].Name != "session-test" || ownerRefs[0].Kind != "VdiSession" {
		t.Errorf("Expected Selkies master Secret to be owned by the VdiSession, got %v", ownerRefs)
	}
	masterVal := SecretValue(*master)
	if masterVal == "" {
		t.Fatalf("Expected Selkies master Secret to carry a non-empty value")
	}

	// The master token must never leak into cloud-init/userData.
	if strings.Contains(userData, masterVal) {
		t.Errorf("Selkies master token must not appear in cloud-init userData")
	}

	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	stack, found, _ := unstructured.NestedString(updatedSess.Object, "status", "desktopStack")
	if !found || stack != "selkies" {
		t.Errorf("Expected status.desktopStack to be 'selkies', got %q (found=%v)", stack, found)
	}
	if _, found, _ := unstructured.NestedString(updatedSess.Object, "status", "selkiesMasterToken"); found {
		t.Errorf("Selkies master token must never be stored in VdiSession.status")
	}
}

func TestReconcileSession_KasmVncHasNoSelkiesMasterSecret(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata":   map[string]interface{}{"name": "golang-dev-standard"},
			"spec":       map[string]interface{}{"image": "kasmweb/ubuntu-sharing-desktop:1.14.0"},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	controller := NewSessionController(client, t.TempDir(), "192.168.122.24")
	ctx := context.Background()

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find VirtualMachineInstance: %v", err)
	}
	userData := cloudInitUserDataFromVmi(t, client, vmi)

	if !strings.Contains(userData, `VDI_DESKTOP_STACK="kasmvnc"`) {
		t.Errorf("Expected cloud-init userData to contain VDI_DESKTOP_STACK=\"kasmvnc\", got:\n%s", userData)
	}

	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	_, err = client.Resource(secretGVR).Namespace("vdi-brice").Get(ctx, "session-test"+SelkiesMasterSecretSuffix, metav1.GetOptions{})
	if err == nil || !apierrors.IsNotFound(err) {
		t.Errorf("Expected no Selkies master Secret on kasmvnc stack, got err=%v", err)
	}

	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	stack, found, _ := unstructured.NestedString(updatedSess.Object, "status", "desktopStack")
	if !found || stack != "kasmvnc" {
		t.Errorf("Expected status.desktopStack to be 'kasmvnc', got %q (found=%v)", stack, found)
	}
}

// cloudInitUserDataFromVmi resolves the userData behind a VMI's cloudinitdisk
// volume. The VMI only carries a userDataSecretRef (KubeVirt rejects inline
// userData over 2048 bytes), so the referenced Secret is fetched from the same
// fake client the controller wrote it to.
func cloudInitUserDataFromVmi(t *testing.T, client dynamic.Interface, vmi *unstructured.Unstructured) string {
	t.Helper()

	volumes, found, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	if !found {
		t.Fatalf("Expected volumes in VMI spec")
	}
	for _, v := range volumes {
		volMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		if volMap["name"] != "cloudinitdisk" {
			continue
		}
		ci, ok := volMap["cloudInitNoCloud"].(map[string]interface{})
		if !ok {
			t.Fatalf("Expected 'cloudinitdisk' volume to have a cloudInitNoCloud block")
		}
		if _, inline := ci["userData"]; inline {
			t.Fatalf("Expected cloudInitNoCloud to use secretRef, not inline userData (KubeVirt caps inline userData at 2048 bytes)")
		}
		// "secretRef", not "userDataSecretRef": the latter is the Go field name,
		// and the API server prunes it as an unknown field, which the VMI
		// webhook then rejects for having no userdata source.
		ref, ok := ci["secretRef"].(map[string]interface{})
		if !ok {
			t.Fatalf("Expected cloudInitNoCloud.secretRef to be set")
		}
		secretName, ok := ref["name"].(string)
		if !ok || secretName == "" {
			t.Fatalf("Expected cloudInitNoCloud.secretRef.name to be a non-empty string")
		}
		secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
		secret, err := client.Resource(secretGVR).Namespace(vmi.GetNamespace()).Get(context.Background(), secretName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Expected cloud-init secret %s/%s to exist: %v", vmi.GetNamespace(), secretName, err)
		}
		userData := cloudInitSecretUserData(*secret)
		if userData == "" {
			t.Fatalf("Expected cloud-init secret %s/%s to carry a non-empty userData", vmi.GetNamespace(), secretName)
		}
		return userData
	}
	t.Fatalf("Expected a 'cloudinitdisk' volume in VMI spec")
	return ""
}

func vmiBootImage(t *testing.T, vmi *unstructured.Unstructured) string {
	t.Helper()
	volumes, found, _ := unstructured.NestedSlice(vmi.Object, "spec", "volumes")
	if !found {
		t.Fatalf("Expected volumes in VMI spec")
	}
	for _, v := range volumes {
		volMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		if cd, ok := volMap["containerDisk"].(map[string]interface{}); ok {
			image, _ := cd["image"].(string)
			return image
		}
	}
	t.Fatalf("Expected a 'containerdisk' volume in VMI spec")
	return ""
}

// stuckVmiFixture builds an unstructured VMI that has existed longer than
// imagePullFailureGracePeriod and carries a Synchronized=False/ImagePullBackOff
// condition, i.e. the documented KubeVirt image-pull-failure signal (Story 1.8 AC2).
func stuckVmiFixture(namespace, name, bootImage string, annotations map[string]interface{}) *unstructured.Unstructured {
	metadata := map[string]interface{}{
		"name":              name,
		"namespace":         namespace,
		"creationTimestamp": time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339),
	}
	if annotations != nil {
		metadata["annotations"] = annotations
	}
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata":   metadata,
			"spec": map[string]interface{}{
				"volumes": []interface{}{
					map[string]interface{}{
						"name": "containerdisk",
						"containerDisk": map[string]interface{}{
							"image": bootImage,
						},
					},
				},
			},
			"status": map[string]interface{}{
				"conditions": []interface{}{
					map[string]interface{}{
						"type":   "Synchronized",
						"status": "False",
						"reason": "ImagePullBackOff",
					},
				},
			},
		},
	}
}

func TestReconcileSession_ImagePullFallbackTriggered(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, "custom-py310-torch", "spec", "customImageName")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	customImg := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiCustomImage",
			"metadata": map[string]interface{}{
				"name":      "custom-py310-torch",
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"status":     "Built",
				"builtImage": "registry.local/vdi/brice:custom-py310-torch-20260621",
			},
		},
	}

	brokenVmi := stuckVmiFixture("vdi-brice", "session-test", "registry.local/vdi/brice:custom-py310-torch-20260621", nil)

	client := newTestFakeClient(scheme, sess, profile, customImg, brokenVmi)
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	ctx := context.Background()

	// Tick 1: detects the persistent failure, deletes the broken VMI, marks fallback active.
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession (tick 1) failed: %v", err)
	}

	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	fallbackActive, _, _ := unstructured.NestedBool(updatedSess.Object, "status", "imagePullFallbackActive")
	if !fallbackActive {
		t.Fatalf("Expected imagePullFallbackActive to be true after tick 1")
	}
	warningMessage, _, _ := unstructured.NestedString(updatedSess.Object, "status", "warningMessage")
	if warningMessage != v1alpha1.ImagePullFallbackWarningMessage {
		t.Errorf("Expected exact fallback warning banner, got %q", warningMessage)
	}

	// Tick 2: the broken VMI is gone; fallbackActive now forces the custom image
	// to be skipped, so the ordinary create-if-not-found path rebuilds from baseImage.
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession (tick 2) failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to find replacement VirtualMachineInstance: %v", err)
	}
	if bootImage := vmiBootImage(t, vmi); bootImage != "kasmweb/ubuntu-sharing-desktop:1.14.0" {
		t.Errorf("Expected replacement VMI to boot from base image, got %v", bootImage)
	}
}

func TestReconcileSession_FallbackTransitionIncrementsParityOnce(t *testing.T) {
	metrics.Reset()
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, "custom-py310-torch", "spec", "customImageName")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	customImg := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiCustomImage",
			"metadata": map[string]interface{}{
				"name":      "custom-py310-torch",
				"namespace": "vdi-brice",
			},
			"status": map[string]interface{}{
				"status":     "Built",
				"builtImage": "registry.local/vdi/brice:custom-py310-torch-20260621",
			},
		},
	}

	brokenVmi := stuckVmiFixture("vdi-brice", "session-test", "registry.local/vdi/brice:custom-py310-torch-20260621", nil)

	client := newTestFakeClient(scheme, sess, profile, customImg, brokenVmi)
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	ctx := context.Background()

	// Tick 1: false → true transition on imagePullFallbackActive - counted once.
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession (tick 1) failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.EnvParityMismatchTotal.WithLabelValues("session_image_pull_fallback")); got != 1 {
		t.Fatalf("expected parity mismatch counter=1 after fallback triggers, got %v", got)
	}

	// Tick 2: fallback stays active - must not recount every reconcile.
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession (tick 2) failed: %v", err)
	}
	if got := testutil.ToFloat64(metrics.EnvParityMismatchTotal.WithLabelValues("session_image_pull_fallback")); got != 1 {
		t.Errorf("expected parity mismatch counter to remain 1 on tick 2, got %v", got)
	}
}

func TestReconcileSession_StopClearsBootLatencyButKeepsStopReason(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, false, "spec", "running")
	_ = unstructured.SetNestedField(sess.Object, time.Now().Format(time.RFC3339), "status", "firstAgentHeartbeatTime")
	_ = unstructured.SetNestedField(sess.Object, "inactivity", "status", "stopReason")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image": "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	ctx := context.Background()

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	updated, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	if _, found, _ := unstructured.NestedString(updated.Object, "status", "firstAgentHeartbeatTime"); found {
		t.Error("expected status.firstAgentHeartbeatTime to be removed after stop")
	}
	// stopReason must SURVIVE the stop: the sweeper sets it on its
	// inactivity auto-stop, and the session controller clearing it ≤ 5 s
	// later would cancel the marker before the accrual loop
	// (vdi_idle_reclaimed_seconds_total) ever reads it. It is only purged
	// on the next start.
	reason, found, _ := unstructured.NestedString(updated.Object, "status", "stopReason")
	if !found || reason != "inactivity" {
		t.Errorf("expected status.stopReason=\"inactivity\" to survive the stop, got found=%v reason=%q", found, reason)
	}
}

// TestReconcileSession_SweeperStopReasonSurvivesReconcile is the integration
// test sweeper → session controller (Chantier 4 review): after
// SweepingController.stopSession sets spec.running=false and
// status.stopReason="inactivity", ReconcileSession must not clear the marker
// while the session stays stopped - otherwise vdi_idle_reclaimed_seconds_total
// never accrues (accrueIdleReclaim reads status.stopReason).
func TestReconcileSession_SweeperStopReasonSurvivesReconcile(t *testing.T) {
	scheme := runtime.NewScheme()
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, true, "spec", "running")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image": "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	ctx := context.Background()

	// Phase 1: the sweeper auto-stops the idle session.
	sweeper := NewSweepingController(client)
	sweeper.stopSession(ctx, "vdi-brice", "session-test")

	afterStop, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get session after sweeper stop: %v", err)
	}
	if reason, _, _ := unstructured.NestedString(afterStop.Object, "status", "stopReason"); reason != "inactivity" {
		t.Fatalf("sweeper did not record stopReason=\"inactivity\" (got %q) - test setup broken", reason)
	}

	// Phase 2: the session controller reconciles the now-stopped session.
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	updated, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get session after reconcile: %v", err)
	}
	reason, found, _ := unstructured.NestedString(updated.Object, "status", "stopReason")
	if !found || reason != "inactivity" {
		t.Errorf("expected status.stopReason=\"inactivity\" to survive ReconcileSession, got found=%v reason=%q", found, reason)
	}
	if _, found, _ := unstructured.NestedString(updated.Object, "status", "firstAgentHeartbeatTime"); found {
		t.Error("expected status.firstAgentHeartbeatTime to be removed on stop (clean re-measure next start)")
	}
}

func TestReconcileSession_ImagePullFallbackActiveNoRetrigger(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, "custom-py310-torch", "spec", "customImageName")
	_ = unstructured.SetNestedField(sess.Object, true, "status", "imagePullFallbackActive")
	_ = unstructured.SetNestedField(sess.Object, v1alpha1.ImagePullFallbackWarningMessage, "status", "warningMessage")
	_ = unstructured.SetNestedField(sess.Object, map[string]interface{}{
		"vdi.corp.internal/last-failed-custom-image": "custom-py310-torch",
	}, "metadata", "annotations")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	// Already running on the base-image fallback, and it still shows a stale
	// ImagePullBackOff condition to prove the guard - not the absence of a
	// failure signal - is what prevents a second delete/recreate. Marked with a
	// canary annotation: the VMI builder never sets it, so if the controller
	// ever deleted+recreated this object the annotation would disappear.
	existingVmi := stuckVmiFixture("vdi-brice", "session-test", "kasmweb/ubuntu-sharing-desktop:1.14.0", map[string]interface{}{
		"test-marker": "original",
	})

	client := newTestFakeClient(scheme, sess, profile, existingVmi)
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
			t.Fatalf("ReconcileSession (tick %d) failed: %v", i+1, err)
		}
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected VMI to still exist: %v", err)
	}
	if vmi.GetAnnotations()["test-marker"] != "original" {
		t.Errorf("Expected VMI to be untouched (no delete/recreate) while fallback already active, annotations=%v", vmi.GetAnnotations())
	}

	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	if fallbackActive, _, _ := unstructured.NestedBool(updatedSess.Object, "status", "imagePullFallbackActive"); !fallbackActive {
		t.Errorf("Expected imagePullFallbackActive to remain true")
	}
}

func TestReconcileSession_ImagePullFallbackNotTriggeredWithoutCustomImage(t *testing.T) {
	scheme := runtime.NewScheme()

	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	// No spec.customImageName set: detection must never engage regardless of VMI state.

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	// Booted from the base image but (implausibly) still shows a stale
	// ImagePullBackOff condition - detection must not fire because isCustomImage
	// gates the check before it even looks at the VMI's conditions.
	baseVmi := stuckVmiFixture("vdi-brice", "session-test", "kasmweb/ubuntu-sharing-desktop:1.14.0", map[string]interface{}{
		"test-marker": "original",
	})

	client := newTestFakeClient(scheme, sess, profile, baseVmi)
	nfsDir := t.TempDir()
	controller := NewSessionController(client, nfsDir, "192.168.122.24")
	ctx := context.Background()

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	vmi, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected VMI to still exist: %v", err)
	}
	if vmi.GetAnnotations()["test-marker"] != "original" {
		t.Errorf("Expected VMI to be untouched when session has no customImageName")
	}

	updatedSess, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	if fallbackActive, _, _ := unstructured.NestedBool(updatedSess.Object, "status", "imagePullFallbackActive"); fallbackActive {
		t.Errorf("Expected imagePullFallbackActive to stay false without a custom image")
	}
	if _, found, _ := unstructured.NestedString(updatedSess.Object, "status", "warningMessage"); found {
		t.Errorf("Expected warningMessage to remain absent")
	}
}

func TestReconcileSession_StopDeletesVmiOnlyNotBatchJob(t *testing.T) {
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	unstructured.SetNestedField(sess.Object, false, "spec", "running")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": "golang-dev-standard",
			},
			"spec": map[string]interface{}{
				"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
				"displayName": "Base Go & Docker Dev Tools",
				"description": "Ubuntu VDI with Go 1.22 compiler",
				"defaultResources": map[string]interface{}{
					"cpu": "4",
					"ram": "16Gi",
				},
			},
		},
	}

	existingVmi := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]interface{}{
				"name":      "session-test",
				"namespace": "vdi-brice",
			},
		},
	}

	batchJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiBatchJob",
			"metadata": map[string]interface{}{
				"name":            "train-job",
				"namespace":       "vdi-brice",
				"generation":      int64(3),
				"resourceVersion": "42",
			},
			"spec": map[string]interface{}{
				"user": "brice",
			},
			"status": map[string]interface{}{
				"status": "Running",
			},
		},
	}
	batchJobSnapshot := batchJob.DeepCopy()

	// Seed underlying batch execution Job (AC Scenario 2 / Task 1)
	batchJobGVR := schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
	batchExecutionJob := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"metadata": map[string]interface{}{
				"name":      "train-job",
				"namespace": "vdi-brice",
			},
		},
	}
	batchExecutionJobSnapshot := batchExecutionJob.DeepCopy()

	// Seed user's home JuiceFS PersistentVolumeClaim (AC Scenario 2)
	pvcGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}
	homePvc := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "PersistentVolumeClaim",
			"metadata": map[string]interface{}{
				"name":      "user-home",
				"namespace": "vdi-brice",
			},
		},
	}
	homePvcSnapshot := homePvc.DeepCopy()

	client := newTestFakeClient(runtime.NewScheme(), sess, profile, existingVmi, batchJob, batchExecutionJob, homePvc)
	nfsDir := t.TempDir()

	controller := NewSessionController(client, nfsDir, "192.168.122.24")

	ctx := context.Background()
	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	// VMI must be deleted on stop.
	_, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err == nil || !apierrors.IsNotFound(err) {
		t.Fatalf("Expected VMI to be deleted after stop, got err=%v", err)
	}

	// Batch job must be byte-for-byte unchanged: session stop must never touch batch resources.
	updatedBatchJob, err := client.Resource(BatchJobGVR).Namespace("vdi-brice").Get(ctx, "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Batch job was deleted or unreachable after session stop: %v", err)
	}
	if !reflect.DeepEqual(updatedBatchJob.Object, batchJobSnapshot.Object) {
		t.Errorf("Expected batch job to be byte-for-byte unchanged by session stop reconcile, got diff:\nbefore: %+v\nafter:  %+v", batchJobSnapshot.Object, updatedBatchJob.Object)
	}

	// Underlying batch execution Job must be byte-for-byte unchanged
	updatedBatchExecutionJob, err := client.Resource(batchJobGVR).Namespace("vdi-brice").Get(ctx, "train-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Underlying batch execution Job was deleted or unreachable after session stop: %v", err)
	}
	if !reflect.DeepEqual(updatedBatchExecutionJob.Object, batchExecutionJobSnapshot.Object) {
		t.Errorf("Expected underlying batch execution Job to be byte-for-byte unchanged, got diff:\nbefore: %+v\nafter:  %+v", batchExecutionJobSnapshot.Object, updatedBatchExecutionJob.Object)
	}

	// User home PVC must be byte-for-byte unchanged
	updatedHomePvc, err := client.Resource(pvcGVR).Namespace("vdi-brice").Get(ctx, "user-home", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("User home PVC was deleted or unreachable after session stop: %v", err)
	}
	if !reflect.DeepEqual(updatedHomePvc.Object, homePvcSnapshot.Object) {
		t.Errorf("Expected user home PVC to be byte-for-byte unchanged, got diff:\nbefore: %+v\nafter:  %+v", homePvcSnapshot.Object, updatedHomePvc.Object)
	}
}
