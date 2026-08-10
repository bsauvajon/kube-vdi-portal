package api

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
)

var testMutex sync.Mutex

func TestEnsureNamespace_Success(t *testing.T) {
	testMutex.Lock()
	defer testMutex.Unlock()

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}:                       "NamespaceList",
		schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}: "NetworkPolicyList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}:                "PersistentVolumeList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}:           "PersistentVolumeClaimList",
	}

	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	DynamicClient = client
	defer func() {
		DynamicClient = nil
	}()

	ctx := context.Background()
	nsName := "vdi-test-user"

	// 1. Run EnsureNamespace when namespace does not exist
	err := EnsureNamespace(ctx, nsName, "test-user")
	if err != nil {
		t.Fatalf("EnsureNamespace failed: %v", err)
	}

	// Verify namespace was created and has owner label
	nsGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}
	nsObj, err := client.Resource(nsGVR).Get(ctx, nsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to retrieve created namespace: %v", err)
	}
	labels, found, _ := unstructured.NestedStringMap(nsObj.Object, "metadata", "labels")
	if !found || labels["vdi.corp.internal/owner"] != "test-user" {
		t.Errorf("Expected owner label 'test-user', got %v", labels)
	}

	// Verify NetworkPolicy was created
	npGVR := schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
	np, err := client.Resource(npGVR).Namespace(nsName).Get(ctx, "zero-trust-isolation", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to retrieve created NetworkPolicy: %v", err)
	}

	if np.GetName() != "zero-trust-isolation" {
		t.Errorf("Expected NetworkPolicy name 'zero-trust-isolation', got '%s'", np.GetName())
	}

	// Verify NetworkPolicy properties (Assert the whitelisted ingress/egress properties)
	spec, found, err := unstructured.NestedMap(np.Object, "spec")
	if err != nil || !found {
		t.Fatalf("Failed to retrieve spec from NetworkPolicy: %v", err)
	}

	policyTypes, found, err := unstructured.NestedSlice(spec, "policyTypes")
	if err != nil || !found || len(policyTypes) != 2 {
		t.Errorf("Expected 2 policyTypes, got %d", len(policyTypes))
	}

	ingress, found, err := unstructured.NestedSlice(spec, "ingress")
	if err != nil || !found || len(ingress) != 1 {
		t.Errorf("Expected 1 ingress rule, got %d", len(ingress))
	}

	egress, found, err := unstructured.NestedSlice(spec, "egress")
	if err != nil || !found || len(egress) != 2 {
		t.Errorf("Expected 2 egress rules (DNS + restricted portal backend), got %d", len(egress))
	}

	// Verify the per-user JuiceFS PV + "user-home" PVC were bootstrapped (AC #1)
	assertUserHomeVolumeProvisioned(t, ctx, client, nsName, "test-user")

	// 2. Run EnsureNamespace again when namespace already exists
	err = EnsureNamespace(ctx, nsName, "test-user")
	if err != nil {
		t.Fatalf("EnsureNamespace failed on second run: %v", err)
	}

	// Idempotency: second run must not error or duplicate the PV/PVC
	assertUserHomeVolumeProvisioned(t, ctx, client, nsName, "test-user")
}

// assertUserHomeVolumeProvisioned checks that the per-user JuiceFS PV (subdir-scoped,
// Retain policy) and the fixed-name "user-home" PVC both exist for the namespace.
func assertUserHomeVolumeProvisioned(t *testing.T, ctx context.Context, client *fake.FakeDynamicClient, nsName, userId string) {
	t.Helper()

	pvGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}
	pvName := "juicefs-pv-" + nsName
	pv, err := client.Resource(pvGVR).Get(ctx, pvName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected PersistentVolume %s to exist: %v", pvName, err)
	}

	reclaimPolicy, _, _ := unstructured.NestedString(pv.Object, "spec", "persistentVolumeReclaimPolicy")
	if reclaimPolicy != "Retain" {
		t.Errorf("Expected PV reclaimPolicy 'Retain', got %q", reclaimPolicy)
	}

	mountOptions, _, _ := unstructured.NestedStringSlice(pv.Object, "spec", "mountOptions")
	wantMountOption := "subdir=users/" + userId
	found := false
	for _, mo := range mountOptions {
		if mo == wantMountOption {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected PV mountOptions to contain %q, got %v", wantMountOption, mountOptions)
	}

	pvcGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}
	pvc, err := client.Resource(pvcGVR).Namespace(nsName).Get(ctx, "user-home", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected PersistentVolumeClaim 'user-home' to exist in %s: %v", nsName, err)
	}

	volumeName, _, _ := unstructured.NestedString(pvc.Object, "spec", "volumeName")
	if volumeName != pvName {
		t.Errorf("Expected PVC to bind volumeName %q, got %q", pvName, volumeName)
	}
}

// TestEnsureNamespace_BootstrapsHomeVolumeOnPreExistingNamespace is the AD-3 regression
// test: a namespace created before this feature shipped (or before this call) must still
// get its PV/PVC bootstrapped on its next EnsureNamespace call, not just on first creation.
func TestEnsureNamespace_BootstrapsHomeVolumeOnPreExistingNamespace(t *testing.T) {
	testMutex.Lock()
	defer testMutex.Unlock()

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}:                       "NamespaceList",
		schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}: "NetworkPolicyList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}:                "PersistentVolumeList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}:           "PersistentVolumeClaimList",
	}

	nsName := "vdi-preexisting-user"
	preexisting := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Namespace",
			"metadata": map[string]interface{}{
				"name": nsName,
				"labels": map[string]interface{}{
					"vdi.corp.internal/owner": "preexisting-user",
				},
			},
		},
	}

	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, preexisting)
	DynamicClient = client
	defer func() {
		DynamicClient = nil
	}()

	ctx := context.Background()

	// The namespace already exists with no PV/PVC (simulating a namespace bootstrapped
	// before this story shipped) — EnsureNamespace must still provision them.
	if err := EnsureNamespace(ctx, nsName, "preexisting-user"); err != nil {
		t.Fatalf("EnsureNamespace failed: %v", err)
	}

	assertUserHomeVolumeProvisioned(t, ctx, client, nsName, "preexisting-user")
}

func TestEnsureNamespace_MockMode(t *testing.T) {
	testMutex.Lock()
	defer testMutex.Unlock()

	// Verify that when DynamicClient is nil, it does not panic and returns nil
	DynamicClient = nil
	ctx := context.Background()
	err := EnsureNamespace(ctx, "vdi-mock-user", "mock-user")
	if err != nil {
		t.Errorf("EnsureNamespace failed in mock mode: %v", err)
	}
}

func TestEnsureNamespace_ReclaimsReleasedPV(t *testing.T) {
	testMutex.Lock()
	defer testMutex.Unlock()

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}:                       "NamespaceList",
		schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}: "NetworkPolicyList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}:                "PersistentVolumeList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}:           "PersistentVolumeClaimList",
	}

	nsName := "vdi-reclaim-user"
	pvName := "juicefs-pv-" + nsName
	releasedPV := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "PersistentVolume",
			"metadata": map[string]interface{}{
				"name": pvName,
			},
			"spec": map[string]interface{}{
				"claimRef": map[string]interface{}{
					"name":      "user-home",
					"namespace": nsName,
					"uid":       "old-uid-1234",
				},
			},
			"status": map[string]interface{}{
				"phase": "Released",
			},
		},
	}

	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, releasedPV)
	DynamicClient = client
	defer func() {
		DynamicClient = nil
	}()

	ctx := context.Background()

	// Call EnsureNamespace which should trigger ensureUserHomeVolume.
	// It should detect the PV is Released, clear its claimRef, and bind it to a new PVC.
	if err := EnsureNamespace(ctx, nsName, "reclaim-user"); err != nil {
		t.Fatalf("EnsureNamespace failed: %v", err)
	}

	// Verify PV spec.claimRef is cleared
	pv, err := client.Resource(schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}).Get(ctx, pvName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get PV: %v", err)
	}

	_, found, _ := unstructured.NestedMap(pv.Object, "spec", "claimRef")
	if found {
		t.Error("Expected spec.claimRef to be removed from the PV")
	}

	// Verify PVC user-home exists
	pvc, err := client.Resource(schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}).Namespace(nsName).Get(ctx, "user-home", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Expected PVC 'user-home' to exist: %v", err)
	}
	volumeName, _, _ := unstructured.NestedString(pvc.Object, "spec", "volumeName")
	if volumeName != pvName {
		t.Errorf("Expected PVC to bind volumeName %q, got %q", pvName, volumeName)
	}
}

// TestEnsureNetworkPolicies_IngressWhitelist_SameClusterMode verifies the
// default (cross-cluster mode disabled) NetworkPolicy still admits the
// portal-backend pod directly, matching Story 2.3's original single-cluster
// behavior — Task 7 must not change anything for deployments that never
// opt into CROSS_CLUSTER_MODE.
func TestEnsureNetworkPolicies_IngressWhitelist_SameClusterMode(t *testing.T) {
	testMutex.Lock()
	defer testMutex.Unlock()

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}: "NetworkPolicyList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	DynamicClient = client
	defer func() { DynamicClient = nil }()

	nsName := "vdi-same-cluster-user"
	ctx := context.Background()
	if err := EnsureNetworkPolicies(ctx, nsName); err != nil {
		t.Fatalf("EnsureNetworkPolicies failed: %v", err)
	}

	namespaceValues, podNameValues := ingressWhitelistValues(t, ctx, client, nsName)
	assertStringSliceEqual(t, namespaceValues, []string{"default", "kube-vdi"})
	assertStringSliceEqual(t, podNameValues, []string{"kube-vdi-portal", "portal-backend", "portal"})
}

// TestEnsureNetworkPolicies_IngressWhitelist_CrossClusterMode verifies that
// with CROSS_CLUSTER_MODE=true, the ingress whitelist admits only the
// kube-vdi-workload-agent pod/namespace (Task 6's chart) instead of the
// portal-backend pod, since the portal backend has no direct network route
// to this namespace in cross-cluster mode (AD-1..AD-3).
func TestEnsureNetworkPolicies_IngressWhitelist_CrossClusterMode(t *testing.T) {
	testMutex.Lock()
	defer testMutex.Unlock()

	t.Setenv("CROSS_CLUSTER_MODE", "true")

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}:           "NetworkPolicyList",
		{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdiworkloadclusters"}: "VdiWorkloadClusterList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	DynamicClient = client
	defer func() { DynamicClient = nil }()

	nsName := "vdi-cross-cluster-user"
	ctx := context.Background()
	if err := EnsureNetworkPolicies(ctx, nsName); err != nil {
		t.Fatalf("EnsureNetworkPolicies failed: %v", err)
	}

	namespaceValues, podNameValues := ingressWhitelistValues(t, ctx, client, nsName)
	assertStringSliceEqual(t, namespaceValues, []string{"kube-vdi-workload-agent"})
	assertStringSliceEqual(t, podNameValues, []string{"kube-vdi-workload-agent"})
}

// ingressWhitelistValues extracts the ingress[0].from[0] namespaceSelector's
// and podSelector's "In" matchExpressions values from the zero-trust-isolation
// NetworkPolicy created for nsName.
func ingressWhitelistValues(t *testing.T, ctx context.Context, client *fake.FakeDynamicClient, nsName string) (namespaceValues, podNameValues []string) {
	t.Helper()

	npGVR := schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
	np, err := client.Resource(npGVR).Namespace(nsName).Get(ctx, "zero-trust-isolation", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to retrieve created NetworkPolicy: %v", err)
	}

	ingress, found, err := unstructured.NestedSlice(np.Object, "spec", "ingress")
	if err != nil || !found || len(ingress) != 1 {
		t.Fatalf("Expected 1 ingress rule, got %d (err=%v)", len(ingress), err)
	}
	rule, ok := ingress[0].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected ingress[0] to be a map, got %T", ingress[0])
	}

	from, found, err := unstructured.NestedSlice(rule, "from")
	if err != nil || !found || len(from) != 1 {
		t.Fatalf("Expected 1 'from' peer, got %d (err=%v)", len(from), err)
	}
	peer, ok := from[0].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected from[0] to be a map, got %T", from[0])
	}

	namespaceValues = firstMatchExpressionValues(t, peer, "namespaceSelector")
	podNameValues = firstMatchExpressionValues(t, peer, "podSelector")
	return namespaceValues, podNameValues
}

// withFastRBACBackoff shrinks the propagation backoff so the retry tests don't
// actually sleep for seconds, keeping the attempt count unchanged.
func withFastRBACBackoff(t *testing.T) {
	t.Helper()

	original := rbacPropagationBackoff
	fast := make([]time.Duration, len(original))
	for i := range original {
		fast[i] = time.Microsecond
	}
	rbacPropagationBackoff = fast
	t.Cleanup(func() { rbacPropagationBackoff = original })
}

func TestRetryOnForbidden_SucceedsOncePropagated(t *testing.T) {
	withFastRBACBackoff(t)

	calls := 0
	err := retryOnForbidden(context.Background(), func() error {
		calls++
		if calls < 3 {
			return errors.NewForbidden(schema.GroupResource{Resource: "serviceaccounts"}, "kaniko-builder", nil)
		}
		return nil
	})

	if err != nil {
		t.Fatalf("Expected success once the RoleBinding propagated, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("Expected 3 attempts, got %d", calls)
	}
}

func TestRetryOnForbidden_GivesUpAndReturnsForbidden(t *testing.T) {
	withFastRBACBackoff(t)

	calls := 0
	forbidden := errors.NewForbidden(schema.GroupResource{Resource: "serviceaccounts"}, "kaniko-builder", nil)
	err := retryOnForbidden(context.Background(), func() error {
		calls++
		return forbidden
	})

	// A grant that is genuinely missing must still surface as Forbidden rather
	// than be masked as a timeout or a nil error.
	if !errors.IsForbidden(err) {
		t.Fatalf("Expected the Forbidden error to be returned, got %v", err)
	}
	if want := len(rbacPropagationBackoff) + 1; calls != want {
		t.Fatalf("Expected %d attempts, got %d", want, calls)
	}
}

func TestRetryOnForbidden_DoesNotRetryOtherErrors(t *testing.T) {
	withFastRBACBackoff(t)

	calls := 0
	err := retryOnForbidden(context.Background(), func() error {
		calls++
		return errors.NewInternalError(fmt.Errorf("apiserver exploded"))
	})

	if err == nil {
		t.Fatal("Expected the non-Forbidden error to be returned")
	}
	if calls != 1 {
		t.Fatalf("Expected a single attempt for a terminal error, got %d", calls)
	}
}

func TestRetryOnForbidden_StopsOnContextCancellation(t *testing.T) {
	withFastRBACBackoff(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	calls := 0
	err := retryOnForbidden(ctx, func() error {
		calls++
		return errors.NewForbidden(schema.GroupResource{Resource: "serviceaccounts"}, "kaniko-builder", nil)
	})

	if !errors.IsForbidden(err) {
		t.Fatalf("Expected the Forbidden error to be returned, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("Expected no retry after the context was cancelled, got %d attempts", calls)
	}
}

func firstMatchExpressionValues(t *testing.T, peer map[string]interface{}, selectorKey string) []string {
	t.Helper()

	selector, found, err := unstructured.NestedMap(peer, selectorKey)
	if err != nil || !found {
		t.Fatalf("Expected %s to be present: %v", selectorKey, err)
	}
	exprs, found, err := unstructured.NestedSlice(selector, "matchExpressions")
	if err != nil || !found || len(exprs) != 1 {
		t.Fatalf("Expected 1 matchExpression under %s, got %d (err=%v)", selectorKey, len(exprs), err)
	}
	expr, ok := exprs[0].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected matchExpressions[0] to be a map, got %T", exprs[0])
	}
	values, found, err := unstructured.NestedStringSlice(expr, "values")
	if err != nil || !found {
		t.Fatalf("Expected values under %s's matchExpression: %v", selectorKey, err)
	}
	return values
}

func assertStringSliceEqual(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
