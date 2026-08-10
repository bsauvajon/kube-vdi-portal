package api

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// --- ResolveEffectivePolicy: mock mode ---

func TestResolveEffectivePolicy_MockMode_BuiltInDefaultWhenNoProfiles(t *testing.T) {
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)

	policy, hash, err := ResolveEffectivePolicy(context.Background(), "no-such-profile")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = false, want true (built-in default)")
	}
	if policy.AutoApproveMaxSizeBytes != DefaultAutoApproveMaxSizeBytes {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want %d", policy.AutoApproveMaxSizeBytes, DefaultAutoApproveMaxSizeBytes)
	}
	if len(policy.SensitiveFilePatterns) != 0 {
		t.Errorf("SensitiveFilePatterns = %v, want empty", policy.SensitiveFilePatterns)
	}
	if len(hash) != 64 {
		t.Errorf("hash length = %d, want 64 (hex-encoded SHA-256)", len(hash))
	}
}

func TestResolveEffectivePolicy_MockMode_GlobalOverridesDefault(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{
		"clipboardEnabled":        false,
		"autoApproveMaxSizeBytes": int64(1024),
		"sensitiveFilePatterns":   []string{"*.sql"},
	}
	store.mu.Unlock()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "no-such-image-profile")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = true, want false (from global)")
	}
	if policy.AutoApproveMaxSizeBytes != 1024 {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want 1024", policy.AutoApproveMaxSizeBytes)
	}
	if len(policy.SensitiveFilePatterns) != 1 || policy.SensitiveFilePatterns[0] != "*.sql" {
		t.Errorf("SensitiveFilePatterns = %v, want [*.sql]", policy.SensitiveFilePatterns)
	}
}

func TestResolveEffectivePolicy_MockMode_ImageProfileOverridesGlobal(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{
		"clipboardEnabled":        false,
		"autoApproveMaxSizeBytes": int64(1024),
	}
	store.profiles["image-with-override"] = map[string]interface{}{
		"clipboardEnabled":        true,
		"autoApproveMaxSizeBytes": int64(2048),
	}
	store.mu.Unlock()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "image-with-override")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = false, want true (image profile wins)")
	}
	if policy.AutoApproveMaxSizeBytes != 2048 {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want 2048 (image profile wins)", policy.AutoApproveMaxSizeBytes)
	}
}

func TestResolveEffectivePolicy_MockMode_ImageProfileUnsetFallsThroughToGlobal(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{
		"clipboardEnabled": false,
	}
	// image profile exists but never sets clipboardEnabled at all - must not
	// be confused with an explicit `false` (the *bool semantics preserved
	// through the chain, Story 2.6 review fix).
	store.profiles["image-no-clipboard-key"] = map[string]interface{}{
		"autoApproveMaxSizeBytes": int64(500),
	}
	store.mu.Unlock()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "image-no-clipboard-key")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = true, want false (falls through to global)")
	}
	if policy.AutoApproveMaxSizeBytes != 500 {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want 500", policy.AutoApproveMaxSizeBytes)
	}
}

func TestResolveEffectivePolicy_MockMode_EmptyProfileNameUsesGlobalThenDefault(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{
		"clipboardEnabled": false,
	}
	store.mu.Unlock()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = true, want false (global applies even with no image profile)")
	}
}

// --- ResolveEffectivePolicy: live mode ---

func TestResolveEffectivePolicy_LiveMode_ChainPrecedence(t *testing.T) {
	global := agentProfileObject(GlobalProfileName, boolPtr(false))
	image := agentProfileObject("image-profile", nil)
	_, cleanup := newAgentFakeClient(global, image)
	defer cleanup()

	policy, hash, err := ResolveEffectivePolicy(context.Background(), "image-profile")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = true, want false (from global, image profile leaves it unset)")
	}
	if len(hash) != 64 {
		t.Errorf("hash length = %d, want 64", len(hash))
	}
}

func TestResolveEffectivePolicy_LiveMode_MissingGlobalProfileFallsBackToDefault(t *testing.T) {
	image := agentProfileObject("image-profile", boolPtr(true))
	_, cleanup := newAgentFakeClient(image)
	defer cleanup()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "image-profile")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = false, want true")
	}
}

// --- hashPolicy ---

func TestHashPolicy_StableAcrossPatternOrdering(t *testing.T) {
	a := EffectivePolicy{ClipboardEnabled: true, AutoApproveMaxSizeBytes: 100, SensitiveFilePatterns: []string{"*.sql", "*.go"}}
	b := EffectivePolicy{ClipboardEnabled: true, AutoApproveMaxSizeBytes: 100, SensitiveFilePatterns: []string{"*.go", "*.sql"}}
	if hashPolicy(a) != hashPolicy(b) {
		t.Errorf("hashPolicy differs across pattern ordering, want stable")
	}
}

func TestHashPolicy_DifferentPolicyDifferentHash(t *testing.T) {
	a := EffectivePolicy{ClipboardEnabled: true, AutoApproveMaxSizeBytes: 100}
	b := EffectivePolicy{ClipboardEnabled: false, AutoApproveMaxSizeBytes: 100}
	if hashPolicy(a) == hashPolicy(b) {
		t.Errorf("hashPolicy identical for different policies, want distinct")
	}
}

func TestHashPolicy_DoesNotMutateInputSlice(t *testing.T) {
	patterns := []string{"*.sql", "*.go"}
	p := EffectivePolicy{SensitiveFilePatterns: patterns}
	hashPolicy(p)
	if patterns[0] != "*.sql" || patterns[1] != "*.go" {
		t.Errorf("hashPolicy mutated caller's slice: %v", patterns)
	}
}

// --- upsertGlobalProfile ---

func TestUpsertGlobalProfile_MockMode_CreatesWhenAbsent(t *testing.T) {
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)

	spec := buildGlobalProfileSpec(boolPtr(false), 999, []string{"*.env"})
	if err := upsertGlobalProfile(context.Background(), spec); err != nil {
		t.Fatalf("upsertGlobalProfile() error = %v", err)
	}

	store.mu.RLock()
	got, ok := store.profiles[GlobalProfileName]
	store.mu.RUnlock()
	if !ok {
		t.Fatalf("global profile was not created")
	}
	if got["clipboardEnabled"] != false {
		t.Errorf("clipboardEnabled = %v, want false", got["clipboardEnabled"])
	}
}

func TestUpsertGlobalProfile_MockMode_UpdatesWhenPresent(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{"clipboardEnabled": true}
	store.mu.Unlock()

	spec := buildGlobalProfileSpec(boolPtr(false), 0, nil)
	if err := upsertGlobalProfile(context.Background(), spec); err != nil {
		t.Fatalf("upsertGlobalProfile() error = %v", err)
	}

	store.mu.RLock()
	got := store.profiles[GlobalProfileName]
	store.mu.RUnlock()
	if got["clipboardEnabled"] != false {
		t.Errorf("clipboardEnabled = %v, want false after update", got["clipboardEnabled"])
	}
}

func TestUpsertGlobalProfile_LiveMode_CreatesWhenAbsent(t *testing.T) {
	_, cleanup := newAgentFakeClient()
	defer cleanup()

	spec := buildGlobalProfileSpec(boolPtr(true), 4096, nil)
	if err := upsertGlobalProfile(context.Background(), spec); err != nil {
		t.Fatalf("upsertGlobalProfile() error = %v", err)
	}

	obj, err := DynamicClient.Resource(ProfileGVR).Get(context.Background(), GlobalProfileName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	enabled, _, _ := unstructured.NestedBool(obj.Object, "spec", "clipboardEnabled")
	if !enabled {
		t.Errorf("clipboardEnabled = false, want true")
	}
}

func TestUpsertGlobalProfile_LiveMode_UpdatesWhenPresent(t *testing.T) {
	existing := agentProfileObject(GlobalProfileName, boolPtr(true))
	_, cleanup := newAgentFakeClient(existing)
	defer cleanup()

	spec := buildGlobalProfileSpec(boolPtr(false), 0, nil)
	if err := upsertGlobalProfile(context.Background(), spec); err != nil {
		t.Fatalf("upsertGlobalProfile() error = %v", err)
	}

	obj, err := DynamicClient.Resource(ProfileGVR).Get(context.Background(), GlobalProfileName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	enabled, _, _ := unstructured.NestedBool(obj.Object, "spec", "clipboardEnabled")
	if enabled {
		t.Errorf("clipboardEnabled = true, want false after update")
	}
}

// TestResolveEffectivePolicy_ZeroThresholdApplied verifies that an explicit
// autoApproveMaxSizeBytes=0 on the global profile is applied (not silently
// dropped to the built-in default). This is the "force manual review for all
// transfers" security posture (Story 7.5 review fix #2).
func TestResolveEffectivePolicy_ZeroThresholdApplied(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{
		"clipboardEnabled":        true,
		"autoApproveMaxSizeBytes": int64(0),
	}
	store.mu.Unlock()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.AutoApproveMaxSizeBytes != 0 {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want 0 (explicit zero must not fall through to default %d)",
			policy.AutoApproveMaxSizeBytes, DefaultAutoApproveMaxSizeBytes)
	}
}
