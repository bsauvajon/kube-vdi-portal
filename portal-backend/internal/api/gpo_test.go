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

	spec := buildGlobalProfileSpec(boolPtr(false), nil, nil, nil, nil, nil, 999, []string{"*.env"})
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

	spec := buildGlobalProfileSpec(boolPtr(false), nil, nil, nil, nil, nil, 0, nil)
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

	spec := buildGlobalProfileSpec(boolPtr(true), nil, nil, nil, nil, nil, 4096, nil)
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

	spec := buildGlobalProfileSpec(boolPtr(false), nil, nil, nil, nil, nil, 0, nil)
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

// --- Chantier 2: session options GPO ---

func TestResolveEffectivePolicy_MockMode_SessionOptionDefaults(t *testing.T) {
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)

	policy, _, err := ResolveEffectivePolicy(context.Background(), "")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = false, want true (built-in default)")
	}
	if policy.PrintingEnabled {
		t.Errorf("PrintingEnabled = true, want false (built-in default)")
	}
	if policy.MicrophoneEnabled {
		t.Errorf("MicrophoneEnabled = true, want false (built-in default)")
	}
	if policy.WebcamEnabled {
		t.Errorf("WebcamEnabled = true, want false (built-in default)")
	}
	if policy.AudioEnabled {
		t.Errorf("AudioEnabled = true, want false (built-in default)")
	}
}

func TestResolveEffectivePolicy_MockMode_SessionOptionsChain(t *testing.T) {
	cases := []struct {
		field string
		def   bool
		get   func(EffectivePolicy) bool
	}{
		{"clipboardEnabled", true, func(p EffectivePolicy) bool { return p.ClipboardEnabled }},
		{"printingEnabled", false, func(p EffectivePolicy) bool { return p.PrintingEnabled }},
		{"microphoneEnabled", false, func(p EffectivePolicy) bool { return p.MicrophoneEnabled }},
		{"webcamEnabled", false, func(p EffectivePolicy) bool { return p.WebcamEnabled }},
		{"audioEnabled", false, func(p EffectivePolicy) bool { return p.AudioEnabled }},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			ClearMockStore()
			delete(store.profiles, GlobalProfileName)
			delete(store.profiles, "image-option")

			// Built-in default.
			policy, _, err := ResolveEffectivePolicy(context.Background(), "")
			if err != nil {
				t.Fatalf("ResolveEffectivePolicy() error = %v", err)
			}
			if tc.get(policy) != tc.def {
				t.Errorf("default %s = %v, want %v", tc.field, tc.get(policy), tc.def)
			}

			// Global profile overrides the built-in default (explicit false
			// for clipboard against its true default).
			store.mu.Lock()
			store.profiles[GlobalProfileName] = map[string]interface{}{tc.field: !tc.def}
			store.mu.Unlock()
			policy, _, err = ResolveEffectivePolicy(context.Background(), "")
			if err != nil {
				t.Fatalf("ResolveEffectivePolicy() error = %v", err)
			}
			if tc.get(policy) != !tc.def {
				t.Errorf("global override %s = %v, want %v", tc.field, tc.get(policy), !tc.def)
			}

			// Image profile overrides the global profile.
			store.mu.Lock()
			store.profiles["image-option"] = map[string]interface{}{tc.field: tc.def}
			store.mu.Unlock()
			policy, _, err = ResolveEffectivePolicy(context.Background(), "image-option")
			if err != nil {
				t.Fatalf("ResolveEffectivePolicy() error = %v", err)
			}
			if tc.get(policy) != tc.def {
				t.Errorf("image override %s = %v, want %v", tc.field, tc.get(policy), tc.def)
			}

			// Image profile leaving the field unset falls through to global.
			store.mu.Lock()
			store.profiles["image-option"] = map[string]interface{}{"autoApproveMaxSizeBytes": int64(123)}
			store.mu.Unlock()
			policy, _, err = ResolveEffectivePolicy(context.Background(), "image-option")
			if err != nil {
				t.Fatalf("ResolveEffectivePolicy() error = %v", err)
			}
			if tc.get(policy) != !tc.def {
				t.Errorf("image unset %s = %v, want global value %v", tc.field, tc.get(policy), !tc.def)
			}

			// Explicit false on the image profile beats an explicit true on
			// the global profile (including clipboard against its default).
			store.mu.Lock()
			store.profiles[GlobalProfileName] = map[string]interface{}{tc.field: true}
			store.profiles["image-option"] = map[string]interface{}{tc.field: false}
			store.mu.Unlock()
			policy, _, err = ResolveEffectivePolicy(context.Background(), "image-option")
			if err != nil {
				t.Fatalf("ResolveEffectivePolicy() error = %v", err)
			}
			if tc.get(policy) {
				t.Errorf("explicit false image %s = true, want false", tc.field)
			}
		})
	}
}

func TestResolveEffectivePolicy_LiveMode_SessionOptionsChain(t *testing.T) {
	global := agentProfileObject(GlobalProfileName, nil)
	_ = unstructured.SetNestedField(global.Object, false, "spec", "printingEnabled")
	_ = unstructured.SetNestedField(global.Object, true, "spec", "microphoneEnabled")
	_ = unstructured.SetNestedField(global.Object, true, "spec", "webcamEnabled")
	_ = unstructured.SetNestedField(global.Object, true, "spec", "audioEnabled")
	image := agentProfileObject("image-profile", nil)
	_ = unstructured.SetNestedField(image.Object, true, "spec", "printingEnabled")
	_ = unstructured.SetNestedField(image.Object, false, "spec", "webcamEnabled")
	_, cleanup := newAgentFakeClient(global, image)
	defer cleanup()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "image-profile")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = false, want true (built-in default)")
	}
	if !policy.PrintingEnabled {
		t.Errorf("PrintingEnabled = false, want true (image profile wins)")
	}
	if !policy.MicrophoneEnabled {
		t.Errorf("MicrophoneEnabled = false, want true (falls through to global)")
	}
	if policy.WebcamEnabled {
		t.Errorf("WebcamEnabled = true, want false (image profile wins)")
	}
	if !policy.AudioEnabled {
		t.Errorf("AudioEnabled = false, want true (falls through to global)")
	}
}

func TestHashPolicy_ChangesWithEachSessionOption(t *testing.T) {
	base := EffectivePolicy{ClipboardEnabled: true, AutoApproveMaxSizeBytes: 100}
	baseHash := hashPolicy(base)

	// Stable when nothing changes.
	if again := hashPolicy(base); again != baseHash {
		t.Fatalf("hashPolicy is not stable: %s != %s", again, baseHash)
	}

	mutations := []struct {
		name   string
		mutate func(*EffectivePolicy)
	}{
		{"clipboardEnabled", func(p *EffectivePolicy) { p.ClipboardEnabled = false }},
		{"printingEnabled", func(p *EffectivePolicy) { p.PrintingEnabled = true }},
		{"microphoneEnabled", func(p *EffectivePolicy) { p.MicrophoneEnabled = true }},
		{"webcamEnabled", func(p *EffectivePolicy) { p.WebcamEnabled = true }},
		{"audioEnabled", func(p *EffectivePolicy) { p.AudioEnabled = true }},
	}
	seen := map[string]string{baseHash: "base"}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.mutate(&p)
			h := hashPolicy(p)
			if h == baseHash {
				t.Errorf("changing %s left hashPolicy unchanged", tc.name)
			}
			if other, dup := seen[h]; dup {
				t.Errorf("hashPolicy collision between %s and %s", tc.name, other)
			}
			seen[h] = tc.name
		})
	}
}
