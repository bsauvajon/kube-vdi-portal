package api

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// --- Chantier 3 : GPO recordingEnabled ---

// The built-in default must be recording ENABLED: a session with no operator
// configuration at all is recorded (SNDS traceability), and an operator opts
// out explicitly.
func TestResolveEffectivePolicy_MockMode_RecordingEnabledDefaultsTrue(t *testing.T) {
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)

	policy, _, err := ResolveEffectivePolicy(context.Background(), "")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.RecordingEnabled {
		t.Errorf("RecordingEnabled = false, want true (built-in default)")
	}
}

// The whole chain must apply to recordingEnabled exactly like the other
// session options: built-in default -> global profile -> image profile, with
// "unset" falling through and an explicit false winning over a true global.
func TestResolveEffectivePolicy_MockMode_RecordingEnabledChain(t *testing.T) {
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)
	delete(store.profiles, "image-recording")

	// Built-in default.
	policy, _, err := ResolveEffectivePolicy(context.Background(), "")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.RecordingEnabled {
		t.Fatalf("default RecordingEnabled = false, want true")
	}

	// Global profile overrides the built-in default.
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{"recordingEnabled": false}
	store.mu.Unlock()
	policy, _, err = ResolveEffectivePolicy(context.Background(), "")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.RecordingEnabled {
		t.Errorf("global override RecordingEnabled = true, want false")
	}

	// Image profile overrides the global profile.
	store.mu.Lock()
	store.profiles["image-recording"] = map[string]interface{}{"recordingEnabled": true}
	store.mu.Unlock()
	policy, _, err = ResolveEffectivePolicy(context.Background(), "image-recording")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.RecordingEnabled {
		t.Errorf("image override RecordingEnabled = false, want true")
	}

	// Image profile leaving the field unset falls through to the global value.
	store.mu.Lock()
	store.profiles["image-recording"] = map[string]interface{}{"autoApproveMaxSizeBytes": int64(123)}
	store.mu.Unlock()
	policy, _, err = ResolveEffectivePolicy(context.Background(), "image-recording")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.RecordingEnabled {
		t.Errorf("image unset RecordingEnabled = true, want false (global value)")
	}

	// Explicit false on the image profile beats an explicit true on the global.
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{"recordingEnabled": true}
	store.profiles["image-recording"] = map[string]interface{}{"recordingEnabled": false}
	store.mu.Unlock()
	policy, _, err = ResolveEffectivePolicy(context.Background(), "image-recording")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if policy.RecordingEnabled {
		t.Errorf("explicit false image RecordingEnabled = true, want false")
	}
}

func TestResolveEffectivePolicy_LiveMode_RecordingEnabledChain(t *testing.T) {
	global := agentProfileObject(GlobalProfileName, nil)
	_ = unstructured.SetNestedField(global.Object, false, "spec", "recordingEnabled")
	image := agentProfileObject("image-profile", nil)
	_ = unstructured.SetNestedField(image.Object, true, "spec", "recordingEnabled")

	_, cleanup := newAgentFakeClient(global, image)
	defer cleanup()

	policy, _, err := ResolveEffectivePolicy(context.Background(), "image-profile")
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy() error = %v", err)
	}
	if !policy.RecordingEnabled {
		t.Errorf("RecordingEnabled = false, want true (image profile wins over global)")
	}
}

func TestHashPolicy_ChangesWithRecordingEnabled(t *testing.T) {
	base := EffectivePolicy{ClipboardEnabled: true, AutoApproveMaxSizeBytes: 100, RecordingEnabled: true}
	baseHash := hashPolicy(base)
	if again := hashPolicy(base); again != baseHash {
		t.Fatalf("hashPolicy is not stable: %s != %s", again, baseHash)
	}
	mutated := base
	mutated.RecordingEnabled = false
	if hashPolicy(mutated) == baseHash {
		t.Error("changing recordingEnabled left hashPolicy unchanged")
	}
}

func TestBuildGlobalProfileSpec_WritesRecordingEnabledOnlyWhenSet(t *testing.T) {
	spec := buildGlobalProfileSpec(boolPtr(true), nil, nil, nil, nil, boolPtr(false), 1024, nil)
	if got, ok := spec["recordingEnabled"].(bool); !ok || got {
		t.Errorf("recordingEnabled = %v (ok=%v), want explicit false", spec["recordingEnabled"], ok)
	}

	spec = buildGlobalProfileSpec(boolPtr(true), nil, nil, nil, nil, nil, 1024, nil)
	if _, exists := spec["recordingEnabled"]; exists {
		t.Errorf("recordingEnabled = %v, want absent when nil (unset semantics)", spec["recordingEnabled"])
	}
}
