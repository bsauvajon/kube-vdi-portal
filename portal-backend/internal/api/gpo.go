package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"
)

// GlobalProfileName is the reserved VdiProfile name (Story 7.5, AC1) that
// carries the operator-configured global GPO policy. No new CRD is
// introduced: the existing VdiProfile shape is reused, and this name is
// excluded from the regular per-image profile listing/selection surfaces
// (GetVdiProfiles, CreateVdiSession).
const GlobalProfileName = "global"

// EffectivePolicy is the fully resolved GPO policy for a session, after
// walking the image-profile -> global-profile -> built-in-default chain
// (Story 7.5, AC2).
type EffectivePolicy struct {
	ClipboardEnabled        bool
	PrintingEnabled         bool
	MicrophoneEnabled       bool
	WebcamEnabled           bool
	AudioEnabled            bool
	// RecordingEnabled drives the Selkies session recorder on the guest agent
	// (chantier 3). The built-in default is TRUE: an unconfigured deployment
	// records its sessions (SNDS traceability) and an operator opts out
	// explicitly. KasmVNC has no recorder, so this field is a no-op there.
	RecordingEnabled        bool
	AutoApproveMaxSizeBytes int64
	SensitiveFilePatterns   []string
}

// builtInDefaultPolicy is the last link in the resolution chain, applied
// when neither the image profile nor the global profile set a field.
var builtInDefaultPolicy = EffectivePolicy{
	ClipboardEnabled:        true,
	PrintingEnabled:         false,
	MicrophoneEnabled:       false,
	WebcamEnabled:           false,
	AudioEnabled:            false,
	RecordingEnabled:        true,
	AutoApproveMaxSizeBytes: DefaultAutoApproveMaxSizeBytes,
	SensitiveFilePatterns:   nil,
}

// policyOverride captures which GPO fields a single VdiProfile actually
// sets. Pointer/HasPatterns fields distinguish "unset" from an explicit
// zero value (Story 2.6 review fix: *bool clipboard semantics), so callers
// can tell whether to fall through to the next link in the chain.
type policyOverride struct {
	ClipboardEnabled        *bool
	PrintingEnabled         *bool
	MicrophoneEnabled       *bool
	WebcamEnabled           *bool
	AudioEnabled            *bool
	RecordingEnabled        *bool
	AutoApproveMaxSizeBytes *int64
	SensitiveFilePatterns   []string
	HasPatterns             bool
}

// getProfileOverride reads the GPO-relevant fields off a single named
// VdiProfile, dual-mode like every other handler in this package. The
// second return value reports whether the profile exists at all; a missing
// profile is not an error (both the global profile and an image profile
// are optional).
func getProfileOverride(ctx context.Context, profileName string) (policyOverride, bool, error) {
	if DynamicClient != nil {
		profile, err := DynamicClient.Resource(ProfileGVR).Get(ctx, profileName, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return policyOverride{}, false, nil
			}
			return policyOverride{}, false, err
		}
		var ov policyOverride
		if enabled, found, _ := unstructured.NestedBool(profile.Object, "spec", "clipboardEnabled"); found {
			ov.ClipboardEnabled = &enabled
		}
		if enabled, found, _ := unstructured.NestedBool(profile.Object, "spec", "printingEnabled"); found {
			ov.PrintingEnabled = &enabled
		}
		if enabled, found, _ := unstructured.NestedBool(profile.Object, "spec", "microphoneEnabled"); found {
			ov.MicrophoneEnabled = &enabled
		}
		if enabled, found, _ := unstructured.NestedBool(profile.Object, "spec", "webcamEnabled"); found {
			ov.WebcamEnabled = &enabled
		}
		if enabled, found, _ := unstructured.NestedBool(profile.Object, "spec", "audioEnabled"); found {
			ov.AudioEnabled = &enabled
		}
		if enabled, found, _ := unstructured.NestedBool(profile.Object, "spec", "recordingEnabled"); found {
			ov.RecordingEnabled = &enabled
		}
		if maxSize, found, _ := unstructured.NestedInt64(profile.Object, "spec", "autoApproveMaxSizeBytes"); found {
			ov.AutoApproveMaxSizeBytes = &maxSize
		}
		if patterns, found, _ := unstructured.NestedStringSlice(profile.Object, "spec", "sensitiveFilePatterns"); found {
			ov.SensitiveFilePatterns = patterns
			ov.HasPatterns = true
		}
		return ov, true, nil
	}

	store.mu.RLock()
	defer store.mu.RUnlock()
	profile, ok := store.profiles[profileName]
	if !ok {
		return policyOverride{}, false, nil
	}

	var ov policyOverride
	if enabled, ok := profile["clipboardEnabled"].(bool); ok {
		ov.ClipboardEnabled = &enabled
	}
	if enabled, ok := profile["printingEnabled"].(bool); ok {
		ov.PrintingEnabled = &enabled
	}
	if enabled, ok := profile["microphoneEnabled"].(bool); ok {
		ov.MicrophoneEnabled = &enabled
	}
	if enabled, ok := profile["webcamEnabled"].(bool); ok {
		ov.WebcamEnabled = &enabled
	}
	if enabled, ok := profile["audioEnabled"].(bool); ok {
		ov.AudioEnabled = &enabled
	}
	if enabled, ok := profile["recordingEnabled"].(bool); ok {
		ov.RecordingEnabled = &enabled
	}
	if val, found := profile["autoApproveMaxSizeBytes"]; found {
		switch v := val.(type) {
		case int64:
			ov.AutoApproveMaxSizeBytes = &v
		case float64:
			iv := int64(v)
			ov.AutoApproveMaxSizeBytes = &iv
		case int:
			iv := int64(v)
			ov.AutoApproveMaxSizeBytes = &iv
		}
	}
	if val, found := profile["sensitiveFilePatterns"]; found {
		switch v := val.(type) {
		case []string:
			ov.SensitiveFilePatterns = v
			ov.HasPatterns = true
		case []interface{}:
			var patterns []string
			for _, item := range v {
				if s, ok := item.(string); ok {
					patterns = append(patterns, s)
				}
			}
			ov.SensitiveFilePatterns = patterns
			ov.HasPatterns = true
		}
	}
	return ov, true, nil
}

// applyOverride layers a profile's explicitly-set fields on top of a base
// policy, leaving unset fields untouched. An explicit zero value for
// AutoApproveMaxSizeBytes is applied (not skipped) — it means "force manual
// review for all transfers" — distinguishing unset (nil) from 0.
func applyOverride(base EffectivePolicy, ov policyOverride) EffectivePolicy {
	if ov.ClipboardEnabled != nil {
		base.ClipboardEnabled = *ov.ClipboardEnabled
	}
	if ov.PrintingEnabled != nil {
		base.PrintingEnabled = *ov.PrintingEnabled
	}
	if ov.MicrophoneEnabled != nil {
		base.MicrophoneEnabled = *ov.MicrophoneEnabled
	}
	if ov.WebcamEnabled != nil {
		base.WebcamEnabled = *ov.WebcamEnabled
	}
	if ov.AudioEnabled != nil {
		base.AudioEnabled = *ov.AudioEnabled
	}
	if ov.RecordingEnabled != nil {
		base.RecordingEnabled = *ov.RecordingEnabled
	}
	if ov.AutoApproveMaxSizeBytes != nil {
		base.AutoApproveMaxSizeBytes = *ov.AutoApproveMaxSizeBytes
	}
	if ov.HasPatterns {
		base.SensitiveFilePatterns = ov.SensitiveFilePatterns
	}
	return base
}

// ResolveEffectivePolicy walks the full GPO resolution chain (Story 7.5,
// AC2): image profile wins over the global profile, which wins over the
// built-in default. profileName == "" (no image profile on the session)
// simply skips that link. Returns the resolved policy alongside its stable
// content hash (Story 7.5, AC3's change-detection heartbeat field).
func ResolveEffectivePolicy(ctx context.Context, profileName string) (EffectivePolicy, string, error) {
	policy := builtInDefaultPolicy

	globalOverride, found, err := getProfileOverride(ctx, GlobalProfileName)
	if err != nil {
		return EffectivePolicy{}, "", err
	}
	if found {
		policy = applyOverride(policy, globalOverride)
	}

	if profileName != "" {
		imageOverride, found, err := getProfileOverride(ctx, profileName)
		if err != nil {
			return EffectivePolicy{}, "", err
		}
		if found {
			policy = applyOverride(policy, imageOverride)
		}
	}

	return policy, hashPolicy(policy), nil
}

// hashPolicy produces a stable SHA-256 hex digest of a resolved policy,
// independent of SensitiveFilePatterns ordering, and without mutating the
// caller's slice.
func hashPolicy(p EffectivePolicy) string {
	patterns := append([]string(nil), p.SensitiveFilePatterns...)
	sort.Strings(patterns)

	h := sha256.New()
	fmt.Fprintf(h, "clipboardEnabled=%v;printingEnabled=%v;microphoneEnabled=%v;webcamEnabled=%v;audioEnabled=%v;recordingEnabled=%v;autoApproveMaxSizeBytes=%d;sensitiveFilePatterns=%s",
		p.ClipboardEnabled, p.PrintingEnabled, p.MicrophoneEnabled, p.WebcamEnabled, p.AudioEnabled, p.RecordingEnabled,
		p.AutoApproveMaxSizeBytes, strings.Join(patterns, ","))
	return hex.EncodeToString(h.Sum(nil))
}

// buildGlobalProfileSpec assembles the VdiProfile.spec payload for the
// reserved global profile from operator-console input (Story 7.5, Task 6).
// A nil boolean session option (clipboardEnabled, the four Selkies options or
// recordingEnabled) or a non-positive/empty field is omitted entirely rather
// than written as an explicit zero value, preserving the *bool / "unset"
// semantics the resolution chain depends on.
func buildGlobalProfileSpec(
	clipboardEnabled, printingEnabled, microphoneEnabled, webcamEnabled, audioEnabled, recordingEnabled *bool,
	autoApproveMaxSizeBytes int64,
	sensitiveFilePatterns []string,
) map[string]interface{} {
	// image/displayName/description/defaultResources are required by the
	// VdiProfile CRD schema (deploy/crds/vdiprofiles.yaml) even though the
	// global profile is never used to boot a VM - documented sentinel
	// values, per Task 2's spec.
	spec := map[string]interface{}{
		"image":       "n/a",
		"displayName": "Politiques globales",
		"description": "Politique GPO globale appliquée à toutes les sessions VDI, sauf surcharge par le profil d'image (Story 7.5).",
		"defaultResources": map[string]interface{}{
			"cpu": "0",
			"ram": "0",
		},
	}
	writeBool := func(key string, value *bool) {
		if value != nil {
			spec[key] = *value
		}
	}
	writeBool("clipboardEnabled", clipboardEnabled)
	writeBool("printingEnabled", printingEnabled)
	writeBool("microphoneEnabled", microphoneEnabled)
	writeBool("webcamEnabled", webcamEnabled)
	writeBool("audioEnabled", audioEnabled)
	writeBool("recordingEnabled", recordingEnabled)
	if autoApproveMaxSizeBytes >= 0 {
		spec["autoApproveMaxSizeBytes"] = autoApproveMaxSizeBytes
	}
	if len(sensitiveFilePatterns) > 0 {
		spec["sensitiveFilePatterns"] = sensitiveFilePatterns
	}
	return spec
}

// upsertGlobalProfile creates or replaces the reserved global VdiProfile,
// dual-mode like every other handler in this package (modeled on
// secret_handler.go's CreateUserSecret Get-then-Update-or-Create pattern,
// adapted for VdiProfile's cluster scope). Uses RetryOnConflict to handle
// concurrent GPO edits from multiple operators (Story 7.5 review fix #6).
func upsertGlobalProfile(ctx context.Context, spec map[string]interface{}) error {
	if DynamicClient != nil {
		obj := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiProfile",
				"metadata": map[string]interface{}{
					"name": GlobalProfileName,
				},
				"spec": spec,
			},
		}

		return retry.RetryOnConflict(retry.DefaultRetry, func() error {
			existing, err := DynamicClient.Resource(ProfileGVR).Get(ctx, GlobalProfileName, metav1.GetOptions{})
			if err == nil {
				obj.SetResourceVersion(existing.GetResourceVersion())
				_, err = DynamicClient.Resource(ProfileGVR).Update(ctx, obj, metav1.UpdateOptions{})
				return err
			}
			if !apierrors.IsNotFound(err) {
				return err
			}
			_, err = DynamicClient.Resource(ProfileGVR).Create(ctx, obj, metav1.CreateOptions{})
			return err
		})
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	store.profiles[GlobalProfileName] = spec
	return nil
}
