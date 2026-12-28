package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// --- Chantier 3 : recordingEnabled côté console opérateur ---

func TestOperatorGPO_GetExposesRecordingEnabledResolved(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)

	r := SetupRouter()
	req, _ := http.NewRequest(http.MethodGet, "/api/v1/operator/gpo", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			RecordingEnabled bool `json:"recordingEnabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if !resp.Data.RecordingEnabled {
		t.Error("RecordingEnabled = false, want true (built-in default)")
	}
}

func TestOperatorGPO_PutRoundTripsRecordingEnabled(t *testing.T) {
	for _, want := range []bool{false, true} {
		t.Setenv("OIDC_JWKS_URL", "")
		t.Setenv("OIDC_OPERATOR_GROUP", "")
		t.Setenv("OPERATOR_EMAILS", "")
		t.Setenv("OPERATOR_SUBJECTS", "brice")
		ClearMockStore()
		delete(store.profiles, GlobalProfileName)

		r := SetupRouter()
		body := fmt.Sprintf(`{"clipboardEnabled":true,"recordingEnabled":%t,"autoApproveMaxSizeBytes":1024}`, want)
		req, _ := http.NewRequest(http.MethodPut, "/api/v1/operator/gpo", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer mock-token-brice")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("recordingEnabled=%v: expected 200, got %d (%s)", want, w.Code, w.Body.String())
		}
		var resp struct {
			Data struct {
				RecordingEnabled bool `json:"recordingEnabled"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Data.RecordingEnabled != want {
			t.Errorf("PUT response recordingEnabled = %v, want %v", resp.Data.RecordingEnabled, want)
		}

		store.mu.RLock()
		got, ok := store.profiles[GlobalProfileName]["recordingEnabled"].(bool)
		store.mu.RUnlock()
		if !ok || got != want {
			t.Errorf("global spec recordingEnabled = %v (ok=%v), want %v", got, ok, want)
		}
	}
}

func TestOperatorGPO_PutNullRecordingEnabledLeavesItUnset(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"clipboardEnabled":true,"recordingEnabled":null,"autoApproveMaxSizeBytes":1024}`), "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	store.mu.RLock()
	got := store.profiles[GlobalProfileName]
	store.mu.RUnlock()
	if _, exists := got["recordingEnabled"]; exists {
		t.Errorf("global spec recordingEnabled = %v, want absent (null/omitted)", got["recordingEnabled"])
	}
}

func TestOperatorGPO_NonBooleanRecordingEnabled400(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"recordingEnabled":"yes"}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	store.mu.RLock()
	_, exists := store.profiles[GlobalProfileName]
	store.mu.RUnlock()
	if exists {
		t.Fatal("global profile was written despite invalid payload")
	}
}
