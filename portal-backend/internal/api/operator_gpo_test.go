package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// gpoOperatorRequest mirrors size_profile_test.go's sizeProfileCRUDRequest:
// local-mode mock-token auth, an operator allowlist of "subjects".
func gpoOperatorRequest(t *testing.T, method, path string, body []byte, subjects string) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", subjects)
	ClearMockStore()
	// ClearMockStore does not reset store.profiles (by design), so a global
	// profile seeded by a prior test (e.g. gpo_test.go) would persist and
	// shadow the built-in default these tests expect.
	delete(store.profiles, GlobalProfileName)
	r := SetupRouter()
	var req *http.Request
	if body != nil {
		req, _ = http.NewRequest(method, path, bytes.NewBuffer(body))
	} else {
		req, _ = http.NewRequest(method, path, nil)
	}
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestOperatorGPO_NonOperatorIs403(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodGet, "/api/v1/operator/gpo", nil, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-operator GET, got %d (%s)", w.Code, w.Body.String())
	}

	w2 := gpoOperatorRequest(t, http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"clipboardEnabled":true,"autoApproveMaxSizeBytes":1024}`), "")
	if w2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-operator PUT, got %d", w2.Code)
	}

	w3 := gpoOperatorRequest(t, http.MethodGet, "/api/v1/operator/gpo/sync-state", nil, "")
	if w3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-operator sync-state, got %d", w3.Code)
	}
}

func TestOperatorGPO_GetReturnsBuiltInDefaultWhenUnset(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodGet, "/api/v1/operator/gpo", nil, "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			ClipboardEnabled        bool     `json:"clipboardEnabled"`
			AutoApproveMaxSizeBytes int64    `json:"autoApproveMaxSizeBytes"`
			SensitiveFilePatterns   []string `json:"sensitiveFilePatterns"`
			PolicyHash              string   `json:"policyHash"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if !resp.Data.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = false, want true (built-in default)")
	}
	if resp.Data.AutoApproveMaxSizeBytes != DefaultAutoApproveMaxSizeBytes {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want %d", resp.Data.AutoApproveMaxSizeBytes, DefaultAutoApproveMaxSizeBytes)
	}
	if resp.Data.SensitiveFilePatterns == nil {
		t.Errorf("SensitiveFilePatterns = nil, want empty slice (not omitted)")
	}
	if len(resp.Data.PolicyHash) != 64 {
		t.Errorf("PolicyHash length = %d, want 64", len(resp.Data.PolicyHash))
	}
}

func TestOperatorGPO_NegativeThreshold400WritesNothing(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"clipboardEnabled":true,"autoApproveMaxSizeBytes":-1}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative threshold, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["error"]["code"] != "INVALID_PARAMETERS" {
		t.Fatalf("expected INVALID_PARAMETERS, got %v", resp["error"])
	}
	store.mu.RLock()
	_, exists := store.profiles[GlobalProfileName]
	store.mu.RUnlock()
	if exists {
		t.Fatalf("global profile was written despite invalid payload")
	}
}

func TestOperatorGPO_ThresholdAbove10GiB400WritesNothing(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"clipboardEnabled":true,"autoApproveMaxSizeBytes":10737418241}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for threshold above 10 GiB, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["error"]["code"] != "INVALID_PARAMETERS" {
		t.Fatalf("expected INVALID_PARAMETERS, got %v", resp["error"])
	}
	store.mu.RLock()
	_, exists := store.profiles[GlobalProfileName]
	store.mu.RUnlock()
	if exists {
		t.Fatalf("global profile was written despite invalid payload")
	}
}

func TestOperatorGPO_NonIntegerThreshold400(t *testing.T) {
	w := gpoOperatorRequest(t, http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"clipboardEnabled":true,"autoApproveMaxSizeBytes":"not-a-number"}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-integer threshold, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestOperatorGPO_PutGetRoundTripChangesHash(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()
	r := SetupRouter()

	do := func(method, path string, body []byte) *httptest.ResponseRecorder {
		var req *http.Request
		if body != nil {
			req, _ = http.NewRequest(method, path, bytes.NewBuffer(body))
		} else {
			req, _ = http.NewRequest(method, path, nil)
		}
		req.Header.Set("Authorization", "Bearer mock-token-brice")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	type dataEnvelope struct {
		Data struct {
			ClipboardEnabled        bool     `json:"clipboardEnabled"`
			AutoApproveMaxSizeBytes int64    `json:"autoApproveMaxSizeBytes"`
			SensitiveFilePatterns   []string `json:"sensitiveFilePatterns"`
			PolicyHash              string   `json:"policyHash"`
		} `json:"data"`
	}

	wGet1 := do(http.MethodGet, "/api/v1/operator/gpo", nil)
	var before dataEnvelope
	_ = json.Unmarshal(wGet1.Body.Bytes(), &before)

	wPut := do(http.MethodPut, "/api/v1/operator/gpo",
		[]byte(`{"clipboardEnabled":false,"autoApproveMaxSizeBytes":2048,"sensitiveFilePatterns":["*.pem","*.key"]}`))
	if wPut.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT, got %d (%s)", wPut.Code, wPut.Body.String())
	}
	var after dataEnvelope
	_ = json.Unmarshal(wPut.Body.Bytes(), &after)

	if after.Data.PolicyHash == before.Data.PolicyHash {
		t.Fatalf("policyHash did not change after PUT")
	}
	if after.Data.ClipboardEnabled {
		t.Errorf("ClipboardEnabled = true, want false after PUT")
	}
	if after.Data.AutoApproveMaxSizeBytes != 2048 {
		t.Errorf("AutoApproveMaxSizeBytes = %d, want 2048", after.Data.AutoApproveMaxSizeBytes)
	}
	if len(after.Data.SensitiveFilePatterns) != 2 {
		t.Errorf("SensitiveFilePatterns = %v, want 2 entries", after.Data.SensitiveFilePatterns)
	}

	wGet2 := do(http.MethodGet, "/api/v1/operator/gpo", nil)
	var confirmed dataEnvelope
	_ = json.Unmarshal(wGet2.Body.Bytes(), &confirmed)
	if confirmed.Data.PolicyHash != after.Data.PolicyHash {
		t.Fatalf("GET after PUT returned a different hash: got %s, want %s", confirmed.Data.PolicyHash, after.Data.PolicyHash)
	}
}

func TestOperatorGPO_SyncState_MockMode(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()

	store.mu.Lock()
	store.sessions["vdi-abc/desktop-1"] = map[string]interface{}{
		"id": "desktop-1", "user": "alice", "status": "Running",
		"lastActiveTime": "2026-08-06T10:00:00Z", "appliedPolicyHash": "deadbeef",
		"policySyncedAt": "2026-08-06T10:00:05Z",
	}
	store.mu.Unlock()

	r := SetupRouter()
	req, _ := http.NewRequest(http.MethodGet, "/api/v1/operator/gpo/sync-state", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}

	var resp struct {
		Data struct {
			Sessions []struct {
				Namespace         string `json:"namespace"`
				User              string `json:"user"`
				Name              string `json:"name"`
				State             string `json:"state"`
				LastActiveTime    string `json:"lastActiveTime"`
				AppliedPolicyHash string `json:"appliedPolicyHash"`
				PolicySyncedAt    string `json:"policySyncedAt"`
			} `json:"sessions"`
			PolicyHash string `json:"policyHash"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if len(resp.Data.Sessions) != 1 {
		t.Fatalf("expected 1 session row, got %d", len(resp.Data.Sessions))
	}
	row := resp.Data.Sessions[0]
	if row.Namespace != "vdi-abc" || row.Name != "desktop-1" || row.User != "alice" {
		t.Errorf("unexpected row identity: %+v", row)
	}
	if row.State != "Running" || row.AppliedPolicyHash != "deadbeef" {
		t.Errorf("unexpected row state: %+v", row)
	}
	if len(resp.Data.PolicyHash) != 64 {
		t.Errorf("PolicyHash length = %d, want 64", len(resp.Data.PolicyHash))
	}
}

func TestOperatorGPO_SyncState_LiveMode(t *testing.T) {
	session := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vdi.corp.internal/v1alpha1",
		"kind":       "VdiSession",
		"metadata": map[string]interface{}{
			"name":      "desktop-2",
			"namespace": "vdi-xyz",
		},
		"spec": map[string]interface{}{
			"user":        "bob",
			"profileName": "cuda-python-scientific",
		},
		"status": map[string]interface{}{
			"status": "Running",
		},
	}}
	_, cleanup := newAgentFakeClient(session)
	defer cleanup()

	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")

	r := SetupRouter()
	req, _ := http.NewRequest(http.MethodGet, "/api/v1/operator/gpo/sync-state", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}

	var resp struct {
		Data struct {
			Sessions []struct {
				Namespace string `json:"namespace"`
				User      string `json:"user"`
				Name      string `json:"name"`
				State     string `json:"state"`
			} `json:"sessions"`
			PolicyHash string `json:"policyHash"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if len(resp.Data.Sessions) != 1 {
		t.Fatalf("expected 1 session row, got %d", len(resp.Data.Sessions))
	}
	row := resp.Data.Sessions[0]
	if row.Namespace != "vdi-xyz" || row.Name != "desktop-2" || row.User != "bob" || row.State != "Running" {
		t.Errorf("unexpected row: %+v", row)
	}
}
