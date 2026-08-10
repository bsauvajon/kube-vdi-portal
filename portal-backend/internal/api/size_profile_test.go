package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/pkg/gvr"
)

// sizeProfileObject builds a VdiSizeProfile CR for the fake client.
func sizeProfileObject(name, displayName, cpu, ram, gpu string, order int) *unstructured.Unstructured {
	spec := map[string]interface{}{
		"displayName": displayName,
		"cpu":         cpu,
		"ram":         ram,
	}
	if gpu != "" {
		spec["gpu"] = gpu
	}
	if order != 0 {
		spec["order"] = int64(order)
	}
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSizeProfile",
			"metadata":   map[string]interface{}{"name": name},
			"spec":       spec,
		},
	}
}

// newSizeProfileFakeClient installs a fake dynamic client with the size-profile
// (and session, for the CRUD in-use guard) resources registered.
func newSizeProfileFakeClient(t *testing.T, objects ...runtime.Object) *fake.FakeDynamicClient {
	t.Helper()
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		SizeProfileGVR: "VdiSizeProfileList",
		gvr.Session:    "VdiSessionList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
	old := DynamicClient
	DynamicClient = client
	t.Cleanup(func() { DynamicClient = old })
	return client
}

// ---------------------------------------------------------------------------
// Resolver unit tests (Task 2)
// ---------------------------------------------------------------------------

func TestResolveTier_MockModeBuiltin(t *testing.T) {
	prevDynamicClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = prevDynamicClient })
	ClearMockStore()

	tests := []struct {
		tier      string
		wantCPU   string
		wantRAM   string
		wantGPU   string
		wantCanon string
	}{
		{"Light", "1", "2Gi", "", "light"},
		{"standard", "2", "4Gi", "", "standard"},
		{"Gpu", "4", "8Gi", "1", "gpu"},
		{"gpu", "4", "8Gi", "1", "gpu"},
		{"GPU", "4", "8Gi", "1", "gpu"},
		{"  standard  ", "2", "4Gi", "", "standard"},
	}
	for _, tt := range tests {
		res, canon, err := ResolveTier(context.Background(), tt.tier)
		if err != nil {
			t.Fatalf("ResolveTier(%q) unexpected error: %v", tt.tier, err)
		}
		if res.CPU != tt.wantCPU || res.RAM != tt.wantRAM || res.GPU != tt.wantGPU {
			t.Errorf("ResolveTier(%q) resources = %+v, want CPU=%s RAM=%s GPU=%s", tt.tier, res, tt.wantCPU, tt.wantRAM, tt.wantGPU)
		}
		if canon != tt.wantCanon {
			t.Errorf("ResolveTier(%q) canonical = %q, want %q", tt.tier, canon, tt.wantCanon)
		}
	}
}

func TestResolveTier_UnknownTier(t *testing.T) {
	prevDynamicClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = prevDynamicClient })
	ClearMockStore()
	if _, _, err := ResolveTier(context.Background(), "SuperMegaGPU"); err != ErrUnknownTier {
		t.Fatalf("expected ErrUnknownTier, got %v", err)
	}
}

func TestResolveTier_LiveHitUsesSeededCR(t *testing.T) {
	newSizeProfileFakeClient(t,
		sizeProfileObject("light", "Light", "1", "2Gi", "", 1),
		sizeProfileObject("standard", "Standard", "2", "4Gi", "", 2),
		sizeProfileObject("gpu", "GPU", "4", "8Gi", "1", 3),
	)

	// An operator edits `gpu` to 16 CPU (AC2) — the very next resolve must
	// pick it up with NO cache/informer.
	client := DynamicClient
	gpuCR, _ := client.Resource(SizeProfileGVR).Get(context.Background(), "gpu", metav1.GetOptions{})
	_ = unstructured.SetNestedField(gpuCR.Object, "16", "spec", "cpu")
	_, _ = client.Resource(SizeProfileGVR).Update(context.Background(), gpuCR, metav1.UpdateOptions{})

	res, canon, err := ResolveTier(context.Background(), "GPU")
	if err != nil {
		t.Fatalf("ResolveTier(GPU) unexpected error: %v", err)
	}
	if res.CPU != "16" {
		t.Errorf("expected edited CPU 16, got %q", res.CPU)
	}
	if res.RAM != "8Gi" || res.GPU != "1" {
		t.Errorf("unexpected RAM/GPU: %+v", res)
	}
	if canon != "gpu" {
		t.Errorf("expected canonical gpu, got %q", canon)
	}
}

func TestResolveTier_LiveNotFoundFallsBackToBuiltin(t *testing.T) {
	// Empty fake client — the CRD/CRs don't exist, like a fresh cluster that
	// applied the CRD but not the seed manifests. Must fall back to built-in.
	newSizeProfileFakeClient(t)

	res, _, err := ResolveTier(context.Background(), "standard")
	if err != nil {
		t.Fatalf("expected fallback, got error %v", err)
	}
	if res.CPU != "2" || res.RAM != "4Gi" {
		t.Errorf("expected builtin 2/4Gi, got %+v", res)
	}
}

// ---------------------------------------------------------------------------
// GET /api/v1/size-profiles (Task 4)
// ---------------------------------------------------------------------------

func TestGetSizeProfiles_MockServesBuiltinTable(t *testing.T) {
	prevDynamicClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = prevDynamicClient })
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/size-profiles", nil)
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	items := resp["data"].([]interface{})
	if len(items) != 3 {
		t.Fatalf("expected 3 builtin size profiles, got %d", len(items))
	}
	// Sorted by order then name: light, standard, gpu.
	first := items[0].(map[string]interface{})
	if first["name"] != "light" || first["cpu"] != "1" || first["ram"] != "2Gi" {
		t.Errorf("unexpected first profile: %v", first)
	}
}

func TestGetSizeProfiles_LiveListsCRs(t *testing.T) {
	newSizeProfileFakeClient(t,
		sizeProfileObject("standard", "Standard", "2", "4Gi", "", 1),
		sizeProfileObject("light", "Light", "1", "2Gi", "", 2),
	)
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/size-profiles", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	items := resp["data"].([]interface{})
	if len(items) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(items))
	}
	// order 1 = standard, order 2 = light.
	if items[0].(map[string]interface{})["name"] != "standard" {
		t.Errorf("expected standard first (order 1), got %v", items[0])
	}
}

// ---------------------------------------------------------------------------
// Session creation legacy values regression guard (Task 9)
// ---------------------------------------------------------------------------

// createSessionMock creates a mock-mode session and returns the stored resources.
func createSessionMock(t *testing.T, name, tier string) (map[string]interface{}, int) {
	t.Helper()
	r := SetupRouter()
	body, _ := json.Marshal(map[string]string{
		"name":         name,
		"profileName":  "golang-dev-standard",
		"resourceTier": tier,
	})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	store.mu.RLock()
	sess := copyMap(store.sessions[HashUserNamespace("alex")+"/"+name])
	store.mu.RUnlock()
	res, _ := sess["resources"].(map[string]interface{})
	return res, w.Code
}

// The important regression guard: creating a session at each of the three
// tiers must produce exactly the same resources as before the migration.
func TestCreateVdiSession_TierValuesMatchLegacy(t *testing.T) {
	prevDynamicClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = prevDynamicClient })
	ClearMockStore()

	tests := []struct {
		tier string
		cpu  string
		ram  string
		gpu  string
	}{
		{"Light", "1", "2Gi", ""},
		{"Standard", "2", "4Gi", ""},
		{"GPU", "4", "8Gi", "1"},
		// case variants must resolve to the same values (AC5)
		{"light", "1", "2Gi", ""},
		{"Gpu", "4", "8Gi", "1"},
	}
	for i, tt := range tests {
		res, code := createSessionMock(t, fmt.Sprintf("sess-%d-%d", i, len(tt.cpu)), tt.tier)
		if code != http.StatusCreated {
			t.Fatalf("tier %q: expected 201, got %d", tt.tier, code)
		}
		if res["cpu"] != tt.cpu || res["ram"] != tt.ram || res["gpu"] != tt.gpu {
			t.Errorf("tier %q: got resources %v, want cpu=%s ram=%s gpu=%s", tt.tier, res, tt.cpu, tt.ram, tt.gpu)
		}
	}
}

func TestCreateVdiSession_UnknownTier400(t *testing.T) {
	prevDynamicClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = prevDynamicClient })
	ClearMockStore()
	res, code := createSessionMock(t, "bad-tier", "SuperMegaGPU")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown tier, got %d", code)
	}
	if v, _ := res["cpu"].(string); v != "" {
		t.Errorf("expected no resources written, got cpu=%q", v)
	}
}

// ---------------------------------------------------------------------------
// Operator CRUD (Task 5 / AC3 / AC6)
// ---------------------------------------------------------------------------

// buildOperatorRouter builds a router with the operator routes fail-open for a
// give allowlist (empty = fail-closed).
func sizeProfileCRUDRequest(t *testing.T, method, path string, body []byte, subjects string) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", subjects)
	ClearMockStore()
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

func TestOperatorSizeProfiles_NonOperatorIs403(t *testing.T) {
	// No allowlist → fail closed; a regular user token must hit 403 (AC6).
	w := sizeProfileCRUDRequest(t, http.MethodGet, "/api/v1/operator/size-profiles", nil, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-operator, got %d (%s)", w.Code, w.Body.String())
	}

	w2 := sizeProfileCRUDRequest(t, http.MethodPost, "/api/v1/operator/size-profiles",
		[]byte(`{"name":"huge","displayName":"Huge","cpu":"16","ram":"32Gi"}`), "")
	if w2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-operator POST, got %d", w2.Code)
	}
}

func TestOperatorSizeProfiles_InvalidQuantity400(t *testing.T) {
	w := sizeProfileCRUDRequest(t, http.MethodPost, "/api/v1/operator/size-profiles",
		[]byte(`{"name":"huge","displayName":"Huge","cpu":"lots","ram":"4Gi"}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cpu quantity, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["error"]["code"] != "INVALID_PARAMETERS" {
		t.Fatalf("expected INVALID_PARAMETERS, got %v", resp["error"])
	}
}

func TestOperatorSizeProfiles_NegativeGPU400(t *testing.T) {
	w := sizeProfileCRUDRequest(t, http.MethodPost, "/api/v1/operator/size-profiles",
		[]byte(`{"name":"huge","displayName":"Huge","cpu":"4","ram":"8Gi","gpu":"-2"}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative gpu, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestOperatorSizeProfiles_CreateUpdateRoundTrip(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()
	r := SetupRouter()

	do := func(method, path string, body interface{}) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, path, bytes.NewBuffer(raw))
		req.Header.Set("Authorization", "Bearer mock-token-brice")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// Create
	w := do(http.MethodPost, "/api/v1/operator/size-profiles",
		map[string]interface{}{"name": "huge", "displayName": "Huge", "cpu": "16", "ram": "32Gi", "gpu": "2", "order": 4})
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
	}

	// Update existing name
	w2 := do(http.MethodPut, "/api/v1/operator/size-profiles/huge",
		map[string]interface{}{"displayName": "Huge 2", "cpu": "24", "ram": "48Gi", "gpu": "2", "order": 4})
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 on update, got %d (%s)", w2.Code, w2.Body.String())
	}
	var resp map[string]map[string]interface{}
	_ = json.Unmarshal(w2.Body.Bytes(), &resp)
	data := resp["data"]
	if data["cpu"] != "24" || data["displayName"] != "Huge 2" {
		t.Errorf("unexpected updated row: %v", data)
	}

	// List via API must include the new profile.
	w3 := do(http.MethodGet, "/api/v1/operator/size-profiles", nil)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", w3.Code)
	}
	var listResp map[string]interface{}
	_ = json.Unmarshal(w3.Body.Bytes(), &listResp)
	rows := listResp["data"].([]interface{})
	found := false
	for _, r := range rows {
		row := r.(map[string]interface{})
		if row["name"] == "huge" {
			found = true
			if row["cpu"] != "24" {
				t.Errorf("expected cpu 24, got %q", row["cpu"])
			}
		}
	}
	if !found {
		t.Error("expected created profile 'huge' in operator list")
	}
}

func TestOperatorSizeProfiles_DeleteInUse409(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()
	r := SetupRouter()

	// Seed a session referencing the "gpu" tier.
	body, _ := json.Marshal(map[string]string{
		"name": "gpu-session", "profileName": "golang-dev-standard", "resourceTier": "GPU",
	})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("failed to seed session: %d", w.Code)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, "/api/v1/operator/size-profiles/gpu", nil)
	delReq.Header.Set("Authorization", "Bearer mock-token-brice")
	wDel := httptest.NewRecorder()
	r.ServeHTTP(wDel, delReq)
	if wDel.Code != http.StatusConflict {
		t.Fatalf("expected 409 SIZE_PROFILE_IN_USE, got %d (%s)", wDel.Code, wDel.Body.String())
	}
	var resp map[string]map[string]string
	_ = json.Unmarshal(wDel.Body.Bytes(), &resp)
	if resp["error"]["code"] != "SIZE_PROFILE_IN_USE" {
		t.Fatalf("expected SIZE_PROFILE_IN_USE, got %v", resp["error"])
	}
}

// liveOperatorRequest sends an operator request against the installed fake
// client with a mock operator identity (AC6: prove the operator routes are
// reachable when the identity is authorised).
func liveOperatorRequest(t *testing.T, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()
	r := SetupRouter()
	req, _ := http.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestOperatorSizeProfiles_DeleteLiveUnused(t *testing.T) {
	newSizeProfileFakeClient(t,
		sizeProfileObject("light", "Light", "1", "2Gi", "", 1),
	)
	client := DynamicClient

	wDel := liveOperatorRequest(t, http.MethodDelete, "/api/v1/operator/size-profiles/light")
	if wDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete of unused tier, got %d (%s)", wDel.Code, wDel.Body.String())
	}
	if _, err := client.Resource(SizeProfileGVR).Get(context.Background(), "light", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("expected light deleted, got err=%v", err)
	}
}

// TestOperatorSizeProfiles_LiveUseGuard checks the cross-namespace in-use guard
// in live mode: a session referencing the tier blocks deletion.
func TestOperatorSizeProfiles_LiveUseGuard(t *testing.T) {
	namespace := HashUserNamespace("alex")
	sess := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata":   map[string]interface{}{"name": "probe", "namespace": namespace},
			"spec": map[string]interface{}{
				"resourceTier": "GPU",
				"resources":    map[string]interface{}{"cpu": "4", "ram": "8Gi", "gpu": "1"},
			},
		},
	}
	newSizeProfileFakeClient(t,
		sess,
		sizeProfileObject("gpu", "GPU", "4", "8Gi", "1", 1),
	)

	wDel := liveOperatorRequest(t, http.MethodDelete, "/api/v1/operator/size-profiles/gpu")
	if wDel.Code != http.StatusConflict {
		t.Fatalf("expected 409 SIZE_PROFILE_IN_USE in live mode, got %d (%s)", wDel.Code, wDel.Body.String())
	}
}

// ---------------------------------------------------------------------------
// 2nd-pass review fixes — regression guards
// ---------------------------------------------------------------------------

// TestOperatorSizeProfiles_ValidationForms pins the exact accept/reject set of
// validateSizeProfile. The rejected CPU and RAM forms are the ones that parse as
// Kubernetes quantities but are either mis-parsed by parseCpuCores or refused by
// the CRD schema — accepting them would produce a silently wrong VM size or a
// 500 where AC3 requires a 400.
func TestOperatorSizeProfiles_ValidationForms(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantOK  bool
	}{
		{"integer cpu", `{"name":"t","displayName":"T","cpu":"4","ram":"8Gi"}`, true},
		{"decimal cpu", `{"name":"t","displayName":"T","cpu":"2.5","ram":"8Gi"}`, true},
		{"milli cpu", `{"name":"t","displayName":"T","cpu":"500m","ram":"8Gi"}`, true},
		// parseCpuCores falls through every branch on "2.5m" and returns 4.
		{"decimal milli cpu", `{"name":"t","displayName":"T","cpu":"2.5m","ram":"8Gi"}`, false},
		{"exponent cpu", `{"name":"t","displayName":"T","cpu":"1e3","ram":"8Gi"}`, false},
		{"cpu above bound", `{"name":"t","displayName":"T","cpu":"128","ram":"8Gi"}`, false},
		// Decimal SI suffixes are valid quantities but rejected by the CRD.
		{"decimal si ram", `{"name":"t","displayName":"T","cpu":"4","ram":"8G"}`, false},
		// A bare number is a byte count, not gibibytes.
		{"suffixless ram", `{"name":"t","displayName":"T","cpu":"4","ram":"8"}`, false},
		{"ram below floor", `{"name":"t","displayName":"T","cpu":"4","ram":"4Ki"}`, false},
		{"ram above bound", `{"name":"t","displayName":"T","cpu":"4","ram":"512Gi"}`, false},
		// gpu "0" would still pin the VM to a GPU node (controller tests gpu != "").
		{"zero gpu", `{"name":"t","displayName":"T","cpu":"4","ram":"8Gi","gpu":"0"}`, false},
		{"padded gpu", `{"name":"t","displayName":"T","cpu":"4","ram":"8Gi","gpu":"007"}`, false},
		{"positive gpu", `{"name":"t","displayName":"T","cpu":"4","ram":"8Gi","gpu":"2"}`, true},
		{"negative order", `{"name":"t","displayName":"T","cpu":"4","ram":"8Gi","order":-5}`, false},
		// Larger than the CRD's int32 `order` field.
		{"order overflow", `{"name":"t","displayName":"T","cpu":"4","ram":"8Gi","order":3000000000}`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := sizeProfileCRUDRequest(t, http.MethodPost, "/api/v1/operator/size-profiles", []byte(tc.payload), "brice")
			if tc.wantOK && w.Code != http.StatusCreated {
				t.Fatalf("expected 201, got %d (%s)", w.Code, w.Body.String())
			}
			if !tc.wantOK {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
				}
				var resp map[string]map[string]string
				_ = json.Unmarshal(w.Body.Bytes(), &resp)
				if resp["error"]["code"] != "INVALID_PARAMETERS" {
					t.Fatalf("expected INVALID_PARAMETERS, got %v", resp["error"])
				}
			}
		})
	}
}

// TestOperatorSizeProfiles_UpdateRejectsRename guards against a PUT silently
// dropping a body name that disagrees with the path.
func TestOperatorSizeProfiles_UpdateRejectsRename(t *testing.T) {
	w := sizeProfileCRUDRequest(t, http.MethodPut, "/api/v1/operator/size-profiles/light",
		[]byte(`{"name":"renamed","displayName":"Light","cpu":"1","ram":"2Gi"}`), "brice")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on name mismatch, got %d (%s)", w.Code, w.Body.String())
	}

	// The same body without a name is a normal update.
	wOK := sizeProfileCRUDRequest(t, http.MethodPut, "/api/v1/operator/size-profiles/light",
		[]byte(`{"displayName":"Light","cpu":"1","ram":"2Gi"}`), "brice")
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 without a body name, got %d (%s)", wOK.Code, wOK.Body.String())
	}
}

// TestOperatorSizeProfiles_DeleteMissingIs404Mock mirrors the live branch: a
// profile that does not exist is a 404 even when a stale session still
// references its name.
func TestOperatorSizeProfiles_DeleteMissingIs404Mock(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	ClearMockStore()

	store.mu.Lock()
	store.sessions["stale"] = map[string]interface{}{"resourceTier": "oldtier"}
	store.mu.Unlock()

	r := SetupRouter()
	req, _ := http.NewRequest(http.MethodDelete, "/api/v1/operator/size-profiles/oldtier", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a profile that does not exist, got %d (%s)", w.Code, w.Body.String())
	}
}

// TestOperatorSizeProfiles_LiveUseGuardLegacyStatus covers sessions created
// before resourceTier was promoted to spec: they carry it only under status and
// must still block deletion of their tier.
func TestOperatorSizeProfiles_LiveUseGuardLegacyStatus(t *testing.T) {
	namespace := HashUserNamespace("alex")
	legacy := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata":   map[string]interface{}{"name": "legacy", "namespace": namespace},
			"spec": map[string]interface{}{
				"resources": map[string]interface{}{"cpu": "4", "ram": "8Gi", "gpu": "1"},
			},
			"status": map[string]interface{}{"resourceTier": "GPU"},
		},
	}
	newSizeProfileFakeClient(t, legacy, sizeProfileObject("gpu", "GPU", "4", "8Gi", "1", 3))

	w := liveOperatorRequest(t, http.MethodDelete, "/api/v1/operator/size-profiles/gpu")
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for a legacy status-only session, got %d (%s)", w.Code, w.Body.String())
	}
}

// TestListSizeProfiles_LiveEmptyFallsBackToBuiltin covers Decision 2: a cluster
// with the CRD applied but no seeds must not render an empty portal, because
// ResolveTier still resolves the built-in tiers there.
func TestListSizeProfiles_LiveEmptyFallsBackToBuiltin(t *testing.T) {
	newSizeProfileFakeClient(t)

	rows, err := ListSizeProfiles(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rows) != len(builtinSizeProfiles) {
		t.Fatalf("expected the %d built-in tiers, got %d", len(builtinSizeProfiles), len(rows))
	}

	// availableTierNames must agree, otherwise the 400 message advertises tiers
	// the portal does not list (or none at all).
	names := availableTierNames(context.Background())
	if len(names) != len(builtinSizeProfiles) {
		t.Fatalf("expected %d available tier names, got %v", len(builtinSizeProfiles), names)
	}
}

// TestResolveTier_CanonicalIsReResolvable is the invariant behind writing the CR
// name (not the displayName) into VdiSession.spec.resourceTier: whatever tier
// name a session carries must resolve back to the same resources.
func TestResolveTier_CanonicalIsReResolvable(t *testing.T) {
	newSizeProfileFakeClient(t,
		sizeProfileObject("xl", "Très grand", "16", "64Gi", "", 4),
	)

	res, canonical, err := ResolveTier(context.Background(), "XL")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if canonical != "xl" {
		t.Fatalf("expected canonical 'xl' (the CR name), got %q", canonical)
	}

	again, canonicalAgain, err := ResolveTier(context.Background(), canonical)
	if err != nil {
		t.Fatalf("canonical tier %q is not re-resolvable: %v", canonical, err)
	}
	if again != res || canonicalAgain != canonical {
		t.Fatalf("re-resolution diverged: %+v/%q vs %+v/%q", again, canonicalAgain, res, canonical)
	}
}

// TestResolveTier_NameGuard checks that a name the API server could not accept
// is rejected as an unknown tier (400) rather than reaching Get and surfacing as
// a 500, while a dotted name — legal for a cluster-scoped CR — still resolves.
func TestResolveTier_NameGuard(t *testing.T) {
	newSizeProfileFakeClient(t,
		sizeProfileObject("gpu.large", "GPU Large", "8", "16Gi", "2", 5),
	)

	for _, bad := range []string{"", "   ", "Not A Name", "bad_tier"} {
		if _, _, err := ResolveTier(context.Background(), bad); !errors.Is(err, ErrUnknownTier) {
			t.Errorf("ResolveTier(%q): expected ErrUnknownTier, got %v", bad, err)
		}
	}

	res, canonical, err := ResolveTier(context.Background(), "GPU.Large")
	if err != nil {
		t.Fatalf("dotted CR name should resolve, got %v", err)
	}
	if canonical != "gpu.large" || res.CPU != "8" {
		t.Fatalf("unexpected resolution: %+v / %q", res, canonical)
	}
}

// TestSortSizeProfileRows_ZerosLast pins the ordering rule shared by the user
// portal and the operator console: an unset order sorts last, never first.
func TestSortSizeProfileRows_ZerosLast(t *testing.T) {
	rows := []SizeProfileRow{
		{Name: "unset", Order: 0},
		{Name: "third", Order: 3},
		{Name: "another-unset", Order: 0},
		{Name: "first", Order: 1},
	}
	sortSizeProfileRows(rows)

	got := []string{rows[0].Name, rows[1].Name, rows[2].Name, rows[3].Name}
	want := []string{"first", "third", "another-unset", "unset"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected order: got %v, want %v", got, want)
		}
	}

	opRows := []operatorSizeProfileRow{{Name: "unset", Order: 0}, {Name: "first", Order: 1}}
	sortOperatorSizeProfileRows(opRows)
	if opRows[0].Name != "first" {
		t.Fatalf("operator listing disagrees with the user listing: %v", opRows)
	}
}
