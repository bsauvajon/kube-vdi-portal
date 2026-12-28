package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/controllers"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/gvr"
)

func newAgentFakeClient(objects ...runtime.Object) (*fake.FakeDynamicClient, func()) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvr.Session:             "VdiSessionList",
		ProfileGVR:              "VdiProfileList",
		controllers.BatchJobGVR: "VdiBatchJobList",
		schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}: "SecretList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
	old := DynamicClient
	DynamicClient = client
	return client, func() { DynamicClient = old }
}

func agentSecretObject(namespace, sessionName, value string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      sessionName + agentCredentialSecretSuffix,
				"namespace": namespace,
			},
			"stringData": map[string]interface{}{"value": value},
		},
	}
}

func agentSelkiesMasterSecretObject(namespace, sessionName, value string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      sessionName + selkiesMasterSecretSuffix,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"vdi.corp.internal/secret-type": "selkies-master",
				},
			},
			"stringData": map[string]interface{}{"value": value},
			"type":       "Opaque",
		},
	}
}

func agentSessionObject(namespace, name, profileName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"profileName": profileName,
			},
		},
	}
}

func agentProfileObject(name string, clipboardEnabled *bool) *unstructured.Unstructured {
	spec := map[string]interface{}{
		"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"displayName": name,
		"description": "test profile",
		"defaultResources": map[string]interface{}{
			"cpu": "2",
			"ram": "4Gi",
		},
	}
	if clipboardEnabled != nil {
		spec["clipboardEnabled"] = *clipboardEnabled
	}
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata": map[string]interface{}{
				"name": name,
			},
			"spec": spec,
		},
	}
}

func agentBatchJobObject(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiBatchJob",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"command": "echo hi",
			},
		},
	}
}

func boolPtr(b bool) *bool { return &b }

// --- HandleAgentHeartbeat: mock mode ---

func TestHandleAgentHeartbeat_MockMode_ValidTokenReturnsClipboardPolicy(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "golang-dev-standard",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.profiles["golang-dev-standard"] = map[string]interface{}{
		"clipboardEnabled": false,
	}
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing 'data' field: %s", w.Body.String())
	}
	if data["clipboardEnabled"] != false {
		t.Errorf("clipboardEnabled = %v, want false", data["clipboardEnabled"])
	}

	if w.Header().Get("X-Agent-Token") == "" {
		t.Errorf("expected rotated token in X-Agent-Token response header")
	}
}

func TestHandleAgentHeartbeat_MockMode_UnsetClipboardDefaultsEnabled(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "profile-no-clipboard-field",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	// Deliberately a profile with no clipboardEnabled key at all, to pin the
	// documented "unset resolves to enabled" default (distinct from other
	// tests in this file that mutate store.profiles["golang-dev-standard"],
	// which ClearMockStore does not reset between tests).
	delete(store.profiles, "profile-no-clipboard-field")
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["clipboardEnabled"] != true {
		t.Errorf("clipboardEnabled = %v, want true (default when unset)", data["clipboardEnabled"])
	}
}

func TestHandleAgentHeartbeat_MissingAuthHeaderRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_InvalidTokenRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer not-a-jwt")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_ExpiredTokenRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", -time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_CrossSessionForgedTokenRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	store.mu.Lock()
	store.sessions[namespace+"/session-a"] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.sessions[namespace+"/session-b"] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/session-a"] = "secret-a"
	store.agentSecrets[namespace+"/session-b"] = "secret-b"
	store.mu.Unlock()

	// session-a's agent tries to impersonate session-b using its own secret.
	forged, err := security.IssueAgentToken(namespace, "session-b", "secret-a", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+forged)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 for forged cross-session token, got %d: %s", w.Code, w.Body.String())
	}
}

// --- HandleAgentHeartbeat: live (Kubernetes) mode ---

func TestHandleAgentHeartbeat_LiveMode_ValidTokenReturnsClipboardPolicy(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["clipboardEnabled"] != true {
		t.Errorf("clipboardEnabled = %v, want true", data["clipboardEnabled"])
	}
}

func TestHandleAgentHeartbeat_LiveMode_WrongSecretSignatureRejected(t *testing.T) {
	namespace := "vdi-live123"
	sessionName := "session-live"

	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "totally-wrong-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

// --- HandleAgentHeartbeat: KasmVNC config (AD-4, Story 9.3) ---

func TestHandleAgentHeartbeat_MockMode_KasmConfigDefaultsToUid1000(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "golang-dev-standard",
		"vncToken":    "mock-vnc-token-12345",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["posixUid"] != float64(1000) || data["posixGid"] != float64(1000) {
		t.Errorf("expected posixUid/posixGid to default to 1000/1000, got %v/%v", data["posixUid"], data["posixGid"])
	}
	if data["resolution"] != defaultKasmResolution {
		t.Errorf("expected resolution %q, got %v", defaultKasmResolution, data["resolution"])
	}
}

func TestHandleAgentHeartbeat_LiveMode_ReturnsKasmConfigDefaults(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	// agentSessionObject sets no spec.posixUid/posixGid and no status.vncToken -
	// resolveKasmConfig must fall back to the same 1000/1000 default
	// session_controller.go itself uses (ReconcileSession).
	if data["posixUid"] != float64(1000) || data["posixGid"] != float64(1000) {
		t.Errorf("expected posixUid/posixGid to default to 1000/1000, got %v/%v", data["posixUid"], data["posixGid"])
	}
	if data["vncPassword"] != "" {
		t.Errorf("expected empty vncPassword when status.vncToken is unset, got %v", data["vncPassword"])
	}
}

func TestHandleAgentHeartbeat_LiveMode_ReturnsExplicitUidGidAndVncToken(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	session := agentSessionObject(namespace, sessionName, "cuda-profile")
	_ = unstructured.SetNestedField(session.Object, int64(2000), "spec", "posixUid")
	_ = unstructured.SetNestedField(session.Object, int64(2001), "spec", "posixGid")
	_ = unstructured.SetNestedField(session.Object, "live-vnc-token", "status", "vncToken")

	_, restore := newAgentFakeClient(
		session,
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["posixUid"] != float64(2000) || data["posixGid"] != float64(2001) {
		t.Errorf("expected explicit posixUid/posixGid 2000/2001, got %v/%v", data["posixUid"], data["posixGid"])
	}
	if data["vncPassword"] != "live-vnc-token" {
		t.Errorf("expected vncPassword to carry status.vncToken, got %v", data["vncPassword"])
	}
}

// --- HandleAgentHeartbeat: policyHash / appliedPolicyHash (Story 7.5, Task 3) ---

var testPolicyHashA = strings.Repeat("a", 64)
var testPolicyHashB = strings.Repeat("b", 64)

func TestHandleAgentHeartbeat_MockMode_ResponseIncludesPolicyHash(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	hash, _ := data["policyHash"].(string)
	if len(hash) != 64 {
		t.Errorf("expected a 64-char policyHash, got %q", hash)
	}
}

func TestHandleAgentHeartbeat_MockMode_EmptyBodyAccepted(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBufferString(""))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for an empty body, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_MockMode_MalformedBodyAccepted(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBufferString("{not-json"))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for a malformed body, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_MockMode_UnknownFieldBodyAccepted(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBufferString(`{"someFutureField": 42}`))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for a body with an unknown field, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_MockMode_AppliedPolicyHash_WritesOnChange(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName":       "golang-dev-standard",
		"appliedPolicyHash": testPolicyHashA,
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	body, _ := json.Marshal(map[string]string{"appliedPolicyHash": testPolicyHashB})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	store.mu.RLock()
	sess := store.sessions[namespace+"/"+sessionName]
	store.mu.RUnlock()
	if sess["appliedPolicyHash"] != testPolicyHashB {
		t.Errorf("expected appliedPolicyHash to be updated to %q, got %v", testPolicyHashB, sess["appliedPolicyHash"])
	}
	syncedAt, _ := sess["policySyncedAt"].(string)
	if _, err := time.Parse(time.RFC3339, syncedAt); err != nil {
		t.Errorf("expected policySyncedAt to be a valid RFC3339 timestamp, got %q: %v", syncedAt, err)
	}
}

func TestHandleAgentHeartbeat_MockMode_AppliedPolicyHash_NoWriteWhenUnchanged(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	const sentinelSyncedAt = "unchanged-marker"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName":       "golang-dev-standard",
		"appliedPolicyHash": testPolicyHashA,
		"policySyncedAt":    sentinelSyncedAt,
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	body, _ := json.Marshal(map[string]string{"appliedPolicyHash": testPolicyHashA})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	store.mu.RLock()
	sess := store.sessions[namespace+"/"+sessionName]
	store.mu.RUnlock()
	if sess["policySyncedAt"] != sentinelSyncedAt {
		t.Errorf("expected no write when the reported hash is unchanged, but policySyncedAt became %v", sess["policySyncedAt"])
	}
}

func TestHandleAgentHeartbeat_MockMode_AppliedPolicyHash_InvalidShapeIgnored(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	body, _ := json.Marshal(map[string]string{"appliedPolicyHash": "not-a-real-hash"})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	store.mu.RLock()
	sess := store.sessions[namespace+"/"+sessionName]
	store.mu.RUnlock()
	if _, exists := sess["appliedPolicyHash"]; exists {
		t.Errorf("expected an invalid-shape hash to be silently ignored, got appliedPolicyHash = %v", sess["appliedPolicyHash"])
	}
}

func TestHandleAgentHeartbeat_LiveMode_AppliedPolicyHash_WritesOnChange(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	client, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	body, _ := json.Marshal(map[string]string{"appliedPolicyHash": testPolicyHashB})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	updated, err := client.Resource(gvr.Session).Namespace(namespace).Get(context.Background(), sessionName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to re-fetch session: %v", err)
	}
	appliedHash, _, _ := unstructured.NestedString(updated.Object, "status", "appliedPolicyHash")
	if appliedHash != testPolicyHashB {
		t.Errorf("expected status.appliedPolicyHash = %q, got %q", testPolicyHashB, appliedHash)
	}
	syncedAt, _, _ := unstructured.NestedString(updated.Object, "status", "policySyncedAt")
	if _, err := time.Parse(time.RFC3339, syncedAt); err != nil {
		t.Errorf("expected status.policySyncedAt to be a valid RFC3339 timestamp, got %q: %v", syncedAt, err)
	}
}

func TestHandleAgentHeartbeat_LiveMode_AppliedPolicyHash_NoWriteWhenUnchanged(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	const sentinelSyncedAt = "2020-01-01T00:00:00Z"
	session := agentSessionObject(namespace, sessionName, "cuda-profile")
	_ = unstructured.SetNestedField(session.Object, testPolicyHashA, "status", "appliedPolicyHash")
	_ = unstructured.SetNestedField(session.Object, sentinelSyncedAt, "status", "policySyncedAt")

	client, restore := newAgentFakeClient(
		session,
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	body, _ := json.Marshal(map[string]string{"appliedPolicyHash": testPolicyHashA})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	updated, err := client.Resource(gvr.Session).Namespace(namespace).Get(context.Background(), sessionName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to re-fetch session: %v", err)
	}
	syncedAt, _, _ := unstructured.NestedString(updated.Object, "status", "policySyncedAt")
	if syncedAt != sentinelSyncedAt {
		t.Errorf("expected no write when the reported hash is unchanged, but policySyncedAt became %q", syncedAt)
	}
}

// --- HandleAgentToken (recovery endpoint): mock mode ---

func TestHandleAgentToken_MockMode_CorrectSecretIssuesToken(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "correct-secret"
	store.mu.Unlock()

	body, _ := json.Marshal(map[string]string{
		"namespace": namespace,
		"name":      sessionName,
		"secret":    "correct-secret",
	})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing 'data' field: %s", w.Body.String())
	}
	token, _ := data["token"].(string)
	if token == "" {
		t.Fatalf("expected non-empty token in response")
	}

	// The issued token must itself be a valid agent token for this session.
	ns, name, _, err := security.ValidateAgentToken(token, func(n, s string) (string, error) {
		if n == namespace && s == sessionName {
			return "correct-secret", nil
		}
		return "", errNotFoundForTest
	})
	if err != nil || ns != namespace || name != sessionName {
		t.Errorf("issued token did not validate as (%s, %s): ns=%s name=%s err=%v", namespace, sessionName, ns, name, err)
	}
}

var errNotFoundForTest = fnErr("not found")

type fnErr string

func (e fnErr) Error() string { return string(e) }

func TestHandleAgentToken_MockMode_WrongSecretRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "correct-secret"
	store.mu.Unlock()

	body, _ := json.Marshal(map[string]string{
		"namespace": namespace,
		"name":      sessionName,
		"secret":    "wrong-secret",
	})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentToken_MockMode_UnknownSessionRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body, _ := json.Marshal(map[string]string{
		"namespace": "vdi-does-not-exist",
		"name":      "session-x",
		"secret":    "whatever",
	})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentToken_MockMode_PathTraversalRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	invalidPayloads := []map[string]string{
		{"namespace": "vdi-test123", "name": "../session-1", "secret": "whatever"},
		{"namespace": "vdi-test123/..", "name": "session-1", "secret": "whatever"},
		{"namespace": "vdi-system", "name": "session-1", "secret": "whatever"},
	}

	for _, payload := range invalidPayloads {
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("Payload %v: expected 401, got %d", payload, w.Code)
		}
	}
}

func TestHandleAgentToken_MockMode_EmptySecretRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "" // Empty secret
	store.mu.Unlock()

	// Try to recover token using empty secret
	body, _ := json.Marshal(map[string]string{
		"namespace": namespace,
		"name":      sessionName,
		"secret":    "",
	})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized && w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 or 401 for empty secret, got %d: %s", w.Code, w.Body.String())
	}
}

// --- HandleAgentToken: live mode ---

func TestHandleAgentToken_LiveMode_CorrectSecretIssuesToken(t *testing.T) {
	namespace := "vdi-live123"
	sessionName := "session-live"

	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	r := SetupRouter()
	body, _ := json.Marshal(map[string]string{
		"namespace": namespace,
		"name":      sessionName,
		"secret":    "live-secret-value",
	})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentToken_LiveMode_WrongSecretRejected(t *testing.T) {
	namespace := "vdi-live123"
	sessionName := "session-live"

	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	r := SetupRouter()
	body, _ := json.Marshal(map[string]string{
		"namespace": namespace,
		"name":      sessionName,
		"secret":    "not-the-secret",
	})
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/token", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_LiveMode_MissingProfileDefaultsEnabled(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	// Profile object is missing from fake client!
	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "missing-profile-name"),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, _ := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 on missing profile, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["clipboardEnabled"] != true {
		t.Errorf("clipboardEnabled = %v, want true (default when profile not found)", data["clipboardEnabled"])
	}
}

// --- HandleAgentHeartbeat: headless batch VMIs (no VdiSession to poll) ---

func TestHandleAgentHeartbeat_LiveMode_BatchJobDefaultsInsteadOf500(t *testing.T) {
	namespace := "vdi-live123"
	jobName := "train-job"

	_, restore := newAgentFakeClient(
		agentBatchJobObject(namespace, jobName),
		agentSecretObject(namespace, jobName, "batch-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, jobName, "batch-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for a headless batch VMI's heartbeat, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["clipboardEnabled"] != true {
		t.Errorf("clipboardEnabled = %v, want true (default policy, no VdiSession to override it)", data["clipboardEnabled"])
	}
	if data["posixUid"] != float64(1000) || data["posixGid"] != float64(1000) {
		t.Errorf("expected posixUid/posixGid to default to 1000/1000, got %v/%v", data["posixUid"], data["posixGid"])
	}
	if data["resolution"] != defaultKasmResolution {
		t.Errorf("expected resolution %q, got %v", defaultKasmResolution, data["resolution"])
	}
	if w.Header().Get("X-Agent-Token") == "" {
		t.Errorf("expected rotated token in X-Agent-Token response header")
	}
}

func TestHandleAgentHeartbeat_MockMode_BatchJobDefaultsInsteadOf500(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	jobName := "train-job"

	store.mu.Lock()
	store.batchJobs[namespace+"/"+jobName] = map[string]interface{}{
		"id":      jobName,
		"command": "echo hi",
	}
	store.agentSecrets[namespace+"/"+jobName] = "batch-secret-value"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, jobName, "batch-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for a headless batch VMI's heartbeat, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["clipboardEnabled"] != true {
		t.Errorf("clipboardEnabled = %v, want true (default policy, no session record to override it)", data["clipboardEnabled"])
	}
	if data["posixUid"] != float64(1000) || data["posixGid"] != float64(1000) {
		t.Errorf("expected posixUid/posixGid to default to 1000/1000, got %v/%v", data["posixUid"], data["posixGid"])
	}
	if data["resolution"] != defaultKasmResolution {
		t.Errorf("expected resolution %q, got %v", defaultKasmResolution, data["resolution"])
	}
}

// A secret can outlive its VdiSession/VdiBatchJob owner (e.g. mid-deletion
// race). Neither record existing must still surface as a failure rather than
// silently defaulting - isBatchJob is only meant to rescue the batch case.
func TestHandleAgentHeartbeat_LiveMode_OrphanedSecretStillErrors(t *testing.T) {
	namespace := "vdi-live123"
	name := "orphaned"

	_, restore := newAgentFakeClient(
		agentSecretObject(namespace, name, "orphan-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, name, "orphan-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("Expected 500 when neither a VdiSession nor a VdiBatchJob exists, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_MockMode_OrphanedSecretStillErrors(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	name := "orphaned"
	store.mu.Lock()
	store.agentSecrets[namespace+"/"+name] = "orphan-secret-value"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, name, "orphan-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("Expected 500 when neither a session nor a batch job record exists, got %d: %s", w.Code, w.Body.String())
	}
}

// TestRecordFirstAgentHeartbeat_MockMode_WritesFlatMarkerWithoutClobberingStatus
// covers the mock-mode path of recordFirstAgentHeartbeat (Chantier 4 review):
// the mock store is a flat map per session - status is a plain string, never
// a nested map - so the boot-latency marker must live as its own top-level
// key. Clobbering sess["status"] with a map breaks the session status in
// mock mode (VNC → 503 SESSION_NOT_RUNNING).
func TestRecordFirstAgentHeartbeat_MockMode_WritesFlatMarkerWithoutClobberingStatus(t *testing.T) {
	ClearMockStore()
	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"status":      "Running", // flat string, as the mock store models it
		"profileName": "golang-dev-standard",
	}
	store.mu.Unlock()

	recordFirstAgentHeartbeat(context.Background(), namespace, sessionName)

	store.mu.RLock()
	sess := store.sessions[namespace+"/"+sessionName]
	// The flat status string must survive untouched.
	if status, _ := sess["status"].(string); status != "Running" {
		store.mu.RUnlock()
		t.Fatalf("mock session status clobbered: got %#v, want the flat string %q", sess["status"], "Running")
	}
	first, _ := sess["firstAgentHeartbeatTime"].(string)
	if first == "" {
		store.mu.RUnlock()
		t.Fatal("expected status.firstAgentHeartbeatTime to be written in mock mode")
	}
	store.mu.RUnlock()

	// Second call must be a no-op (idempotence guard). Called without any
	// lock held: recordFirstAgentHeartbeat takes store.mu.Lock() itself.
	recordFirstAgentHeartbeat(context.Background(), namespace, sessionName)

	store.mu.RLock()
	defer store.mu.RUnlock()
	if again, _ := store.sessions[namespace+"/"+sessionName]["firstAgentHeartbeatTime"].(string); again != first {
		t.Errorf("firstAgentHeartbeatTime changed on second call: %q -> %q", first, again)
	}
}

// --- HandleAgentHeartbeat: gitAccess (CAP-25) ---

func TestHandleAgentHeartbeat_GitAccess_InactiveWhenNoGrant(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "golang-dev-standard",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	gitAccess, ok := data["gitAccess"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a gitAccess field in every heartbeat response, got: %s", w.Body.String())
	}
	if gitAccess["active"] != false {
		t.Errorf("gitAccess.active = %v, want false", gitAccess["active"])
	}
	if _, hasToken := gitAccess["token"]; hasToken {
		t.Errorf("gitAccess must not carry a token field when inactive, got: %v", gitAccess)
	}
}

func TestHandleAgentHeartbeat_GitAccess_DeliversLiveGrant(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "golang-dev-standard",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	status, err := security.GitCredentials.Issue("brice-sub", namespace, sessionName, "vdi-brice")
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("expected Cache-Control: no-store on a response carrying a git token, got %q", w.Header().Get("Cache-Control"))
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	gitAccess, ok := data["gitAccess"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected a gitAccess field, got: %s", w.Body.String())
	}
	if gitAccess["active"] != true {
		t.Fatalf("gitAccess.active = %v, want true", gitAccess["active"])
	}
	if gitAccess["username"] != "vdi-brice" {
		t.Errorf("gitAccess.username = %v, want vdi-brice", gitAccess["username"])
	}
	if gitAccess["expiresAt"] != status.ExpiresAt.UTC().Format(time.RFC3339) {
		t.Errorf("gitAccess.expiresAt = %v, want %v", gitAccess["expiresAt"], status.ExpiresAt.UTC().Format(time.RFC3339))
	}
	tokenVal, _ := gitAccess["token"].(string)
	if len(tokenVal) != 64 {
		t.Errorf("gitAccess.token length = %d, want 64", len(tokenVal))
	}
}

func TestHandleAgentHeartbeat_GitAccess_NotDeliveredAcrossSessions(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	namespace := "vdi-test123"
	store.mu.Lock()
	store.sessions[namespace+"/session-a"] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.sessions[namespace+"/session-b"] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/session-a"] = "secret-a"
	store.agentSecrets[namespace+"/session-b"] = "secret-b"
	store.mu.Unlock()

	// A grant issued for session-a only.
	if _, err := security.GitCredentials.Issue("brice-sub", namespace, "session-a", "vdi-brice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	tokenB, err := security.IssueAgentToken(namespace, "session-b", "secret-b", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+tokenB)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	gitAccess := data["gitAccess"].(map[string]interface{})
	if gitAccess["active"] != false {
		t.Errorf("session-b's heartbeat must not receive session-a's grant, got gitAccess=%v", gitAccess)
	}
}

// TestHandleAgentHeartbeat_GitAccess_InactiveAfterRevocation also stands in
// for the expiry path: HandleAgentHeartbeat's gitAccess branch reduces to a
// single Deliver() call, and Deliver returns ok=false identically whether
// the grant was explicitly revoked or purged for having expired (TTL
// expiry itself, with an injected clock, is covered directly in
// internal/security/git_credential_test.go).
func TestHandleAgentHeartbeat_GitAccess_InactiveAfterRevocation(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{"profileName": "golang-dev-standard"}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	if _, err := security.GitCredentials.Issue("brice-sub", namespace, sessionName, "vdi-brice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	security.GitCredentials.RevokeSession(namespace, sessionName)

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	gitAccess := data["gitAccess"].(map[string]interface{})
	if gitAccess["active"] != false {
		t.Errorf("expected gitAccess.active = false after RevokeSession, got %v", gitAccess)
	}
}

func TestHandleAgentHeartbeat_GitAccess_InactiveForBatchJob(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	namespace := "vdi-test123"
	jobName := "train-job"

	store.mu.Lock()
	store.batchJobs[namespace+"/"+jobName] = map[string]interface{}{
		"id":      jobName,
		"command": "echo hi",
	}
	store.agentSecrets[namespace+"/"+jobName] = "batch-secret-value"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, jobName, "batch-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	gitAccess := data["gitAccess"].(map[string]interface{})
	if gitAccess["active"] != false {
		t.Errorf("headless batch VMIs never have a git grant, got gitAccess=%v", gitAccess)
	}
}

// --- HandleAgentHeartbeat: in-VM trace events (SNDS §7 phase 2, #23) ---

func heartbeatWithBody(t *testing.T, r interface {
	ServeHTTP(http.ResponseWriter, *http.Request)
}, token string, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", reader)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func seedAgentSession(namespace, sessionName string) {
	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "golang-dev-standard",
		"user":        "user-123",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.profiles["golang-dev-standard"] = map[string]interface{}{
		"clipboardEnabled": false,
	}
	store.mu.Unlock()
}

func TestHandleAgentHeartbeat_EventsAccepted(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()
	namespace, sessionName := "vdi-ev1", "session-1"
	seedAgentSession(namespace, sessionName)

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	body := `{"appliedPolicyHash":"` + strings.Repeat("a", 64) + `","events":[
	  {"type":"clipboard","direction":"out","bytes":482},
	  {"type":"exec","binary":"ls","argv":"ls -la","uid":1000},
	  {"type":"shell_fallback","command":"git status","source":"bash_history"}
	]}`
	w := heartbeatWithBody(t, r, token, body)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandleAgentHeartbeat_HostileEventsStill200(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()
	namespace, sessionName := "vdi-ev2", "session-1"
	seedAgentSession(namespace, sessionName)

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	big := strings.Repeat("x", 10000)
	var items []string
	for i := 0; i < 150; i++ {
		items = append(items, `{"type":"exec","binary":"`+big+`"}`)
	}
	body := `{"events":[` + strings.Join(items, ",") + `]}`
	w := heartbeatWithBody(t, r, token, body)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Wrong-shaped events value: tolerated, heartbeat unaffected.
	w = heartbeatWithBody(t, r, token, `{"events":"boom"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Forged identity inside events: tolerated (server values win).
	w = heartbeatWithBody(t, r, token, `{"events":[{"type":"exec","binary":"ls","userId":"victim"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// --- HandleAgentHeartbeat: Selkies master token delivery (Task 7) ---

func TestHandleAgentHeartbeat_LiveMode_SelkiesDeliversMasterTokenAndStack(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	namespace := "vdi-live123"
	sessionName := "session-live"

	session := agentSessionObject(namespace, sessionName, "cuda-profile")
	_ = unstructured.SetNestedField(session.Object, "live-vnc-token", "status", "vncToken")

	_, restore := newAgentFakeClient(
		session,
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
		agentSelkiesMasterSecretObject(namespace, sessionName, "live-selkies-master"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["desktopStack"] != "selkies" {
		t.Errorf("desktopStack = %v, want selkies", data["desktopStack"])
	}
	if data["selkiesMasterToken"] != "live-selkies-master" {
		t.Errorf("selkiesMasterToken = %v, want live-selkies-master", data["selkiesMasterToken"])
	}
	if data["vncPassword"] != "live-vnc-token" {
		t.Errorf("vncPassword = %v, want live-vnc-token (unchanged)", data["vncPassword"])
	}
}

func TestHandleAgentHeartbeat_MockMode_SelkiesDeliversMasterTokenAndStack(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-1"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName":        "golang-dev-standard",
		"vncToken":           "mock-vnc-token-12345",
		"desktopStack":       "selkies",
		"selkiesMasterToken": "mock-selkies-master-test",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["desktopStack"] != "selkies" {
		t.Errorf("desktopStack = %v, want selkies", data["desktopStack"])
	}
	if data["selkiesMasterToken"] != "mock-selkies-master-test" {
		t.Errorf("selkiesMasterToken = %v, want mock-selkies-master-test", data["selkiesMasterToken"])
	}
	if data["vncPassword"] != "mock-vnc-token-12345" {
		t.Errorf("vncPassword = %v, want mock-vnc-token-12345", data["vncPassword"])
	}
}

func TestHandleAgentHeartbeat_LiveMode_KasmVncEmptySelkiesToken(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	namespace := "vdi-live123"
	sessionName := "session-live"

	session := agentSessionObject(namespace, sessionName, "cuda-profile")
	_ = unstructured.SetNestedField(session.Object, "live-vnc-token", "status", "vncToken")

	_, restore := newAgentFakeClient(
		session,
		agentProfileObject("cuda-profile", boolPtr(true)),
		agentSecretObject(namespace, sessionName, "live-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["desktopStack"] != "kasmvnc" {
		t.Errorf("desktopStack = %v, want kasmvnc", data["desktopStack"])
	}
	val, exists := data["selkiesMasterToken"]
	if !exists {
		t.Errorf("expected selkiesMasterToken key to be present even on kasmvnc")
	}
	if val != "" {
		t.Errorf("selkiesMasterToken = %v, want empty string on kasmvnc", val)
	}
	if data["vncPassword"] != "live-vnc-token" {
		t.Errorf("vncPassword = %v, want live-vnc-token (unchanged)", data["vncPassword"])
	}
}

func TestHandleAgentHeartbeat_LiveMode_BatchJobSelkiesEmptyToken(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	namespace := "vdi-live123"
	jobName := "train-job"

	_, restore := newAgentFakeClient(
		agentBatchJobObject(namespace, jobName),
		agentSecretObject(namespace, jobName, "batch-secret-value"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, jobName, "batch-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for a headless batch VMI on selkies stack, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	if data["desktopStack"] != "selkies" {
		t.Errorf("desktopStack = %v, want selkies", data["desktopStack"])
	}
	if val, exists := data["selkiesMasterToken"]; !exists || val != "" {
		t.Errorf("selkiesMasterToken = %v (exists=%v), want present empty string for batch", val, exists)
	}
}

// --- Chantier 2: heartbeat sessionOptions ---

func TestHandleAgentHeartbeat_MockMode_ResponseIncludesSessionOptions(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	ClearMockStore()
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-options"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "profile-session-options",
		"vncToken":    "mock-vnc-token-options",
	}
	store.profiles["profile-session-options"] = map[string]interface{}{
		"clipboardEnabled":  false,
		"printingEnabled":   true,
		"microphoneEnabled": true,
		"webcamEnabled":     false,
		"audioEnabled":      true,
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing 'data' field: %s", w.Body.String())
	}
	opts, ok := data["sessionOptions"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing 'sessionOptions' object: %s", w.Body.String())
	}
	want := map[string]bool{
		"printingEnabled":   true,
		"microphoneEnabled": true,
		"webcamEnabled":     false,
		"audioEnabled":      true,
		// Chantier 3: the profile above sets no recordingEnabled, so the
		// built-in default (true) is resolved.
		"recordingEnabled": true,
	}
	for field, wantVal := range want {
		got, exists := opts[field]
		if !exists {
			t.Errorf("sessionOptions.%s missing", field)
			continue
		}
		if got != wantVal {
			t.Errorf("sessionOptions.%s = %v, want %v", field, got, wantVal)
		}
	}
	if len(opts) != len(want) {
		t.Errorf("sessionOptions has %d keys, want %d: %v", len(opts), len(want), opts)
	}

	// Non-regression of the existing heartbeat response fields.
	if data["clipboardEnabled"] != false {
		t.Errorf("clipboardEnabled = %v, want false", data["clipboardEnabled"])
	}
	if data["posixUid"] != float64(1000) || data["posixGid"] != float64(1000) {
		t.Errorf("expected posixUid/posixGid 1000/1000, got %v/%v", data["posixUid"], data["posixGid"])
	}
	if data["vncPassword"] != "mock-vnc-token-options" {
		t.Errorf("vncPassword = %v, want mock-vnc-token-options", data["vncPassword"])
	}
	if data["resolution"] != defaultKasmResolution {
		t.Errorf("resolution = %v, want %q", data["resolution"], defaultKasmResolution)
	}
	if hash, _ := data["policyHash"].(string); len(hash) != 64 {
		t.Errorf("policyHash = %q, want 64-char hash", hash)
	}
	if _, exists := data["desktopStack"]; !exists {
		t.Error("desktopStack missing")
	}
	if _, exists := data["selkiesMasterToken"]; !exists {
		t.Error("selkiesMasterToken missing")
	}
	if _, exists := data["gitAccess"]; !exists {
		t.Error("gitAccess missing")
	}
}

func TestHandleAgentHeartbeat_LiveMode_ResponseIncludesSessionOptions(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	namespace := "vdi-live123"
	sessionName := "session-live"

	profile := agentProfileObject("cuda-profile", boolPtr(true))
	_ = unstructured.SetNestedField(profile.Object, true, "spec", "printingEnabled")
	_ = unstructured.SetNestedField(profile.Object, false, "spec", "microphoneEnabled")
	_ = unstructured.SetNestedField(profile.Object, true, "spec", "webcamEnabled")
	_ = unstructured.SetNestedField(profile.Object, false, "spec", "audioEnabled")

	_, restore := newAgentFakeClient(
		agentSessionObject(namespace, sessionName, "cuda-profile"),
		profile,
		agentSecretObject(namespace, sessionName, "live-secret-value"),
		agentSelkiesMasterSecretObject(namespace, sessionName, "live-selkies-master"),
	)
	defer restore()

	token, err := security.IssueAgentToken(namespace, sessionName, "live-secret-value", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	opts, ok := data["sessionOptions"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing 'sessionOptions' object: %s", w.Body.String())
	}
	if opts["printingEnabled"] != true || opts["microphoneEnabled"] != false ||
		opts["webcamEnabled"] != true || opts["audioEnabled"] != false {
		t.Errorf("sessionOptions = %v, want printing=true microphone=false webcam=true audio=false", opts)
	}
	if data["clipboardEnabled"] != true {
		t.Errorf("clipboardEnabled = %v, want true", data["clipboardEnabled"])
	}
}
