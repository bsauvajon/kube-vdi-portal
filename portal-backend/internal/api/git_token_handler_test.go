package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
)

func seedGitTokenTestSessions(t *testing.T) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	store.sessions[HashUserNamespace("brice")+"/git-token-running"] = map[string]interface{}{
		"id":     "git-token-running",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusRunning,
	}
	store.sessions[HashUserNamespace("brice")+"/git-token-stopped"] = map[string]interface{}{
		"id":     "git-token-stopped",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusStopped,
	}
	store.sessions[HashUserNamespace("alex")+"/git-token-running"] = map[string]interface{}{
		"id":     "git-token-running",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusRunning,
	}
}

func TestGenerateGitToken_Unauthorized(t *testing.T) {
	// A missing token in local/mock mode always falls back to an implicit
	// "demo" identity (OIDCAuthMiddleware) - a genuine 401 requires a real
	// verifying IdP so that path is unreachable, same setup whoami's
	// equivalent test uses.
	operatorTestIdP(t)
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGenerateGitToken_SessionNotFound(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/does-not-exist/git-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGenerateGitToken_ForbiddenForOtherUser(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGenerateGitToken_ServiceUnavailableWhenStopped(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-stopped/git-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGenerateGitToken_SuccessNeverReturnsTheToken(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d. Body: %s", w.Code, w.Body.String())
	}

	body := w.Body.String()
	// The store's own token must never appear anywhere in the HTTP response
	// body (D2): fetch it out-of-band via the internal store and assert its
	// absence, rather than merely checking for a "token" JSON field (which
	// could be renamed without catching a leak under a different key).
	grant, ok := security.GitCredentials.Deliver(HashUserNamespace("brice"), "git-token-running")
	if !ok {
		t.Fatalf("expected a grant to have been issued")
	}
	if strings.Contains(body, grant.Token()) {
		t.Fatalf("response body leaked the git token: %s", body)
	}

	var resp struct {
		Data struct {
			SessionId        string `json:"sessionId"`
			Username         string `json:"username"`
			Status           string `json:"status"`
			ExpiresAt        string `json:"expiresAt"`
			RemainingSeconds int64  `json:"remainingSeconds"`
			DeliveredToGuest bool   `json:"deliveredToGuest"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp.Data.Status != "ACTIVE" {
		t.Errorf("expected status ACTIVE, got %q", resp.Data.Status)
	}
	if resp.Data.SessionId != "git-token-running" {
		t.Errorf("expected sessionId git-token-running, got %q", resp.Data.SessionId)
	}
	if resp.Data.Username != "vdi-brice" {
		t.Errorf("expected username vdi-brice, got %q", resp.Data.Username)
	}
	if resp.Data.RemainingSeconds <= 0 || resp.Data.RemainingSeconds > 900 {
		t.Errorf("expected remainingSeconds in (0, 900], got %d", resp.Data.RemainingSeconds)
	}
	if resp.Data.ExpiresAt == "" {
		t.Errorf("expected a non-empty expiresAt")
	}
}

func TestGitTokenStatus_ActiveThenNoneAfterDelete(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	postReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	postReq.Header.Set("Authorization", "Bearer mock-token-brice")
	postW := httptest.NewRecorder()
	r.ServeHTTP(postW, postReq)
	if postW.Code != http.StatusCreated {
		t.Fatalf("setup POST failed: %d %s", postW.Code, postW.Body.String())
	}

	getReq, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	getReq.Header.Set("Authorization", "Bearer mock-token-brice")
	getW := httptest.NewRecorder()
	r.ServeHTTP(getW, getReq)
	if getW.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d. Body: %s", getW.Code, getW.Body.String())
	}
	var getResp struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	_ = json.Unmarshal(getW.Body.Bytes(), &getResp)
	if getResp.Data.Status != "ACTIVE" {
		t.Fatalf("expected ACTIVE, got %q", getResp.Data.Status)
	}

	delReq, _ := http.NewRequest("DELETE", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	delReq.Header.Set("Authorization", "Bearer mock-token-brice")
	delW := httptest.NewRecorder()
	r.ServeHTTP(delW, delReq)
	if delW.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d. Body: %s", delW.Code, delW.Body.String())
	}

	getReq2, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	getReq2.Header.Set("Authorization", "Bearer mock-token-brice")
	getW2 := httptest.NewRecorder()
	r.ServeHTTP(getW2, getReq2)
	var getResp2 struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	_ = json.Unmarshal(getW2.Body.Bytes(), &getResp2)
	if getResp2.Data.Status != "NONE" {
		t.Fatalf("expected NONE after revoke, got %q", getResp2.Data.Status)
	}
}

func TestRevokeGitToken_NotFound(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	req, _ := http.NewRequest("DELETE", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when no grant exists, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGitTokenStatus_NoneWhenNeverIssued(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	req, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d. Body: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Data.Status != "NONE" {
		t.Fatalf("expected NONE, got %q", resp.Data.Status)
	}
}

func TestIntrospectGitCredential_RouteAbsentWhenDisabled(t *testing.T) {
	t.Setenv("GIT_CREDENTIAL_INTROSPECTION", "")
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/internal/git-credential/introspect", strings.NewReader(`{"token":"whatever"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when GIT_CREDENTIAL_INTROSPECTION is unset, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestIntrospectGitCredential_ValidAndInvalidTokens(t *testing.T) {
	t.Setenv("GIT_CREDENTIAL_INTROSPECTION", "true")
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	postReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	postReq.Header.Set("Authorization", "Bearer mock-token-brice")
	postW := httptest.NewRecorder()
	r.ServeHTTP(postW, postReq)
	if postW.Code != http.StatusCreated {
		t.Fatalf("setup POST failed: %d %s", postW.Code, postW.Body.String())
	}

	grant, ok := security.GitCredentials.Deliver(HashUserNamespace("brice"), "git-token-running")
	if !ok {
		t.Fatalf("expected a grant to have been issued")
	}

	validReq, _ := http.NewRequest("POST", "/api/v1/internal/git-credential/introspect", strings.NewReader(`{"token":"`+grant.Token()+`"}`))
	validReq.Header.Set("Content-Type", "application/json")
	validW := httptest.NewRecorder()
	r.ServeHTTP(validW, validReq)
	if validW.Code != http.StatusOK {
		t.Fatalf("expected 200 for a valid token, got %d. Body: %s", validW.Code, validW.Body.String())
	}
	var validResp struct {
		Data struct {
			Active    bool   `json:"active"`
			Subject   string `json:"subject"`
			SessionId string `json:"sessionId"`
		} `json:"data"`
	}
	_ = json.Unmarshal(validW.Body.Bytes(), &validResp)
	if !validResp.Data.Active || validResp.Data.SessionId != "git-token-running" {
		t.Errorf("unexpected introspection response: %+v", validResp)
	}

	invalidReq, _ := http.NewRequest("POST", "/api/v1/internal/git-credential/introspect", strings.NewReader(`{"token":"not-a-real-token"}`))
	invalidReq.Header.Set("Content-Type", "application/json")
	invalidW := httptest.NewRecorder()
	r.ServeHTTP(invalidW, invalidReq)
	if invalidW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for an unknown token, got %d. Body: %s", invalidW.Code, invalidW.Body.String())
	}

	var invalidBody, validBody map[string]interface{}
	_ = json.Unmarshal(invalidW.Body.Bytes(), &invalidBody)
	revokedReq, _ := http.NewRequest("POST", "/api/v1/internal/git-credential/introspect", strings.NewReader(`{"token":"`+grant.Token()+`"}`))
	revokedReq.Header.Set("Content-Type", "application/json")
	security.GitCredentials.RevokeSession(HashUserNamespace("brice"), "git-token-running")
	revokedW := httptest.NewRecorder()
	r.ServeHTTP(revokedW, revokedReq)
	if revokedW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a revoked token, got %d. Body: %s", revokedW.Code, revokedW.Body.String())
	}
	_ = json.Unmarshal(revokedW.Body.Bytes(), &validBody)
	if invalidBody["error"].(map[string]interface{})["code"] != validBody["error"].(map[string]interface{})["code"] {
		t.Errorf("unknown and revoked tokens must return the same generic error code")
	}
}

// TestGitToken_RevokedOnStop covers the plan's "POST /stop révoque" case
// (CAP-25, Chantier 1 step 3): a session stopped within the grant's TTL must
// not go on handing the credential to a restarted VM's heartbeat.
func TestGitToken_RevokedOnStop(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	namespace := HashUserNamespace("brice")

	postReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	postReq.Header.Set("Authorization", "Bearer mock-token-brice")
	postW := httptest.NewRecorder()
	r.ServeHTTP(postW, postReq)
	if postW.Code != http.StatusCreated {
		t.Fatalf("setup POST failed: %d %s", postW.Code, postW.Body.String())
	}
	if _, ok := security.GitCredentials.Deliver(namespace, "git-token-running"); !ok {
		t.Fatalf("expected a live grant before stopping the session")
	}

	stopReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/stop", nil)
	stopReq.Header.Set("X-User-Id", "brice")
	stopW := httptest.NewRecorder()
	r.ServeHTTP(stopW, stopReq)
	if stopW.Code != http.StatusOK {
		t.Fatalf("stop failed: %d %s", stopW.Code, stopW.Body.String())
	}

	if _, ok := security.GitCredentials.Deliver(namespace, "git-token-running"); ok {
		t.Fatalf("expected the grant to be revoked after stopping the session")
	}
}

// TestGitToken_RevokedOnDelete covers the plan's "DELETE /vdi-sessions/:id
// révoque" case, isolated from the stop path: a grant can only exist on a
// stopped session here because DeleteVdiSession itself requires
// spec.running=false, so this seeds the grant directly rather than via the
// stop endpoint (which already revokes on its own).
func TestGitToken_RevokedOnDelete(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()

	namespace := HashUserNamespace("brice")
	store.mu.Lock()
	store.sessions[namespace+"/git-token-to-delete"] = map[string]interface{}{
		"id":     "git-token-to-delete",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusStopped,
	}
	store.mu.Unlock()

	if _, err := security.GitCredentials.Issue("brice", namespace, "git-token-to-delete", "vdi-brice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if _, ok := security.GitCredentials.Deliver(namespace, "git-token-to-delete"); !ok {
		t.Fatalf("expected a live grant before deleting the session")
	}

	delReq, _ := http.NewRequest("DELETE", "/api/v1/vdi-sessions/git-token-to-delete", nil)
	delReq.Header.Set("X-User-Id", "brice")
	delW := httptest.NewRecorder()
	r.ServeHTTP(delW, delReq)
	if delW.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", delW.Code, delW.Body.String())
	}

	if _, ok := security.GitCredentials.Deliver(namespace, "git-token-to-delete"); ok {
		t.Fatalf("expected the grant to be revoked after deleting the session")
	}
}

// TestGitToken_StartDoesNotResurrectRevokedGrant covers the plan's "POST
// /start ne ressuscite pas" case: restarting a session after an
// inactivity/manual stop must not bring back the credential the stop
// revoked - a fresh POST git-token is required.
func TestGitToken_StartDoesNotResurrectRevokedGrant(t *testing.T) {
	ClearMockStore()
	security.GitCredentials.Reset()
	t.Cleanup(security.GitCredentials.Reset)
	r := SetupRouter()
	seedGitTokenTestSessions(t)

	namespace := HashUserNamespace("brice")

	postReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/git-token", nil)
	postReq.Header.Set("Authorization", "Bearer mock-token-brice")
	postW := httptest.NewRecorder()
	r.ServeHTTP(postW, postReq)
	if postW.Code != http.StatusCreated {
		t.Fatalf("setup POST failed: %d %s", postW.Code, postW.Body.String())
	}

	stopReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/stop", nil)
	stopReq.Header.Set("X-User-Id", "brice")
	stopW := httptest.NewRecorder()
	r.ServeHTTP(stopW, stopReq)
	if stopW.Code != http.StatusOK {
		t.Fatalf("stop failed: %d %s", stopW.Code, stopW.Body.String())
	}

	startReq, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/git-token-running/start", nil)
	startReq.Header.Set("X-User-Id", "brice")
	startW := httptest.NewRecorder()
	r.ServeHTTP(startW, startReq)
	if startW.Code != http.StatusOK {
		t.Fatalf("start failed: %d %s", startW.Code, startW.Body.String())
	}

	if _, ok := security.GitCredentials.Deliver(namespace, "git-token-running"); ok {
		t.Fatalf("expected Start to not resurrect the grant that Stop revoked")
	}
}
