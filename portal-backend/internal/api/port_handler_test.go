package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
)

func portTokenRequestBody(port int) *bytes.Buffer {
	b, _ := json.Marshal(map[string]int{"port": port})
	return bytes.NewBuffer(b)
}

func TestGeneratePortAccessToken_Disabled(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "")
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/whatever/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d. Body: %s", w.Code, w.Body.String())
	}
}

// A request with no Authorization header at all still reaches
// GeneratePortAccessToken in local/mock mode: OIDCAuthMiddleware's
// X-User-Id fallback (VDI_LOCAL_MODE) synthesises "demo" as the identity for
// any non-/vnc path, matching every other secured route's behavior in these
// tests (see GenerateVncSessionToken's own tests). The 401 branch inside the
// handler itself is therefore only reachable when OIDCAuthMiddleware is
// bypassed entirely, which does not happen through the router - so it is
// not exercised here, consistent with the rest of this test file's peers.
func TestGeneratePortAccessToken_UnknownUserSessionNotFound(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.test")
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/whatever/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 (no such session for the local-mode fallback identity), got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGeneratePortAccessToken_InvalidPort(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.test")
	ClearMockStore()
	r := SetupRouter()

	for _, port := range []int{0, -1, 70000} {
		req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/whatever/port-token", portTokenRequestBody(port))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer mock-token-brice")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("port %d: expected 400, got %d. Body: %s", port, w.Code, w.Body.String())
		}
		var resp map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		errBody, _ := resp["error"].(map[string]interface{})
		if errBody["code"] != "INVALID_PORT" {
			t.Errorf("port %d: expected code INVALID_PORT, got %v", port, errBody["code"])
		}
	}
}

func TestGeneratePortAccessToken_PortNotAllowed(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.test")
	t.Setenv("PORT_PROXY_ALLOWED_PORTS", "8888")
	ClearMockStore()
	r := SetupRouter()

	for _, port := range []int{22, 9999} {
		req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/whatever/port-token", portTokenRequestBody(port))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer mock-token-brice")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden {
			t.Fatalf("port %d: expected 403, got %d. Body: %s", port, w.Code, w.Body.String())
		}
	}
}

func TestGeneratePortAccessToken_SessionNotFound(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.test")
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/does-not-exist/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGeneratePortAccessToken_ForeignSession(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.test")
	ClearMockStore()
	r := SetupRouter()

	store.mu.Lock()
	store.sessions[HashUserNamespace("alex")+"/session1"] = map[string]interface{}{
		"id":     "session1",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusRunning,
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/session1/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGeneratePortAccessToken_SessionNotRunning(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.test")
	ClearMockStore()
	r := SetupRouter()

	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/session1"] = map[string]interface{}{
		"id":     "session1",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusStopped,
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/session1/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d. Body: %s", w.Code, w.Body.String())
	}
}

func TestGeneratePortAccessToken_Success(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.corp.internal")
	ClearMockStore()
	r := SetupRouter()

	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/session1"] = map[string]interface{}{
		"id":     "session1",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusRunning,
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/session1/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing data field: %s", w.Body.String())
	}

	token, _ := data["token"].(string)
	if token == "" {
		t.Error("expected a non-empty token")
	}
	host, _ := data["host"].(string)
	slug := HashUserNamespace("brice")[len("vdi-"):]
	wantHost := "8888-" + slug + ".vdi.corp.internal"
	if host != wantHost {
		t.Errorf("expected host %q, got %q", wantHost, host)
	}
	// Plain-HTTP request (no X-Forwarded-Proto, no TLS): the minted URL must
	// be usable as-is, i.e. http:// in this dev-style invocation.
	wantURL := "http://" + wantHost + "/__vdi/auth?token=" + token + "&r=%2F"
	if data["url"] != wantURL {
		t.Errorf("expected url %q, got %q", wantURL, data["url"])
	}
	if expiresIn, ok := data["expiresIn"].(float64); !ok || expiresIn <= 0 {
		t.Errorf("expected a positive expiresIn, got %v", data["expiresIn"])
	}
}

// TestGeneratePortAccessToken_URLSchemeFollowsForwardedProto locks the
// review fix: behind a TLS-terminating ingress the minted URL is https;
// the scheme is derived from X-Forwarded-Proto instead of being hardcoded.
func TestGeneratePortAccessToken_URLSchemeFollowsForwardedProto(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.corp.internal")
	ClearMockStore()
	r := SetupRouter()

	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/session1"] = map[string]interface{}{
		"id":     "session1",
		"user":   "brice",
		"status": v1alpha1.VdiSessionStatusRunning,
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/session1/port-token", portTokenRequestBody(8888))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, _ := resp["data"].(map[string]interface{})
	url, _ := data["url"].(string)
	slug := HashUserNamespace("brice")[len("vdi-"):]
	wantURL := "https://8888-" + slug + ".vdi.corp.internal/__vdi/auth?token="
	if !strings.HasPrefix(url, wantURL) {
		t.Errorf("expected url starting with %q, got %q", wantURL, url)
	}
}

func TestGetPortProxyConfig_Enabled(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "vdi.corp.internal")
	t.Setenv("PORT_PROXY_ALLOWED_PORTS", "3000,8080")
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/port-proxy/config", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing data field: %s", w.Body.String())
	}
	if data["enabled"] != true {
		t.Errorf("expected enabled=true, got %v", data["enabled"])
	}
	if data["domain"] != "vdi.corp.internal" {
		t.Errorf("expected domain vdi.corp.internal, got %v", data["domain"])
	}
	wantSlug := HashUserNamespace("brice")[len("vdi-"):]
	if data["slug"] != wantSlug {
		t.Errorf("expected slug %q, got %v", wantSlug, data["slug"])
	}
	ports, ok := data["allowedPorts"].([]interface{})
	if !ok || len(ports) != 2 {
		t.Errorf("expected 2 allowed ports, got %v", data["allowedPorts"])
	}
}

func TestGetPortProxyConfig_Disabled(t *testing.T) {
	t.Setenv("PORT_PROXY_DOMAIN", "")
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/port-proxy/config", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing data field: %s", w.Body.String())
	}
	if data["enabled"] != false {
		t.Errorf("expected enabled=false, got %v", data["enabled"])
	}
}
