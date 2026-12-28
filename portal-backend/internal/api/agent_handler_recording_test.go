package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kube-vdi/backend/internal/security"
)

// --- Chantier 3 : sessionOptions.recordingEnabled sur le heartbeat agent ---

func TestHandleAgentHeartbeat_MockMode_ResponseIncludesRecordingEnabled(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-recording"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "profile-recording",
	}
	store.profiles["profile-recording"] = map[string]interface{}{
		"recordingEnabled": false,
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	data := resp["data"].(map[string]interface{})
	opts, ok := data["sessionOptions"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing 'sessionOptions' object: %s", w.Body.String())
	}
	if got, exists := opts["recordingEnabled"]; !exists || got != false {
		t.Errorf("sessionOptions.recordingEnabled = %v (exists=%v), want false", got, exists)
	}
}

func TestHandleAgentHeartbeat_MockMode_RecordingEnabledDefaultsTrue(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	ClearMockStore()
	delete(store.profiles, GlobalProfileName)
	delete(store.profiles, "profile-no-recording-field")
	r := SetupRouter()

	namespace := "vdi-test123"
	sessionName := "session-recording-default"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionName] = map[string]interface{}{
		"profileName": "profile-no-recording-field",
	}
	store.agentSecrets[namespace+"/"+sessionName] = "mock-agent-secret"
	store.mu.Unlock()

	token, err := security.IssueAgentToken(namespace, sessionName, "mock-agent-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/internal/agent/heartbeat", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data := resp["data"].(map[string]interface{})
	opts := data["sessionOptions"].(map[string]interface{})
	if got := opts["recordingEnabled"]; got != true {
		t.Errorf("sessionOptions.recordingEnabled = %v, want true (built-in default)", got)
	}
}
