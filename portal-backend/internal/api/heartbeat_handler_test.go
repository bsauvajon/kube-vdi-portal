package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
)

func TestHeartbeatVdiSession_UpdatesLastActiveTime(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := HashUserNamespace("brice")
	sessionID := "test-session"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionID] = map[string]interface{}{
		"metadata": map[string]interface{}{"name": sessionID},
		"status":   map[string]interface{}{"status": v1alpha1.VdiSessionStatusRunning},
	}
	store.mu.Unlock()

	body, _ := json.Marshal(map[string]string{"activityType": "ping"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/"+sessionID+"/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Missing 'data' field: %s", w.Body.String())
	}
	if _, hasTime := data["lastActiveTime"]; !hasTime {
		t.Errorf("Expected lastActiveTime in response, got: %v", data)
	}

	store.mu.RLock()
	sess := store.sessions[namespace+"/"+sessionID]
	status := sess["status"].(map[string]interface{})
	store.mu.RUnlock()

	if status["lastActiveTime"] == "" || status["lastActiveTime"] == nil {
		t.Errorf("Expected lastActiveTime to be set in store, got: %v", status["lastActiveTime"])
	}
}

func TestHeartbeatVdiSession_ClearsInactivityWarning(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := HashUserNamespace("brice")
	sessionID := "warn-session"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionID] = map[string]interface{}{
		"metadata": map[string]interface{}{"name": sessionID},
		"status": map[string]interface{}{
			"status":                v1alpha1.VdiSessionStatusRunning,
			"inactivityWarningTime": "2026-06-28T10:00:00Z",
			"inactivityDeadline":    "2026-06-28T10:15:00Z",
		},
	}
	store.mu.Unlock()

	body, _ := json.Marshal(map[string]string{"activityType": "input"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/"+sessionID+"/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	store.mu.RLock()
	sess := store.sessions[namespace+"/"+sessionID]
	status := sess["status"].(map[string]interface{})
	store.mu.RUnlock()

	if _, exists := status["inactivityWarningTime"]; exists {
		t.Errorf("Expected inactivityWarningTime to be cleared, but it's still set: %v", status["inactivityWarningTime"])
	}
	if _, exists := status["inactivityDeadline"]; exists {
		t.Errorf("Expected inactivityDeadline to be cleared, but it's still set: %v", status["inactivityDeadline"])
	}
}

func TestHeartbeatVdiSession_NotFound(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body, _ := json.Marshal(map[string]string{"activityType": "ping"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/nonexistent-session/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("Expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHeartbeatVdiSession_InvalidSessionName(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body, _ := json.Marshal(map[string]string{"activityType": "ping"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/INVALID_NAME!!/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for invalid session name, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHeartbeatVdiSession_MissingUserID(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body, _ := json.Marshal(map[string]string{"activityType": "ping"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/test-session/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for missing user ID, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHeartbeatVdiSession_AcceptsProcessActivityType(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := HashUserNamespace("brice")
	sessionID := "test-session"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionID] = map[string]interface{}{
		"metadata": map[string]interface{}{"name": sessionID},
		"status":   map[string]interface{}{"status": v1alpha1.VdiSessionStatusRunning},
	}
	store.mu.Unlock()

	body, _ := json.Marshal(map[string]string{"activityType": "process"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/"+sessionID+"/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 for activityType=process, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHeartbeatVdiSession_InvalidActivityType(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := HashUserNamespace("brice")
	sessionID := "test-session"

	store.mu.Lock()
	store.sessions[namespace+"/"+sessionID] = map[string]interface{}{
		"metadata": map[string]interface{}{"name": sessionID},
		"status":   map[string]interface{}{"status": v1alpha1.VdiSessionStatusRunning},
	}
	store.mu.Unlock()

	body, _ := json.Marshal(map[string]string{"activityType": "invalid"})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/"+sessionID+"/heartbeat", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for invalid activityType, got %d: %s", w.Code, w.Body.String())
	}
}
