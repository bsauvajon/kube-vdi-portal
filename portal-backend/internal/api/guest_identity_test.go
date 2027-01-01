package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Chantier 1: a reserved guest username must be refused at session creation
// with an explicit 400 before any CRD is created.
func TestCreateVdiSession_RejectsReservedUsername(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body, _ := json.Marshal(map[string]string{
		"name":         "reserved-test",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	})
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "root")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for a reserved username, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	errObj, _ := resp["error"].(map[string]interface{})
	if errObj["code"] != "INVALID_IDENTITY" {
		t.Errorf("Expected INVALID_IDENTITY error code, got %v", errObj["code"])
	}
}

// Chantier 1: same fail-closed validation for batch job creation.
func TestCreateVdiBatchJob_RejectsReservedUsername(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body, _ := json.Marshal(map[string]string{
		"name":    "reserved-job",
		"command": "id",
	})
	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "vdi-selkies")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for a reserved username, got %d (%s)", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	errObj, _ := resp["error"].(map[string]interface{})
	if errObj["code"] != "INVALID_IDENTITY" {
		t.Errorf("Expected INVALID_IDENTITY error code, got %v", errObj["code"])
	}
}
