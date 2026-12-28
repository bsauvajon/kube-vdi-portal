package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

func init() {
	gin.SetMode(gin.TestMode)
	DynamicClient = nil
}

func TestCreateVdiSession_Success(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "workspace-unit-test",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusCreated, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response body is missing 'data' field or is malformed: %s", w.Body.String())
	}

	if data["id"] != "workspace-unit-test" {
		t.Errorf("Expected VDI Session ID to be 'workspace-unit-test', got '%v'", data["id"])
	}

	if data["status"] != "Pending" {
		t.Errorf("Expected initial status to be 'Pending', got '%v'", data["status"])
	}
}

func TestCreateVdiSession_Conflict(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "duplicate-session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	// First Create
	req1, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req1.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)

	if w1.Code != http.StatusCreated {
		t.Fatalf("Expected first call to succeed, got: %d", w1.Code)
	}

	// Second Create (Duplicate)
	req2, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)

	if w2.Code != http.StatusConflict {
		t.Errorf("Expected status code %d (Conflict) for duplicate session name, got %d. Body: %s", http.StatusConflict, w2.Code, w2.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w2.Body.Bytes(), &resp)
	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "SESSION_ALREADY_EXISTS" {
		t.Errorf("Expected error code 'SESSION_ALREADY_EXISTS', got '%v'", errData["code"])
	}
}

func TestCreateVdiSession_InvalidName(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	invalidNames := []string{
		"workspace_underscore", // Underscores are not allowed
		"WorkspaceUpper",       // Uppercase not allowed
		"work-space-@",         // Special characters not allowed
		"-start-with-dash",     // Cannot start with dash
		"end-with-dash-",       // Cannot end with dash
		"this-name-is-way-too-long-and-exceeds-the-maximum-allowed-dns-label-limit", // > 63 chars
	}

	for _, name := range invalidNames {
		reqBody := map[string]string{
			"name":         name,
			"profileName":  "golang-dev-standard",
			"resourceTier": "Standard",
		}
		bodyBytes, _ := json.Marshal(reqBody)

		req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()

		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("Expected 400 Bad Request for name '%s', got %d. Body: %s", name, w.Code, w.Body.String())
		}

		var resp map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		errData, ok := resp["error"].(map[string]interface{})
		if !ok || errData["code"] != "INVALID_SESSION_NAME" {
			t.Errorf("Expected error code 'INVALID_SESSION_NAME' for name '%s', got '%v'", name, errData["code"])
		}
	}
}

func TestCreateVdiSession_InvalidTier(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "test-session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "SuperMegaGPU",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request for invalid tier, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "INVALID_PARAMETERS" {
		t.Errorf("Expected error code 'INVALID_PARAMETERS', got '%v'", errData["code"])
	}
}

func TestCreateVdiSession_ProfileNotFound(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "test-session",
		"profileName":  "invalid-profile-xyz",
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected 404 Not Found for missing profile, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "PROFILE_NOT_FOUND" {
		t.Errorf("Expected error code 'PROFILE_NOT_FOUND', got '%v'", errData["code"])
	}
}

func TestCreateVdiSession_RejectsGlobalProfile(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "test-session",
		"profileName":  GlobalProfileName,
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected 404 Not Found for the reserved 'global' profile, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "PROFILE_NOT_FOUND" {
		t.Errorf("Expected error code 'PROFILE_NOT_FOUND', got '%v'", errData["code"])
	}
}

func TestGetVdiProfiles_MockMode_ExcludesGlobal(t *testing.T) {
	ClearMockStore()
	store.mu.Lock()
	store.profiles[GlobalProfileName] = map[string]interface{}{"clipboardEnabled": false}
	store.mu.Unlock()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/vdi-profiles", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].([]interface{})
	if !ok {
		t.Fatalf("Response body is missing 'data' field or is malformed: %s", w.Body.String())
	}
	for _, item := range data {
		profile, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		metadata, _ := profile["metadata"].(map[string]interface{})
		if metadata["name"] == GlobalProfileName {
			t.Errorf("Expected the reserved 'global' profile to be excluded from GetVdiProfiles, got it in response: %v", data)
		}
	}
}

func TestGetVdiProfiles_LiveMode_ExcludesGlobal(t *testing.T) {
	global := agentProfileObject(GlobalProfileName, boolPtr(false))
	image := agentProfileObject("image-profile", nil)
	_, cleanup := newAgentFakeClient(global, image)
	defer cleanup()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/vdi-profiles", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].([]interface{})
	if !ok {
		t.Fatalf("Response body is missing 'data' field or is malformed: %s", w.Body.String())
	}
	if len(data) != 1 {
		t.Fatalf("Expected exactly 1 profile (global excluded), got %d: %v", len(data), data)
	}
	profile, _ := data[0].(map[string]interface{})
	metadata, _ := profile["metadata"].(map[string]interface{})
	if metadata["name"] != "image-profile" {
		t.Errorf("Expected the remaining profile to be 'image-profile', got '%v'", metadata["name"])
	}
}

func TestGetVdiSessions_MultiUserIsolation(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// 1. Create a session for User A ("brice")
	reqA := map[string]string{
		"name":         "session-brice",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyA, _ := json.Marshal(reqA)
	req1, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyA))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-User-Id", "brice")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)

	// 2. Create a session for User B ("alice")
	reqB := map[string]string{
		"name":         "session-alice",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyB, _ := json.Marshal(reqB)
	req2, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyB))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-User-Id", "alice")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)

	// 3. Query sessions for User A ("brice")
	getReqA, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	getReqA.Header.Set("X-User-Id", "brice")
	getW1 := httptest.NewRecorder()
	r.ServeHTTP(getW1, getReqA)

	if getW1.Code != http.StatusOK {
		t.Fatalf("Failed to fetch sessions for User A: %d", getW1.Code)
	}

	var respA map[string]interface{}
	_ = json.Unmarshal(getW1.Body.Bytes(), &respA)
	dataA, _ := respA["data"].([]interface{})

	if len(dataA) != 1 {
		t.Fatalf("Expected User A to have exactly 1 session, got %d", len(dataA))
	}
	sessA := dataA[0].(map[string]interface{})
	if sessA["id"] != "session-brice" || sessA["user"] != "brice" {
		t.Errorf("Unexpected session content for User A: %v", sessA)
	}

	// 4. Query sessions for User B ("alice")
	getReqB, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	getReqB.Header.Set("X-User-Id", "alice")
	getW2 := httptest.NewRecorder()
	r.ServeHTTP(getW2, getReqB)

	var respB map[string]interface{}
	_ = json.Unmarshal(getW2.Body.Bytes(), &respB)
	dataB, _ := respB["data"].([]interface{})

	if len(dataB) != 1 {
		t.Fatalf("Expected User B to have exactly 1 session, got %d", len(dataB))
	}
	sessB := dataB[0].(map[string]interface{})
	if sessB["id"] != "session-alice" || sessB["user"] != "alice" {
		t.Errorf("Unexpected session content for User B: %v", sessB)
	}
}

func TestSessionStateControls(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// 1. Create a session for User "brice"
	reqCreate := map[string]string{
		"name":         "workstation-control",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	body, _ := json.Marshal(reqCreate)
	req1, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(body))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-User-Id", "brice")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)

	if w1.Code != http.StatusCreated {
		t.Fatalf("Expected session creation to succeed, got status: %d", w1.Code)
	}

	// 2. Test Stop action
	reqStop, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/workstation-control/stop", nil)
	reqStop.Header.Set("X-User-Id", "brice")
	wStop := httptest.NewRecorder()
	r.ServeHTTP(wStop, reqStop)

	if wStop.Code != http.StatusOK {
		t.Errorf("Expected Stop to return status 200, got %d", wStop.Code)
	}

	var respStop map[string]interface{}
	_ = json.Unmarshal(wStop.Body.Bytes(), &respStop)
	dataStop, ok := respStop["data"].(map[string]interface{})
	if !ok || dataStop["status"] != v1alpha1.VdiSessionStatusStopped {
		t.Errorf("Expected status to be ARRÊTÉE, got: %v", dataStop["status"])
	}

	// 3. Test Start action
	reqStart, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/workstation-control/start", nil)
	reqStart.Header.Set("X-User-Id", "brice")
	wStart := httptest.NewRecorder()
	r.ServeHTTP(wStart, reqStart)

	if wStart.Code != http.StatusOK {
		t.Errorf("Expected Start to return status 200, got %d", wStart.Code)
	}

	var respStart map[string]interface{}
	_ = json.Unmarshal(wStart.Body.Bytes(), &respStart)
	dataStart, ok := respStart["data"].(map[string]interface{})
	if !ok || dataStart["status"] != v1alpha1.VdiSessionStatusRunning {
		t.Errorf("Expected status to be DÉMARRÉE, got: %v", dataStart["status"])
	}

	// 4. Test Restart action
	reqRestart, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/workstation-control/restart", nil)
	reqRestart.Header.Set("X-User-Id", "brice")
	wRestart := httptest.NewRecorder()
	r.ServeHTTP(wRestart, reqRestart)

	if wRestart.Code != http.StatusOK {
		t.Errorf("Expected Restart to return status 200, got %d", wRestart.Code)
	}

	var respRestart map[string]interface{}
	_ = json.Unmarshal(wRestart.Body.Bytes(), &respRestart)
	dataRestart, ok := respRestart["data"].(map[string]interface{})
	if !ok || dataRestart["status"] != v1alpha1.VdiSessionStatusRunning {
		t.Errorf("Expected status to be DÉMARRÉE, got: %v", dataRestart["status"])
	}

	// 5. Test Stop on non-existent session
	reqStopMissing, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/missing-workstation/stop", nil)
	reqStopMissing.Header.Set("X-User-Id", "brice")
	wStopMissing := httptest.NewRecorder()
	r.ServeHTTP(wStopMissing, reqStopMissing)

	if wStopMissing.Code != http.StatusNotFound {
		t.Errorf("Expected Stop on missing session to return 404, got %d", wStopMissing.Code)
	}
}

func TestCORSAndUserIdValidation(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// 1. Verify CORS headers for a GET request with an Origin header
	reqGet, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	reqGet.Header.Set("Origin", "http://localhost:5173")
	reqGet.Header.Set("X-User-Id", "brice")
	wGet := httptest.NewRecorder()
	r.ServeHTTP(wGet, reqGet)

	if wGet.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Errorf("Expected Access-Control-Allow-Origin to be 'http://localhost:5173', got '%s'", wGet.Header().Get("Access-Control-Allow-Origin"))
	}
	if wGet.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("Expected Access-Control-Allow-Credentials to be 'true', got '%s'", wGet.Header().Get("Access-Control-Allow-Credentials"))
	}

	// 2. Verify OPTIONS preflight request
	reqOptions, _ := http.NewRequest("OPTIONS", "/api/v1/vdi-sessions", nil)
	reqOptions.Header.Set("Origin", "http://localhost:5173")
	wOptions := httptest.NewRecorder()
	r.ServeHTTP(wOptions, reqOptions)

	if wOptions.Code != http.StatusNoContent {
		t.Errorf("Expected OPTIONS request to return status 204, got %d", wOptions.Code)
	}

	// 3. Verify missing X-User-Id uses default "brice" and succeeds for GET
	reqMissingUser, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	wMissingUser := httptest.NewRecorder()
	r.ServeHTTP(wMissingUser, reqMissingUser)

	if wMissingUser.Code != http.StatusOK {
		t.Errorf("Expected GET to succeed with missing X-User-Id (defaulting to brice), got status %d", wMissingUser.Code)
	}

	// 4. Verify invalid X-User-Id header results in 400 Bad Request
	reqInvalidUser, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	reqInvalidUser.Header.Set("X-User-Id", "invalid_user_!!")
	wInvalidUser := httptest.NewRecorder()
	r.ServeHTTP(wInvalidUser, reqInvalidUser)

	if wInvalidUser.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request for invalid X-User-Id, got status %d. Body: %s", wInvalidUser.Code, wInvalidUser.Body.String())
	}

	var respInvalidUser map[string]interface{}
	_ = json.Unmarshal(wInvalidUser.Body.Bytes(), &respInvalidUser)
	errData, ok := respInvalidUser["error"].(map[string]interface{})
	if !ok || errData["code"] != "INVALID_USER_ID" {
		t.Errorf("Expected error code 'INVALID_USER_ID' for invalid X-User-Id, got '%v'", errData["code"])
	}
}

func TestGetNfsQuota(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/nfs-quota", nil)
	req.Header.Set("X-User-Id", "alex")
	req.Header.Set("Origin", "http://localhost:5173")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status code 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' field or is malformed: %s", w.Body.String())
	}

	if _, ok := data["used"]; !ok {
		t.Errorf("Expected 'used' field in quota data")
	}
	if _, ok := data["quota"]; !ok {
		t.Errorf("Expected 'quota' field in quota data")
	}

	// Verify CORS header
	if w.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Errorf("Expected CORS Origin to be matched, got '%s'", w.Header().Get("Access-Control-Allow-Origin"))
	}

	// Test invalid X-User-Id
	reqBad, _ := http.NewRequest("GET", "/api/v1/nfs-quota", nil)
	reqBad.Header.Set("X-User-Id", "invalid_name_!")
	wBad := httptest.NewRecorder()
	r.ServeHTTP(wBad, reqBad)

	if wBad.Code != http.StatusBadRequest {
		t.Errorf("Expected status code 400 for invalid user id, got %d", wBad.Code)
	}
}

func TestUpdateVdiSessionTier(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// 1. Create session first
	reqCreate := map[string]string{
		"name":         "test-tier-update",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyCreate, _ := json.Marshal(reqCreate)
	req1, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyCreate))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-User-Id", "alex")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("Expected session creation to succeed, got status: %d", w1.Code)
	}

	// 2. Update resource tier to GPU
	reqUpdate := map[string]string{
		"resourceTier": "GPU",
	}
	bodyUpdate, _ := json.Marshal(reqUpdate)
	req2, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/test-tier-update/tier", bytes.NewBuffer(bodyUpdate))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-User-Id", "alex")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("Expected tier update to return 200, got %d. Body: %s", w2.Code, w2.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w2.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok || data["resourceTier"] != "gpu" {
		t.Errorf("Expected resourceTier to be updated to gpu, got: %v", data["resourceTier"])
	}

	// 3. Verify session resources are updated in GET list
	reqGet, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	reqGet.Header.Set("X-User-Id", "alex")
	wGet := httptest.NewRecorder()
	r.ServeHTTP(wGet, reqGet)

	var respGet map[string]interface{}
	_ = json.Unmarshal(wGet.Body.Bytes(), &respGet)
	dataGet, _ := respGet["data"].([]interface{})
	if len(dataGet) != 1 {
		t.Fatalf("Expected exactly 1 session, got %d", len(dataGet))
	}
	sess := dataGet[0].(map[string]interface{})
	if sess["resourceTier"] != "gpu" {
		t.Errorf("Expected resourceTier inside session to be gpu, got '%v'", sess["resourceTier"])
	}
	resources, _ := sess["resources"].(map[string]interface{})
	if resources["cpu"] != "4" || resources["ram"] != "8Gi" {
		t.Errorf("Expected cpu to be 4 and ram to be 8Gi, got cpu=%v, ram=%v", resources["cpu"], resources["ram"])
	}

	// 4. Test invalid tier name
	reqBadTier := map[string]string{
		"resourceTier": "InvalidSuperTier",
	}
	bodyBad, _ := json.Marshal(reqBadTier)
	req3, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/test-tier-update/tier", bytes.NewBuffer(bodyBad))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("X-User-Id", "alex")
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)

	if w3.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 Bad Request for invalid tier, got %d", w3.Code)
	}

	// 5. Test missing session tier update
	req4, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/non-existent-vdi/tier", bytes.NewBuffer(bodyUpdate))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("X-User-Id", "alex")
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, req4)

	if w4.Code != http.StatusNotFound {
		t.Errorf("Expected 404 Not Found for missing session tier update, got %d", w4.Code)
	}
}

func TestVdiSessionVncAuthAndOwnership(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// 1. Create a VDI session for user "brice"
	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/test-vnc-session"] = map[string]interface{}{
		"id":           "test-vnc-session",
		"user":         "brice",
		"displayName":  "Test VNC Session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusRunning,
		"ip":           "127.0.0.1",
		"vncPort":      int64(8443),
		"vncToken":     "mock-vnc-token-12345",
	}
	// Create a session in namespace HashUserNamespace("alex") owned by "brice" (to trigger forbidden check)
	store.sessions[HashUserNamespace("alex")+"/test-vnc-session"] = map[string]interface{}{
		"id":           "test-vnc-session",
		"user":         "brice",
		"displayName":  "Test VNC Session Mismatch",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusRunning,
		"ip":           "127.0.0.1",
		"vncPort":      int64(8443),
		"vncToken":     "mock-vnc-token-12345",
	}
	store.mu.Unlock()

	// Case A: No token -> 401 Unauthorized
	reqA, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session/vnc", nil)
	wA := httptest.NewRecorder()
	r.ServeHTTP(wA, reqA)

	if wA.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized for no token, got %d", wA.Code)
	}

	// Case B: Invalid token format -> 401 Unauthorized
	reqB, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session/vnc?token=bad-token-format", nil)
	wB := httptest.NewRecorder()
	r.ServeHTTP(wB, reqB)

	if wB.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 Unauthorized for invalid token, got %d", wB.Code)
	}

	// Case C: Valid token for "alex", but session is owned by "brice" -> 403 Forbidden
	reqC, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session/vnc?token=mock-token-alex", nil)
	wC := httptest.NewRecorder()
	r.ServeHTTP(wC, reqC)

	if wC.Code != http.StatusForbidden {
		t.Errorf("Expected 403 Forbidden for wrong user ownership, got %d. Body: %s", wC.Code, wC.Body.String())
	}

	// Case D1: Standard HTTP GET without trailing slash -> 302 Redirect
	reqD1, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session/vnc?token=mock-token-brice", nil)
	wD1 := httptest.NewRecorder()
	r.ServeHTTP(wD1, reqD1)

	if wD1.Code != http.StatusFound {
		t.Errorf("Expected 302 Found for redirect, got %d. Body: %s", wD1.Code, wD1.Body.String())
	}

	// Case D2: Standard HTTP GET with trailing slash -> 502 Bad Gateway (connection refused to target IP 127.0.0.1:8443)
	reqD2, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session/vnc/?token=mock-token-brice", nil)
	wD2 := httptest.NewRecorder()
	r.ServeHTTP(wD2, reqD2)

	if wD2.Code != http.StatusBadGateway {
		t.Errorf("Expected 502 Bad Gateway for failed proxy connection, got %d. Body: %s", wD2.Code, wD2.Body.String())
	}

	// Case E: Session is not running (status != DÉMARRÉE) -> 503 Service Unavailable
	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/test-vnc-session-stopped"] = map[string]interface{}{
		"id":           "test-vnc-session-stopped",
		"user":         "brice",
		"displayName":  "Stopped Session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusStopped,
		"ip":           "127.0.0.1",
		"vncPort":      int64(8443),
		"vncToken":     "mock-vnc-token-12345",
	}
	store.mu.Unlock()

	reqE, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session-stopped/vnc?token=mock-token-brice", nil)
	wE := httptest.NewRecorder()
	r.ServeHTTP(wE, reqE)

	if wE.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected 503 Service Unavailable for stopped session, got %d. Body: %s", wE.Code, wE.Body.String())
	}

	var respE map[string]interface{}
	_ = json.Unmarshal(wE.Body.Bytes(), &respE)
	errE, ok := respE["error"].(map[string]interface{})
	if !ok || errE["code"] != "SESSION_NOT_RUNNING" {
		t.Errorf("Expected error code 'SESSION_NOT_RUNNING', got '%v'", errE["code"])
	}

	// Case F: Session has no IP -> 503 Service Unavailable
	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/test-vnc-session-no-ip"] = map[string]interface{}{
		"id":           "test-vnc-session-no-ip",
		"user":         "brice",
		"displayName":  "No IP Session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusRunning,
		"vncPort":      int64(8443),
		"vncToken":     "mock-vnc-token-12345",
	}
	store.mu.Unlock()

	reqF, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-vnc-session-no-ip/vnc?token=mock-token-brice", nil)
	wF := httptest.NewRecorder()
	r.ServeHTTP(wF, reqF)

	if wF.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected 503 Service Unavailable for session with no IP, got %d. Body: %s", wF.Code, wF.Body.String())
	}

	var respF map[string]interface{}
	_ = json.Unmarshal(wF.Body.Bytes(), &respF)
	errF, ok := respF["error"].(map[string]interface{})
	if !ok || errF["code"] != "VM_IP_NOT_FOUND" {
		t.Errorf("Expected error code 'VM_IP_NOT_FOUND', got '%v'", errF["code"])
	}
}

func TestGenerateVncSessionToken(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// 1. Create a session for User "brice" in status "DÉMARRÉE"
	store.mu.Lock()
	store.sessions[HashUserNamespace("brice")+"/test-token-session"] = map[string]interface{}{
		"id":           "test-token-session",
		"user":         "brice",
		"displayName":  "Test Token Session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusRunning,
		"ip":           "127.0.0.1",
		"vncPort":      int64(8443),
		"vncToken":     "mock-vnc-token-12345",
	}
	// 2. Create another session in status "ARRÊTÉE"
	store.sessions[HashUserNamespace("brice")+"/test-token-stopped"] = map[string]interface{}{
		"id":           "test-token-stopped",
		"user":         "brice",
		"displayName":  "Stopped Token Session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusStopped,
	}
	// 3. Create a session in HashUserNamespace("alex") owned by "brice" to test Forbidden (403)
	store.sessions[HashUserNamespace("alex")+"/test-token-session"] = map[string]interface{}{
		"id":           "test-token-session",
		"user":         "brice",
		"displayName":  "Test Token Session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
		"status":       v1alpha1.VdiSessionStatusRunning,
	}
	store.mu.Unlock()

	// Case 1: Success token generation
	req1, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/test-token-session/vnc-token", nil)
	req1.Header.Set("Authorization", "Bearer mock-token-brice")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)

	if w1.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for token generation, got %d. Body: %s", w1.Code, w1.Body.String())
	}

	var resp1 map[string]interface{}
	_ = json.Unmarshal(w1.Body.Bytes(), &resp1)
	data1, ok := resp1["data"].(map[string]interface{})
	if !ok || data1["token"] == "" {
		t.Fatalf("Expected token string in response data, got: %v", resp1)
	}

	tokenStr := data1["token"].(string)

	// Case 2: Verification of generated visual token works in middleware
	req2, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/test-token-session/vnc/?token="+tokenStr, nil)
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	// Since 127.0.0.1:8443 is not running KasmVNC in test, proxying will try to connect and return 502 Bad Gateway.
	// But it means OIDC middleware successfully authorized it! (If unauthorized, it would return 401).
	if w2.Code != http.StatusBadGateway {
		t.Errorf("Expected 502 Bad Gateway for successful authorization but failed target connection, got %d. Body: %s", w2.Code, w2.Body.String())
	}

	// Case 3: Forbidden request for another user's session
	req3, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/test-token-session/vnc-token", nil)
	req3.Header.Set("Authorization", "Bearer mock-token-alex")
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)

	if w3.Code != http.StatusForbidden {
		t.Errorf("Expected 403 Forbidden for wrong user ownership, got %d", w3.Code)
	}

	// Case 4: Service Unavailable for stopped session
	req4, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/test-token-stopped/vnc-token", nil)
	req4.Header.Set("Authorization", "Bearer mock-token-brice")
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, req4)

	if w4.Code != http.StatusServiceUnavailable {
		t.Errorf("Expected 503 Service Unavailable for stopped session, got %d", w4.Code)
	}
}

func TestStopSessionDoesNotAffectBatchJobs(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	userId := "brice"
	namespace := HashUserNamespace(userId)

	// Seed a running session in the mock store
	store.mu.Lock()
	store.sessions[namespace+"/my-session"] = map[string]interface{}{
		"id":      "my-session",
		"user":    userId,
		"status":  v1alpha1.VdiSessionStatusRunning,
		"running": true,
	}
	// Seed a running batch job in the same namespace
	originalBatchJob := map[string]interface{}{
		"id":     "train-job",
		"user":   userId,
		"status": "Running",
	}
	store.batchJobs[namespace+"/train-job"] = originalBatchJob
	batchJobSnapshot := maps.Clone(originalBatchJob)
	store.mu.Unlock()

	// Stop the session
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/my-session/stop", nil)
	req.Header.Set("X-User-Id", userId)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK on stop, got %d. Body: %s", w.Code, w.Body.String())
	}

	// Session must be stopped
	store.mu.RLock()
	sessRaw := store.sessions[namespace+"/my-session"]
	batchJobRaw := store.batchJobs[namespace+"/train-job"]
	var sess map[string]interface{}
	if sessRaw != nil {
		sess = maps.Clone(sessRaw)
	}
	var batchJob map[string]interface{}
	if batchJobRaw != nil {
		batchJob = maps.Clone(batchJobRaw)
	}
	store.mu.RUnlock()

	if sess == nil {
		t.Fatal("Session not found")
	}
	if sess["status"] != v1alpha1.VdiSessionStatusStopped {
		t.Errorf("Expected session status 'ARRÊTÉE', got '%v'", sess["status"])
	}

	// Batch job must be byte-for-byte unchanged: session stop must never touch batch resources.
	if batchJob == nil {
		t.Fatal("Batch job was deleted by the stop session handler")
	}
	if !reflect.DeepEqual(batchJob, batchJobSnapshot) {
		t.Errorf("Expected batch job to be byte-for-byte unchanged by session stop, got diff:\nbefore: %+v\nafter:  %+v", batchJobSnapshot, batchJob)
	}
}

// newRestartFakeClient installs a fake dynamic client that knows the session
// and VMI resources, and restores the previous DynamicClient on cleanup.
func newRestartFakeClient(t *testing.T, objects ...runtime.Object) *fake.FakeDynamicClient {
	t.Helper()
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvr.Session: "VdiSessionList",
		gvr.Vmi:     "VirtualMachineInstanceList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
	old := DynamicClient
	DynamicClient = client
	t.Cleanup(func() { DynamicClient = old })
	return client
}

func runningSessionObject(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"running": true,
			},
		},
	}
}

func vmiObject(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
		},
	}
}

// TestRestartVdiSession_LiveDeletesVMI guards against the pre-revert Pod-model
// leftover: a running session's restart must delete the VMI (which the session
// controller then recreates), never a core/v1 Pod.
func TestRestartVdiSession_LiveDeletesVMI(t *testing.T) {
	const userID = "brice"
	const sessionName = "workstation-control"
	namespace := HashUserNamespace(userID)

	client := newRestartFakeClient(t,
		runningSessionObject(namespace, sessionName),
		vmiObject(namespace, sessionName),
	)

	r := SetupRouter()
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/"+sessionName+"/restart", nil)
	req.Header.Set("X-User-Id", userID)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected restart to return 200, got %d (body: %s)", w.Code, w.Body.String())
	}

	// The VMI must be gone.
	_, err := client.Resource(gvr.Vmi).Namespace(namespace).Get(context.Background(), sessionName, metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected VMI %q to be deleted, got err=%v", sessionName, err)
	}

	// The session CRD must survive so the controller can recreate the VMI.
	if _, err := client.Resource(gvr.Session).Namespace(namespace).Get(context.Background(), sessionName, metav1.GetOptions{}); err != nil {
		t.Errorf("Expected session %q to survive restart, got err=%v", sessionName, err)
	}
}

func vmiObjectWithStatus(namespace, name, phase string) *unstructured.Unstructured {
	obj := vmiObject(namespace, name)
	obj.Object["status"] = map[string]interface{}{
		"phase":    phase,
		"nodeName": "node-1",
		"interfaces": []interface{}{
			map[string]interface{}{"ipAddress": "10.0.0.5"},
		},
	}
	return obj
}

// TestGetVdiSessionStatus_LiveReportsVMI verifies the session detail endpoint
// surfaces the VMI status (not a core/v1 Pod named after the session, which
// never exists under the KubeVirt model).
func TestGetVdiSessionStatus_LiveReportsVMI(t *testing.T) {
	const userID = "brice"
	const sessionName = "workstation-control"
	namespace := HashUserNamespace(userID)

	newRestartFakeClient(t,
		runningSessionObject(namespace, sessionName),
		vmiObjectWithStatus(namespace, sessionName, "Running"),
	)

	r := SetupRouter()
	req, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/"+sessionName+"/status", nil)
	req.Header.Set("X-User-Id", userID)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status endpoint to return 200, got %d (body: %s)", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Failed to unmarshal response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response missing 'data': %s", w.Body.String())
	}
	if _, hasPod := data["pod"]; hasPod {
		t.Errorf("Expected no 'pod' field under the KubeVirt model, got: %v", data["pod"])
	}
	vmi, ok := data["vmi"].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected 'vmi' status in response, got: %s", w.Body.String())
	}
	if vmi["phase"] != "Running" {
		t.Errorf("Expected VMI phase 'Running', got '%v'", vmi["phase"])
	}
}

func TestCreateVdiSession_MockDesktopStackSelkiesHidesMasterToken(t *testing.T) {
	ClearMockStore()
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "selkies-mock-session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d: %s", w.Code, w.Body.String())
	}

	key := HashUserNamespace("alex") + "/selkies-mock-session"
	store.mu.RLock()
	tok, _ := store.sessions[key]["selkiesMasterToken"].(string)
	store.mu.RUnlock()
	if tok == "" {
		t.Fatalf("Expected mock session to store a selkiesMasterToken for the heartbeat mock path")
	}

	// GET /vdi-sessions must expose desktopStack but never the master token.
	getReq, _ := http.NewRequest("GET", "/api/v1/vdi-sessions", nil)
	getReq.Header.Set("X-User-Id", "alex")
	getW := httptest.NewRecorder()
	r.ServeHTTP(getW, getReq)
	if getW.Code != http.StatusOK {
		t.Fatalf("GetVdiSessions failed: %d: %s", getW.Code, getW.Body.String())
	}
	var listResp map[string]interface{}
	_ = json.Unmarshal(getW.Body.Bytes(), &listResp)
	dataList, _ := listResp["data"].([]interface{})
	if len(dataList) != 1 {
		t.Fatalf("Expected 1 session, got %d", len(dataList))
	}
	sess := dataList[0].(map[string]interface{})
	if sess["desktopStack"] != "selkies" {
		t.Errorf("desktopStack = %v, want selkies", sess["desktopStack"])
	}
	if _, leaked := sess["selkiesMasterToken"]; leaked {
		t.Errorf("selkiesMasterToken must never appear in GetVdiSessions response")
	}

	// GET /vdi-sessions/:id/status must also never leak the master token.
	statusReq, _ := http.NewRequest("GET", "/api/v1/vdi-sessions/selkies-mock-session/status", nil)
	statusReq.Header.Set("X-User-Id", "alex")
	statusW := httptest.NewRecorder()
	r.ServeHTTP(statusW, statusReq)
	if statusW.Code != http.StatusOK {
		t.Fatalf("GetVdiSessionStatus failed: %d: %s", statusW.Code, statusW.Body.String())
	}
	var statusResp map[string]interface{}
	_ = json.Unmarshal(statusW.Body.Bytes(), &statusResp)
	statusData := statusResp["data"].(map[string]interface{})
	statusSess := statusData["session"].(map[string]interface{})
	if statusSess["desktopStack"] != "selkies" {
		t.Errorf("status session desktopStack = %v, want selkies", statusSess["desktopStack"])
	}
	if _, leaked := statusSess["selkiesMasterToken"]; leaked {
		t.Errorf("selkiesMasterToken must never appear in GetVdiSessionStatus response")
	}
}

func TestCreateVdiSession_MockDesktopStackDefaultsSelkies(t *testing.T) {
	ClearMockStore()
	t.Setenv("VDI_DESKTOP_STACK", "")
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "selkies-mock-session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d: %s", w.Code, w.Body.String())
	}

	key := HashUserNamespace("alex") + "/selkies-mock-session"
	store.mu.RLock()
	sess, ok := store.sessions[key]
	stack := sess["desktopStack"]
	tok, _ := sess["selkiesMasterToken"].(string)
	store.mu.RUnlock()
	if !ok {
		t.Fatalf("Expected mock session to exist")
	}
	if stack != "selkies" {
		t.Errorf("desktopStack = %v, want selkies", stack)
	}
	if tok == "" {
		t.Errorf("Expected a selkiesMasterToken on the default selkies mock session")
	}
}

func TestCreateVdiSession_MockDesktopStackKasmVNCRollback(t *testing.T) {
	ClearMockStore()
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	r := SetupRouter()

	reqBody := map[string]string{
		"name":         "kasmvnc-mock-session",
		"profileName":  "golang-dev-standard",
		"resourceTier": "Standard",
	}
	bodyBytes, _ := json.Marshal(reqBody)
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alex")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d: %s", w.Code, w.Body.String())
	}

	key := HashUserNamespace("alex") + "/kasmvnc-mock-session"
	store.mu.RLock()
	sess, ok := store.sessions[key]
	_, hasToken := sess["selkiesMasterToken"]
	var stack interface{}
	if ok {
		stack = sess["desktopStack"]
	}
	store.mu.RUnlock()
	if !ok {
		t.Fatalf("Expected mock session to exist")
	}
	if stack != "kasmvnc" {
		t.Errorf("desktopStack = %v, want kasmvnc", stack)
	}
	if hasToken {
		t.Errorf("Expected no selkiesMasterToken on kasmvnc mock session")
	}
}

func visualTokenCountForTest(v *security.JWTVerifier) int {
	return reflect.ValueOf(v).Elem().FieldByName("visualTokens").Len()
}

func newVncTokenFakeClient(t *testing.T, objects ...runtime.Object) *fake.FakeDynamicClient {
	t.Helper()
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvr.Session: "VdiSessionList",
		{Group: "", Version: "v1", Resource: "secrets"}: "SecretList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
	old := DynamicClient
	DynamicClient = client
	t.Cleanup(func() { DynamicClient = old })
	return client
}

func vncTokenSelkiesSessionObject(namespace, name, user string, port int64) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"user": user,
			},
			"status": map[string]interface{}{
				"status":       v1alpha1.VdiSessionStatusRunning,
				"desktopStack": "selkies",
				"ip":           "127.0.0.1",
				"vncPort":      port,
			},
		},
	}
}

func vncTokenSelkiesMasterSecret(namespace, name, value string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      name + selkiesMasterSecretSuffix,
				"namespace": namespace,
			},
			"stringData": map[string]interface{}{"value": value},
			"type":       "Opaque",
		},
	}
}

func postVncToken(t *testing.T, r http.Handler, name, userID string) *httptest.ResponseRecorder {
	t.Helper()
	req, _ := http.NewRequest("POST", "/api/v1/vdi-sessions/"+name+"/vnc-token", nil)
	req.Header.Set("Authorization", "Bearer mock-token-"+userID)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestGenerateVncSessionToken_SelkiesProvisionsSessionToken(t *testing.T) {
	ClearMockStore()
	t.Cleanup(ClearMockStore)
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	oldDynamic := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = oldDynamic })

	r := SetupRouter()
	userID := "brice"
	name := "selkies-mock-session"
	store.mu.Lock()
	store.sessions[HashUserNamespace(userID)+"/"+name] = map[string]interface{}{
		"id":           name,
		"user":         userID,
		"status":       v1alpha1.VdiSessionStatusRunning,
		"desktopStack": "selkies",
	}
	store.mu.Unlock()

	w := postVncToken(t, r, name, userID)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d. Body: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing data object in response: %v", resp)
	}
	visualToken, _ := data["token"].(string)
	if visualToken == "" {
		t.Fatalf("expected visual token string, got %v", data)
	}
	selkiesToken, _ := data["selkiesToken"].(string)
	if len(selkiesToken) != 32 {
		t.Fatalf("selkiesToken = %q, want 32 hex characters", selkiesToken)
	}
	if _, err := hex.DecodeString(selkiesToken); err != nil {
		t.Fatalf("selkiesToken %q is not hex: %v", selkiesToken, err)
	}
	if selkiesToken == visualToken {
		t.Fatal("selkiesToken must differ from visual token")
	}
	if got, ok := TokenVerifier.ValidateVisualTokenNoConsume(visualToken, name); !ok || got != userID {
		t.Fatalf("visual token not registered for %q: user=%q ok=%v", userID, got, ok)
	}
}

func TestGenerateVncSessionToken_KasmVNCOmitsSelkiesToken(t *testing.T) {
	ClearMockStore()
	t.Cleanup(ClearMockStore)
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	oldDynamic := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = oldDynamic })

	r := SetupRouter()
	userID := "brice"
	name := "kasmvnc-mock-token-session"
	store.mu.Lock()
	store.sessions[HashUserNamespace(userID)+"/"+name] = map[string]interface{}{
		"id":           name,
		"user":         userID,
		"status":       v1alpha1.VdiSessionStatusRunning,
		"desktopStack": "kasmvnc",
	}
	store.mu.Unlock()

	w := postVncToken(t, r, name, userID)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d. Body: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing data object in response: %v", resp)
	}
	if _, present := data["selkiesToken"]; present {
		t.Errorf("kasmvnc response must not include selkiesToken: %v", data)
	}
	if token, _ := data["token"].(string); token == "" {
		t.Fatalf("expected visual token string, got %v", data)
	}
}

func TestGenerateVncSessionToken_LiveSelkiesProvisionsSessionToken(t *testing.T) {
	ClearMockStore()
	t.Cleanup(ClearMockStore)
	const userID = "brice"
	const name = "selkies-live-session"
	const master = "live-selkies-master"
	namespace := HashUserNamespace(userID)

	type tokensRequest struct {
		path string
		auth string
		body map[string]map[string]interface{}
	}
	got := make(chan tokensRequest, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- tokensRequest{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	port, err := strconv.ParseInt(u.Port(), 10, 64)
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}

	newVncTokenFakeClient(t,
		vncTokenSelkiesSessionObject(namespace, name, userID, port),
		vncTokenSelkiesMasterSecret(namespace, name, master),
	)
	r := SetupRouter()

	w := postVncToken(t, r, name, userID)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d. Body: %s", w.Code, w.Body.String())
	}

	select {
	case req := <-got:
		if req.path != "/api/v1/vdi-sessions/"+name+"/vnc/api/tokens" {
			t.Errorf("Selkies path = %q, want %q", req.path, "/api/v1/vdi-sessions/"+name+"/vnc/api/tokens")
		}
		if req.auth != "Bearer "+master {
			t.Errorf("Authorization = %q, want Bearer <master>", req.auth)
		}
		if len(req.body) != 1 {
			t.Fatalf("token table = %v, want exactly one session token", req.body)
		}
		for tok, entry := range req.body {
			if len(tok) != 32 {
				t.Errorf("installed token %q len = %d, want 32 full-width hex chars", tok, len(tok))
			}
			if _, err := hex.DecodeString(tok); err != nil {
				t.Errorf("installed token %q is not hex: %v", tok, err)
			}
			if entry["role"] != "controller" {
				t.Errorf("role = %v, want controller", entry["role"])
			}
		}
	default:
		t.Fatal("fake Selkies server received no /api/tokens request")
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing data object in response: %v", resp)
	}
	visualToken, _ := data["token"].(string)
	selkiesToken, _ := data["selkiesToken"].(string)
	if visualToken == "" || len(selkiesToken) != 32 {
		t.Fatalf("unexpected response data: %v", data)
	}
	if got, ok := TokenVerifier.ValidateVisualTokenNoConsume(visualToken, name); !ok || got != userID {
		t.Fatalf("visual token not registered for %q: user=%q ok=%v", userID, got, ok)
	}
}

func TestGenerateVncSessionToken_LiveKasmVNCOmitsSelkiesToken(t *testing.T) {
	ClearMockStore()
	t.Cleanup(ClearMockStore)
	const userID = "brice"
	const name = "kasmvnc-live-session"
	namespace := HashUserNamespace(userID)

	session := vncTokenSelkiesSessionObject(namespace, name, userID, 6901)
	if err := unstructured.SetNestedField(session.Object, "kasmvnc", "status", "desktopStack"); err != nil {
		t.Fatalf("set desktopStack: %v", err)
	}
	newVncTokenFakeClient(t, session)
	r := SetupRouter()

	w := postVncToken(t, r, name, userID)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d. Body: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	data, _ := resp["data"].(map[string]interface{})
	if _, present := data["selkiesToken"]; present {
		t.Errorf("kasmvnc response must not include selkiesToken: %v", data)
	}
	if token, _ := data["token"].(string); token == "" {
		t.Fatalf("expected visual token string, got %v", data)
	}
}

func TestGenerateVncSessionToken_LiveSelkiesNotReadyReturns503(t *testing.T) {
	ClearMockStore()
	t.Cleanup(ClearMockStore)
	const userID = "brice"
	const name = "selkies-not-ready"
	namespace := HashUserNamespace(userID)

	// No master secret exists yet: must fail before any token is minted.
	newVncTokenFakeClient(t, vncTokenSelkiesSessionObject(namespace, name, userID, 6901))
	r := SetupRouter()

	before := visualTokenCountForTest(TokenVerifier)
	w := postVncToken(t, r, name, userID)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d. Body: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	errObj, _ := resp["error"].(map[string]interface{})
	if errObj["code"] != "DESKTOP_NOT_READY" {
		t.Errorf("error.code = %v, want DESKTOP_NOT_READY", errObj["code"])
	}
	if _, hasData := resp["data"]; hasData {
		t.Errorf("error response must not carry data: %v", resp)
	}
	if after := visualTokenCountForTest(TokenVerifier); after != before {
		t.Errorf("visual token count changed from %d to %d on 503", before, after)
	}
}

func TestGenerateVncSessionToken_LiveSelkiesTokenInstallFailureReturns503(t *testing.T) {
	ClearMockStore()
	t.Cleanup(ClearMockStore)
	const userID = "brice"
	const name = "selkies-install-fail"
	const master = "live-selkies-master"
	namespace := HashUserNamespace(userID)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	port, err := strconv.ParseInt(u.Port(), 10, 64)
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}

	newVncTokenFakeClient(t,
		vncTokenSelkiesSessionObject(namespace, name, userID, port),
		vncTokenSelkiesMasterSecret(namespace, name, master),
	)
	r := SetupRouter()

	before := visualTokenCountForTest(TokenVerifier)
	w := postVncToken(t, r, name, userID)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Selkies rejects SetTokens, got %d. Body: %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	errObj, _ := resp["error"].(map[string]interface{})
	if errObj["code"] != "DESKTOP_NOT_READY" {
		t.Errorf("error.code = %v, want DESKTOP_NOT_READY", errObj["code"])
	}
	if _, hasData := resp["data"]; hasData {
		t.Errorf("error response must not carry data: %v", resp)
	}
	if after := visualTokenCountForTest(TokenVerifier); after != before {
		t.Errorf("visual token count changed from %d to %d on 503", before, after)
	}
}
