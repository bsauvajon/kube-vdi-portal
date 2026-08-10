package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetApprovedSnippets_Success(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/approved-snippets", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusOK, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].([]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' list: %s", w.Body.String())
	}

	// We seeded 4 snippets in mockStorage init
	if len(data) != 4 {
		t.Errorf("Expected 4 approved snippets, got %d", len(data))
	}

	// Validate presence of git-cli
	foundGit := false
	for _, item := range data {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		meta, _ := m["metadata"].(map[string]interface{})
		if meta["name"] == "git-cli" {
			foundGit = true
			spec, _ := m["spec"].(map[string]interface{})
			if spec["type"] != "apt" || spec["script"] != "git" {
				t.Errorf("Malformed git-cli spec: %v", spec)
			}
		}
	}

	if !foundGit {
		t.Errorf("Could not find 'git-cli' in approved snippets list")
	}
}

func TestCreateCustomImage_Success(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName": "cuda-python-scientific",
		"baseImage":   "registry.local/vdi/base-debian:latest",
		"aptPackages": []string{"git", "htop"},
		"pipPackages": []string{"numpy", "pandas"},
		"envVariables": map[string]string{
			"PYTHONUNBUFFERED": "1",
			"CUSTOM_CONFIG":     "value",
		},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusCreated, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' map: %s", w.Body.String())
	}

	id := data["id"].(string)
	if !strings.HasPrefix(id, "custom-cuda-python-scientific-") {
		t.Errorf("Expected custom image ID to start with 'custom-cuda-python-scientific-', got '%s'", id)
	}

	if data["status"] != "Pending" {
		t.Errorf("Expected status to be 'Pending', got '%v'", data["status"])
	}
}

func TestCreateCustomImage_Blocked_FreeTextScript(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName": "cuda-python-scientific",
		"aptPackages": []string{"git", "curl; rm -rf /"}, // curl is not whitelisted, and has command injection payload
		"pipPackages": []string{"numpy"},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected status code 400 Bad Request, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "INVALID_RECIPE" {
		t.Errorf("Expected error code 'INVALID_RECIPE', got '%v'", errData["code"])
	}
}

func TestCreateCustomImage_Blocked_SensitiveEnvKey(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName": "cuda-python-scientific",
		"aptPackages": []string{"git"},
		"envVariables": map[string]string{
			"DB_PASSWORD_VAL": "sensitivesecret", // Contains PASSWORD term
		},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected status code 400 Bad Request, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "INVALID_RECIPE" {
		t.Errorf("Expected error code 'INVALID_RECIPE', got '%v'", errData["code"])
	}
}

func TestCreateCustomImage_Blocked_SensitiveEnvValue(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName": "cuda-python-scientific",
		"envVariables": map[string]string{
			"MY_CUSTOM_VAR": "my-secret-token", // Value contains secret term
		},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected status code 400 Bad Request, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "INVALID_RECIPE" {
		t.Errorf("Expected error code 'INVALID_RECIPE', got '%v'", errData["code"])
	}
}

func TestCreateCustomImage_Blocked_UnknownProfile(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName": "unknown-profile-name",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("Expected status code 404 Not Found, got %d. Body: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	errData, ok := resp["error"].(map[string]interface{})
	if !ok || errData["code"] != "PROFILE_NOT_FOUND" {
		t.Errorf("Expected error code 'PROFILE_NOT_FOUND', got '%v'", errData["code"])
	}
}

func TestCreateCustomImage_NoRebuild_IfHashMatchesExistingBuilt(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// Seed existing built image with the matching config hash
	aptPkgs := []string{"git", "htop"}
	pipPkgs := []string{"numpy", "pandas"}
	envVars := map[string]string{
		"PYTHONUNBUFFERED": "1",
		"CUSTOM_CONFIG":     "value",
	}
	hash := CalculateConfigHash("cuda-python-scientific", "kasmweb/ubuntu-sharing-desktop:1.14.0", aptPkgs, pipPkgs, envVars)

	namespace := HashUserNamespace("brice")
	existingId := "custom-cuda-python-scientific-existing123"
	store.mu.Lock()
	store.customImages[namespace+"/"+existingId] = map[string]interface{}{
		"id":           existingId,
		"user":         "brice",
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  aptPkgs,
		"pipPackages":  pipPkgs,
		"envVariables": envVars,
		"status":       "Built",
		"configHash":   hash,
	}
	store.mu.Unlock()

	reqBody := map[string]interface{}{
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  aptPkgs,
		"pipPackages":  pipPkgs,
		"envVariables": envVars,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusOK, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' map: %s", w.Body.String())
	}

	if data["id"] != existingId {
		t.Errorf("Expected matched image ID '%s', got '%v'", existingId, data["id"])
	}
	if data["status"] != "Built" {
		t.Errorf("Expected status 'Built', got '%v'", data["status"])
	}
}

func TestCreateCustomImage_NoRebuild_IfHashMatchesActiveBuild(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	aptPkgs := []string{"git"}
	pipPkgs := []string{"numpy"}
	envVars := map[string]string{}
	hash := CalculateConfigHash("cuda-python-scientific", "kasmweb/ubuntu-sharing-desktop:1.14.0", aptPkgs, pipPkgs, envVars)

	namespace := HashUserNamespace("brice")
	existingId := "custom-cuda-python-scientific-active123"
	store.mu.Lock()
	store.customImages[namespace+"/"+existingId] = map[string]interface{}{
		"id":           existingId,
		"user":         "brice",
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  aptPkgs,
		"pipPackages":  pipPkgs,
		"envVariables": envVars,
		"status":       "Building",
		"configHash":   hash,
	}
	store.mu.Unlock()

	reqBody := map[string]interface{}{
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  aptPkgs,
		"pipPackages":  pipPkgs,
		"envVariables": envVars,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusOK, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' map: %s", w.Body.String())
	}

	if data["id"] != existingId {
		t.Errorf("Expected matched image ID '%s', got '%v'", existingId, data["id"])
	}
	if data["status"] != "Building" {
		t.Errorf("Expected status 'Building', got '%v'", data["status"])
	}
}

func TestCreateCustomImage_Rebuild_IfHashMatchesFailedBuild(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	aptPkgs := []string{"git"}
	pipPkgs := []string{"numpy"}
	envVars := map[string]string{}
	hash := CalculateConfigHash("cuda-python-scientific", "kasmweb/ubuntu-sharing-desktop:1.14.0", aptPkgs, pipPkgs, envVars)

	namespace := HashUserNamespace("brice")
	existingId := "custom-cuda-python-scientific-failed123"
	store.mu.Lock()
	store.customImages[namespace+"/"+existingId] = map[string]interface{}{
		"id":           existingId,
		"user":         "brice",
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  aptPkgs,
		"pipPackages":  pipPkgs,
		"envVariables": envVars,
		"status":       "Failed",
		"configHash":   hash,
	}
	store.mu.Unlock()

	reqBody := map[string]interface{}{
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  aptPkgs,
		"pipPackages":  pipPkgs,
		"envVariables": envVars,
		"immediate":    true,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusCreated, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' map: %s", w.Body.String())
	}

	newId := data["id"].(string)
	if newId == existingId {
		t.Errorf("Expected a new image to be created, but got matching failed ID '%s'", newId)
	}
	if data["status"] != "Pending" {
		t.Errorf("Expected status 'Pending', got '%v'", data["status"])
	}
	if data["buildJobName"] == nil || data["buildJobName"] == "" {
		t.Errorf("Expected a build job to be triggered, but buildJobName is missing")
	}

	// Verify old failed image still exists in mock registry and remains Failed
	store.mu.RLock()
	oldImage, exists := store.customImages[namespace+"/"+existingId]
	store.mu.RUnlock()
	if !exists {
		t.Errorf("Expected old failed custom image '%s' to still exist in mock store", existingId)
	} else if oldImage["status"] != "Failed" {
		t.Errorf("Expected old custom image status to remain 'Failed', got '%v'", oldImage["status"])
	}
}

func TestCreateCustomImage_Drift_ImmediateBuild(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  []string{"git"},
		"pipPackages":  []string{"numpy"},
		"envVariables": map[string]string{},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	// Test immediate build via query parameter
	req, _ := http.NewRequest("POST", "/api/v1/custom-images?immediate=true", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusCreated, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' map: %s", w.Body.String())
	}

	if data["buildJobName"] == nil || data["buildJobName"] == "" {
		t.Errorf("Expected a build job to be triggered")
	}
	if data["status"] != "Pending" {
		t.Errorf("Expected status to be 'Pending', got '%v'", data["status"])
	}

	// Verify build job exists in mock registry
	store.mu.RLock()
	jobCount := len(store.buildJobs)
	store.mu.RUnlock()

	if jobCount != 1 {
		t.Errorf("Expected 1 mock build job, got %d", jobCount)
	}

	var foundJob map[string]interface{}
	store.mu.RLock()
	for _, j := range store.buildJobs {
		foundJob = j
		break
	}
	store.mu.RUnlock()

	if foundJob["customImageName"] != data["id"] {
		t.Errorf("Expected build job image name to be %v, got %v", data["id"], foundJob["customImageName"])
	}
}

func TestCreateCustomImage_Drift_GracePeriod(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	reqBody := map[string]interface{}{
		"profileName":  "cuda-python-scientific",
		"baseImage":    "kasmweb/ubuntu-sharing-desktop:1.14.0",
		"aptPackages":  []string{"git"},
		"pipPackages":  []string{"numpy"},
		"envVariables": map[string]string{},
	}
	bodyBytes, _ := json.Marshal(reqBody)

	// Default call without immediate should grant a grace period
	req, _ := http.NewRequest("POST", "/api/v1/custom-images", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusCreated, w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Response is missing 'data' map: %s", w.Body.String())
	}

	if data["gracePeriodEnd"] == nil || data["gracePeriodEnd"] == "" {
		t.Errorf("Expected a gracePeriodEnd timestamp")
	}
	if data["buildJobName"] != nil {
		t.Errorf("Should not schedule an immediate build job for grace period builds")
	}

	// Verify no build job was created in mock registry
	store.mu.RLock()
	jobCount := len(store.buildJobs)
	store.mu.RUnlock()
	if jobCount != 0 {
		t.Errorf("Expected 0 build jobs, got %d", jobCount)
	}
}

func TestStreamBuildLogs_MockSuccess(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	id := "custom-cuda-python-scientific-test"
	namespace := HashUserNamespace("brice")

	// Register a mock build job
	store.mu.Lock()
	store.buildJobs[namespace+"/build-job-test"] = map[string]interface{}{
		"id":              "build-job-test",
		"customImageName": id,
		"user":            "brice",
		"status":          "Completed",
		"progress":        100.0,
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("GET", "/api/v1/custom-images/"+id+"/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected status code %d, got %d. Body: %s", http.StatusOK, w.Code, w.Body.String())
	}

	contentType := w.Header().Get("Content-Type")
	if !strings.HasPrefix(contentType, "text/event-stream") {
		t.Errorf("Expected Content-Type to start with 'text/event-stream', got '%s'", contentType)
	}

	body := w.Body.String()
	if !strings.Contains(body, "event:status") && !strings.Contains(body, "event: status") {
		t.Errorf("Expected response body to contain 'event: status' event. Body:\n%s", body)
	}
	if !strings.Contains(body, "event:log") && !strings.Contains(body, "event: log") {
		t.Errorf("Expected response body to contain 'event: log' event. Body:\n%s", body)
	}
}
