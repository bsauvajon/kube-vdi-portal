package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCreateUserSecret_Success(t *testing.T) {
	ClearSecretMockStore()
	r := SetupRouter()

	reqBody := map[string]string{
		"name":  "git-ssh-key",
		"value": "ssh-rsa mock-public-key-data",
		"type":  "ssh",
	}
	bodyBytes, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", "/api/v1/user-secrets", bytes.NewBuffer(bodyBytes))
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
		t.Fatalf("Response is missing 'data' field: %s", w.Body.String())
	}

	if data["name"] != "git-ssh-key" {
		t.Errorf("Expected secret name to be 'git-ssh-key', got '%v'", data["name"])
	}
	if data["status"] != "Created" {
		t.Errorf("Expected status to be 'Created', got '%v'", data["status"])
	}
}

func TestCreateUserSecret_InvalidInputs(t *testing.T) {
	ClearSecretMockStore()
	r := SetupRouter()

	testCases := []struct {
		name         string
		payload      map[string]string
		expectedCode int
		expectedErr  string
	}{
		{
			name: "invalid dns name",
			payload: map[string]string{
				"name":  "Invalid_Name!!",
				"value": "some-value",
				"type":  "env",
			},
			expectedCode: http.StatusBadRequest,
			expectedErr:  "INVALID_SECRET_NAME",
		},
		{
			name: "invalid type",
			payload: map[string]string{
				"name":  "my-secret",
				"value": "some-value",
				"type":  "invalid-type",
			},
			expectedCode: http.StatusBadRequest,
			expectedErr:  "INVALID_SECRET_TYPE",
		},
		{
			name: "missing name",
			payload: map[string]string{
				"value": "some-value",
				"type":  "env",
			},
			expectedCode: http.StatusBadRequest,
			expectedErr:  "INVALID_PARAMETERS",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			bodyBytes, _ := json.Marshal(tc.payload)
			req, _ := http.NewRequest("POST", "/api/v1/user-secrets", bytes.NewBuffer(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-User-Id", "alex")
			w := httptest.NewRecorder()

			r.ServeHTTP(w, req)

			if w.Code != tc.expectedCode {
				t.Errorf("Expected status %d, got %d. Body: %s", tc.expectedCode, w.Code, w.Body.String())
			}

			var resp map[string]interface{}
			_ = json.Unmarshal(w.Body.Bytes(), &resp)
			errData, ok := resp["error"].(map[string]interface{})
			if !ok {
				t.Fatalf("Expected error object in response")
			}
			if errData["code"] != tc.expectedErr {
				t.Errorf("Expected error code '%s', got '%v'", tc.expectedErr, errData["code"])
			}
		})
	}
}

func TestGetUserSecrets_SuccessAndMasking(t *testing.T) {
	ClearSecretMockStore()
	r := SetupRouter()

	// 1. Create a secret
	reqBody := map[string]string{
		"name":  "api-token",
		"value": "super-secret-token-12345",
		"type":  "env",
	}
	bodyBytes, _ := json.Marshal(reqBody)
	reqPost, _ := http.NewRequest("POST", "/api/v1/user-secrets", bytes.NewBuffer(bodyBytes))
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set("X-User-Id", "brice")
	wPost := httptest.NewRecorder()
	r.ServeHTTP(wPost, reqPost)

	if wPost.Code != http.StatusCreated {
		t.Fatalf("Failed to create secret: %d", wPost.Code)
	}

	// 2. Fetch secrets list
	reqGet, _ := http.NewRequest("GET", "/api/v1/user-secrets", nil)
	reqGet.Header.Set("X-User-Id", "brice")
	wGet := httptest.NewRecorder()
	r.ServeHTTP(wGet, reqGet)

	if wGet.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d. Body: %s", wGet.Code, wGet.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(wGet.Body.Bytes(), &resp)
	data, ok := resp["data"].([]interface{})
	if !ok {
		t.Fatalf("Expected data slice in response: %s", wGet.Body.String())
	}

	if len(data) != 1 {
		t.Fatalf("Expected exactly 1 secret, got %d", len(data))
	}

	secret := data[0].(map[string]interface{})
	if secret["name"] != "api-token" {
		t.Errorf("Expected secret name to be 'api-token', got '%v'", secret["name"])
	}
	if secret["type"] != "env" {
		t.Errorf("Expected secret type to be 'env', got '%v'", secret["type"])
	}
	if _, found := secret["value"]; found {
		t.Errorf("Security risk: secret value is exposed in list response!")
	}
}

func TestDeleteUserSecret_SuccessAndNotFound(t *testing.T) {
	ClearSecretMockStore()
	r := SetupRouter()

	// 1. Create a secret to delete
	reqBody := map[string]string{
		"name":  "deleteme",
		"value": "temporary",
		"type":  "env",
	}
	bodyBytes, _ := json.Marshal(reqBody)
	reqPost, _ := http.NewRequest("POST", "/api/v1/user-secrets", bytes.NewBuffer(bodyBytes))
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set("X-User-Id", "brice")
	wPost := httptest.NewRecorder()
	r.ServeHTTP(wPost, reqPost)

	// 2. Delete the secret
	reqDel, _ := http.NewRequest("DELETE", "/api/v1/user-secrets/deleteme", nil)
	reqDel.Header.Set("X-User-Id", "brice")
	wDel := httptest.NewRecorder()
	r.ServeHTTP(wDel, reqDel)

	if wDel.Code != http.StatusOK {
		t.Errorf("Expected status 200 for successful deletion, got %d", wDel.Code)
	}

	// 3. Try to delete it again (should return 404)
	reqDelAgain, _ := http.NewRequest("DELETE", "/api/v1/user-secrets/deleteme", nil)
	reqDelAgain.Header.Set("X-User-Id", "brice")
	wDelAgain := httptest.NewRecorder()
	r.ServeHTTP(wDelAgain, reqDelAgain)

	if wDelAgain.Code != http.StatusNotFound {
		t.Errorf("Expected status 404 for deleting non-existent secret, got %d", wDelAgain.Code)
	}

	var respDel map[string]interface{}
	_ = json.Unmarshal(wDelAgain.Body.Bytes(), &respDel)
	errData, ok := respDel["error"].(map[string]interface{})
	if !ok || errData["code"] != "SECRET_NOT_FOUND" {
		t.Errorf("Expected error code 'SECRET_NOT_FOUND', got '%v'", errData["code"])
	}
}

func TestSecrets_MultiUserIsolation(t *testing.T) {
	ClearSecretMockStore()
	r := SetupRouter()

	// 1. User A ("alex") creates a secret
	reqA := map[string]string{
		"name":  "alex-secret",
		"value": "alex-value",
		"type":  "env",
	}
	bodyBytesA, _ := json.Marshal(reqA)
	reqPostA, _ := http.NewRequest("POST", "/api/v1/user-secrets", bytes.NewBuffer(bodyBytesA))
	reqPostA.Header.Set("Content-Type", "application/json")
	reqPostA.Header.Set("X-User-Id", "alex")
	wPostA := httptest.NewRecorder()
	r.ServeHTTP(wPostA, reqPostA)

	// 2. User B ("brice") creates a secret with same name but different value
	reqB := map[string]string{
		"name":  "alex-secret",
		"value": "brice-value",
		"type":  "env",
	}
	bodyBytesB, _ := json.Marshal(reqB)
	reqPostB, _ := http.NewRequest("POST", "/api/v1/user-secrets", bytes.NewBuffer(bodyBytesB))
	reqPostB.Header.Set("Content-Type", "application/json")
	reqPostB.Header.Set("X-User-Id", "brice")
	wPostB := httptest.NewRecorder()
	r.ServeHTTP(wPostB, reqPostB)

	// 3. User B ("brice") lists secrets (should only see the secret from vdi-brice namespace)
	reqGet, _ := http.NewRequest("GET", "/api/v1/user-secrets", nil)
	reqGet.Header.Set("X-User-Id", "brice")
	wGet := httptest.NewRecorder()
	r.ServeHTTP(wGet, reqGet)

	var resp map[string]interface{}
	_ = json.Unmarshal(wGet.Body.Bytes(), &resp)
	data, _ := resp["data"].([]interface{})
	if len(data) != 1 {
		t.Fatalf("Expected User B to only see 1 secret, got %d", len(data))
	}

	// 4. User A ("alex") deletes User B's secret (should fail or delete user A's own secret only)
	reqDel, _ := http.NewRequest("DELETE", "/api/v1/user-secrets/alex-secret", nil)
	reqDel.Header.Set("X-User-Id", "alex")
	wDel := httptest.NewRecorder()
	r.ServeHTTP(wDel, reqDel)

	if wDel.Code != http.StatusOK {
		t.Fatalf("Deletion of alex-secret failed: %d", wDel.Code)
	}

	// Confirm User B's secret is still present
	reqGetAgain, _ := http.NewRequest("GET", "/api/v1/user-secrets", nil)
	reqGetAgain.Header.Set("X-User-Id", "brice")
	wGetAgain := httptest.NewRecorder()
	r.ServeHTTP(wGetAgain, reqGetAgain)

	var respB map[string]interface{}
	_ = json.Unmarshal(wGetAgain.Body.Bytes(), &respB)
	dataB, _ := respB["data"].([]interface{})
	if len(dataB) != 1 {
		t.Errorf("Expected User B's secret to still exist, but list is empty")
	}
}
