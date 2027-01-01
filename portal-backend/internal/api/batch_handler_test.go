package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/controllers"
	"kube-vdi/backend/internal/proxy"
)

func TestCreateVdiBatchJob_Success(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body := map[string]string{
		"name":    "train-resnet-v1",
		"command": "python train.py --epochs 10",
	}
	b, _ := json.Marshal(body)

	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "test-user")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("Missing 'data' field: %s", w.Body.String())
	}
	if data["id"] != "train-resnet-v1" {
		t.Errorf("Expected id 'train-resnet-v1', got %v", data["id"])
	}
	if data["status"] != "Pending" {
		t.Errorf("Expected status 'Pending', got %v", data["status"])
	}
}

func TestCreateVdiBatchJob_InvalidDNSName(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body := map[string]string{
		"name":    "INVALID_NAME!!",
		"command": "python train.py",
	}
	b, _ := json.Marshal(body)

	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for invalid DNS name, got %d", w.Code)
	}
}

// TestCreateVdiBatchJob_AcceptsRFC3339ZSuffix proves the review CAP-10
// warning about time.Parse(time.RFC3339) rejecting the 'Z' suffix was a
// false positive: Go's RFC3339/RFC3339Nano layouts accept 'Z' natively.
// The client sends a fully RFC3339-compliant timestamp with a Z suffix and
// must receive 201, not 400.
func TestCreateVdiBatchJob_AcceptsRFC3339ZSuffix(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body := map[string]string{
		"name":        "train-z-suffix",
		"command":     "python train.py",
		"scheduledAt": time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339), // ends with "Z"
	}
	b, _ := json.Marshal(body)

	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "test-user")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201 with Z-suffixed scheduledAt, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if data, ok := resp["data"].(map[string]interface{}); ok {
		if data["status"] != "Scheduled" {
			t.Errorf("Expected status 'Scheduled' for a future scheduledAt, got %v", data["status"])
		}
	} else {
		t.Fatalf("Missing 'data' field: %s", w.Body.String())
	}
}

func TestCreateVdiBatchJob_Conflict(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body := map[string]string{
		"name":    "dup-job",
		"command": "python train.py",
	}
	b, _ := json.Marshal(body)

	req1, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-User-Id", "brice")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("First create should succeed, got %d", w1.Code)
	}

	req2, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-User-Id", "brice")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusConflict {
		t.Fatalf("Expected 409 on duplicate, got %d", w2.Code)
	}
}

func TestGetVdiBatchJobs_Empty(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs", nil)
	req.Header.Set("X-User-Id", "empty-user")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", w.Code)
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	data, ok := resp["data"].([]interface{})
	if !ok {
		t.Fatalf("Expected data array, got: %s", w.Body.String())
	}
	if len(data) != 0 {
		t.Errorf("Expected empty array, got %d items", len(data))
	}
}

func TestGetVdiBatchJobs_IsolatedByUser(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	// Create a job for user alice
	body := map[string]string{"name": "alice-job", "command": "echo hello"}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "alice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("Setup failed: %d %s", w.Code, w.Body.String())
	}

	// bob should not see alice's jobs
	req2, _ := http.NewRequest("GET", "/api/v1/batch-jobs", nil)
	req2.Header.Set("X-User-Id", "bob")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)

	var resp map[string]interface{}
	_ = json.Unmarshal(w2.Body.Bytes(), &resp)
	data := resp["data"].([]interface{})
	if len(data) != 0 {
		t.Errorf("Expected bob to see 0 jobs, got %d", len(data))
	}

	// alice sees her own
	req3, _ := http.NewRequest("GET", "/api/v1/batch-jobs", nil)
	req3.Header.Set("X-User-Id", "alice")
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)

	var resp3 map[string]interface{}
	_ = json.Unmarshal(w3.Body.Bytes(), &resp3)
	data3 := resp3["data"].([]interface{})
	if len(data3) != 1 {
		t.Errorf("Expected alice to see 1 job, got %d", len(data3))
	}
}

func TestStreamBatchJobLogs_MockSuccess(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := HashUserNamespace("brice")
	jobId := "test-log-job"

	store.mu.Lock()
	store.batchJobs[namespace+"/"+jobId] = map[string]interface{}{
		"id":      jobId,
		"user":    "brice",
		"status":  "Completed",
		"command": "python train.py",
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/"+jobId+"/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	contentType := w.Header().Get("Content-Type")
	if !strings.HasPrefix(contentType, "text/event-stream") {
		t.Errorf("Expected text/event-stream, got %q", contentType)
	}

	body := w.Body.String()
	if !strings.Contains(body, "event:status") && !strings.Contains(body, "event: status") {
		t.Errorf("Expected status event in body:\n%s", body)
	}
	if !strings.Contains(body, "event:log") && !strings.Contains(body, "event: log") {
		t.Errorf("Expected log events in body:\n%s", body)
	}
	if !strings.Contains(body, "Exécution terminée avec succès") {
		t.Errorf("Expected simulated log line in body:\n%s", body)
	}
}

func TestStreamBatchJobLogs_NotFound(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/nonexistent-job/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("Expected 404, got %d", w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "job non trouvé") {
		t.Errorf("Expected error message for missing job, got:\n%s", body)
	}
}

// TestStreamBatchJobLogs_UsesCanonicalResolution is the AC5 regression test for
// Story 5.2 Task 2: the token-verified subject must win over a mismatched
// X-User-Id header, proving StreamBatchJobLogs' switch to ResolveUserID didn't
// let the header override the OIDC/mock-token-verified identity.
func TestStreamBatchJobLogs_UsesCanonicalResolution(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	namespace := HashUserNamespace("userA")
	jobId := "canonical-resolution-job"

	store.mu.Lock()
	store.batchJobs[namespace+"/"+jobId] = map[string]interface{}{
		"id":      jobId,
		"user":    "userA",
		"status":  "Completed",
		"command": "python train.py",
	}
	store.mu.Unlock()

	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/"+jobId+"/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-userA")
	req.Header.Set("X-User-Id", "userB")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}

	body := w.Body.String()
	if strings.Contains(body, "event:error") || strings.Contains(body, "event: error") {
		t.Errorf("Expected job found under token-verified user's namespace, got error event:\n%s", body)
	}
	if !strings.Contains(body, "event:status") && !strings.Contains(body, "event: status") {
		t.Errorf("Expected status event in body (job resolved under userA's namespace, not userB's):\n%s", body)
	}
}

func TestCreateVdiBatchJob_InvalidCustomImageName(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body := map[string]string{
		"name":            "valid-job",
		"command":         "python train.py",
		"customImageName": "INVALID IMAGE NAME!!",
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 for invalid customImageName, got %d: %s", w.Code, w.Body.String())
	}
}

func TestCreateVdiBatchJob_UnknownProfileNameRejected(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	body := map[string]string{
		"name":        "valid-job",
		"command":     "python train.py",
		"profileName": "does-not-exist",
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("Expected 404 for unknown profileName, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	errObj, _ := resp["error"].(map[string]interface{})
	if errObj["code"] != "PROFILE_NOT_FOUND" {
		t.Errorf("Expected error code PROFILE_NOT_FOUND, got %v", errObj["code"])
	}

	store.mu.RLock()
	_, exists := store.batchJobs[HashUserNamespace("brice")+"/valid-job"]
	store.mu.RUnlock()
	if exists {
		t.Errorf("Expected no VdiBatchJob to be created when profileName does not resolve")
	}
}

func TestCreateVdiBatchJob_KnownProfileNameAccepted(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	store.mu.Lock()
	store.profiles["gpu-training"] = map[string]interface{}{"image": "registry.local/cuda:1.14.0"}
	store.mu.Unlock()

	body := map[string]string{
		"name":        "valid-job",
		"command":     "python train.py",
		"profileName": "gpu-training",
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", "/api/v1/batch-jobs", bytes.NewBuffer(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201 for a known profileName, got %d: %s", w.Code, w.Body.String())
	}
}

func TestStreamBatchJobLogs_NoUserId(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/some-job/logs", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	// No token and no X-User-Id: OIDC middleware should reject before reaching handler.
	if w.Code == http.StatusOK {
		t.Errorf("Expected non-200 for unauthenticated request, got 200")
	}
}

// --- Story 9.2: fake tunnel-agent harness for StreamBatchJobLogs' tunnel relay ---

type batchStubCredentialIssuer struct{}

func (batchStubCredentialIssuer) IssueToken() (string, error) { return "stub-token", nil }
func (batchStubCredentialIssuer) ValidateToken(token string) error {
	if token == "" {
		return http.ErrNoCookie
	}
	return nil
}

// newFakeTunnelAgentServer stands up a real HTTP server for proxy.HandleTunnelConnect
// so a fake workload-agent can register itself as the tunnel's single agentConn,
// exactly as tunnel_server_test.go does from within the proxy package itself.
func newFakeTunnelAgentServer(t *testing.T) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	proxy.SetTunnelCredentialIssuer(batchStubCredentialIssuer{})
	t.Cleanup(func() { proxy.SetTunnelCredentialIssuer(nil) })

	r := gin.New()
	r.GET("/connect", proxy.HandleTunnelConnect)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

func dialFakeTunnelAgent(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/connect?token=stub"
	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("fake tunnel agent dial error = %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readTunnelPacket(t *testing.T, conn *websocket.Conn) proxy.Packet {
	t.Helper()
	_, r, err := conn.NextReader()
	if err != nil {
		t.Fatalf("NextReader() error = %v", err)
	}
	p, err := proxy.Decode(r)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	return p
}

func writeTunnelPacket(t *testing.T, conn *websocket.Conn, p proxy.Packet) {
	t.Helper()
	w, err := conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		t.Fatalf("NextWriter() error = %v", err)
	}
	if err := proxy.Encode(w, p); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("writer Close() error = %v", err)
	}
}

func newBatchJobFakeClient(objects ...runtime.Object) (*fake.FakeDynamicClient, func()) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		controllers.BatchJobGVR: "VdiBatchJobList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
	old := DynamicClient
	DynamicClient = client
	return client, func() { DynamicClient = old }
}

func TestStreamBatchJobLogs_TunnelRelayWhenStatusIPSet(t *testing.T) {
	ClearMockStore()
	namespace := HashUserNamespace("brice")
	batchJob := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vdi.corp.internal/v1alpha1",
		"kind":       "VdiBatchJob",
		"metadata":   map[string]interface{}{"name": "tunnel-job", "namespace": namespace},
		"status":     map[string]interface{}{"status": "Running", "ip": "10.42.0.7"},
	}}
	_, restoreClient := newBatchJobFakeClient(batchJob)
	defer restoreClient()

	// DialBatchLog only goes through the DIAL_REQ tunnel in cross-cluster
	// mode; same-cluster (the default) dials the VMI directly, which this
	// test's fake tunnel agent - not a real VMI - can't answer.
	proxy.SetCrossClusterMode(true)
	defer proxy.SetCrossClusterMode(false)

	tunnelSrv := newFakeTunnelAgentServer(t)
	agent := dialFakeTunnelAgent(t, tunnelSrv)
	time.Sleep(250 * time.Millisecond) // let HandleTunnelConnect adopt the connection

	go func() {
		req := readTunnelPacket(t, agent)
		if req.Type != proxy.PacketDialReq {
			t.Errorf("agent got %+v, want DIAL_REQ", req)
			return
		}
		writeTunnelPacket(t, agent, proxy.Packet{Type: proxy.PacketDialResp, SessionId: req.SessionId})
		writeTunnelPacket(t, agent, proxy.Packet{Type: proxy.PacketData, SessionId: req.SessionId, Payload: []byte("hello from batch job\n")})
		writeTunnelPacket(t, agent, proxy.Packet{Type: proxy.PacketClose, SessionId: req.SessionId})
	}()

	r := SetupRouter()
	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/tunnel-job/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "hello from batch job") {
		t.Errorf("Expected tunneled log line in body:\n%s", body)
	}
}

func TestStreamBatchJobLogs_WaitsForVmiWhenNoStatusIP(t *testing.T) {
	ClearMockStore()
	namespace := HashUserNamespace("brice")
	batchJob := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vdi.corp.internal/v1alpha1",
		"kind":       "VdiBatchJob",
		"metadata":   map[string]interface{}{"name": "job-only-job", "namespace": namespace},
		"status":     map[string]interface{}{"status": "Running"},
	}}
	_, restoreClient := newBatchJobFakeClient(batchJob)
	defer restoreClient()

	r := SetupRouter()
	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/job-only-job/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	// AD-1: there is no Pod-log fallback any more - status.ip empty just
	// means the headless VMI hasn't reported an interface address yet.
	if strings.Contains(body, "hello from batch job") {
		t.Errorf("Expected a wait message, not a tunnel relay:\n%s", body)
	}
	if !strings.Contains(body, "En attente du démarrage de la VM") {
		t.Errorf("Expected the VM-startup wait message, got:\n%s", body)
	}
}

func TestStreamBatchJobLogs_InvalidJobId(t *testing.T) {
	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest("GET", "/api/v1/batch-jobs/INVALID-JOB-NAME/logs", nil)
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	req.Header.Set("X-User-Id", "brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected 400 for invalid job ID, got %d: %s", w.Code, w.Body.String())
	}
}
