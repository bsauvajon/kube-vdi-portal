package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"kube-vdi/backend/pkg/gvr"
)

// Two well-formed user namespaces (vdi-<md5>) used across the operator
// transfer-case tests. They must match operatorNamespacePattern exactly.
const (
	nsAlice = "vdi-0123456789abcdef0123456789abcdef"
	nsBob   = "vdi-fedcba9876543210fedcba9876543210"
)

// newOperatorFakeClient seeds a fake dynamic client with the three resources
// the operator decision paths touch (transfer cases, sessions, pods) and swaps
// it into the package-level DynamicClient. Helpers are per-file by convention
// here, so this deliberately clones newFilePodFakeClient rather than sharing it.
func newOperatorFakeClient(objects ...runtime.Object) (*fake.FakeDynamicClient, func()) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		podGVR:           "PodList",
		gvr.TransferCase: "VdiTransferCaseList",
		gvr.Session:      "VdiSessionList",
	}
	unstructuredObjs := make([]runtime.Object, 0, len(objects))
	for _, o := range objects {
		if u, ok := o.(*unstructured.Unstructured); ok {
			unstructuredObjs = append(unstructuredObjs, u)
			continue
		}
		converted, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		if err != nil {
			panic(err)
		}
		unstructuredObjs = append(unstructuredObjs, &unstructured.Unstructured{Object: converted})
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, unstructuredObjs...)
	old := DynamicClient
	DynamicClient = client
	return client, func() { DynamicClient = old }
}

type testCaseSpec struct {
	namespace string
	name      string
	user      string
	direction string
	fileName  string
	subPath   string
	state     string
	startedAt string
	sizeBytes int64
}

func newTransferCaseObject(tc testCaseSpec) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiTransferCase",
			"metadata": map[string]interface{}{
				"name":      tc.name,
				"namespace": tc.namespace,
			},
			"spec": map[string]interface{}{
				"user":      tc.user,
				"direction": tc.direction,
				"fileName":  tc.fileName,
				"subPath":   tc.subPath,
			},
			"status": map[string]interface{}{
				"state":        tc.state,
				"startedAt":    tc.startedAt,
				"sizeBytes":    tc.sizeBytes,
				"reviewReason": "size",
			},
		},
	}
}

func runningExplorerPod(namespace, user string) *corev1.Pod {
	pod := buildFileExplorerPod(namespace, user, 1000, 1000)
	pod.Status.Phase = corev1.PodRunning
	return pod
}

// stubOperatorPodIO swaps the two pod-exec seams the operator decision paths
// use, recording what they were asked to do. Either recorder may be nil when a
// test does not care about that channel.
func stubOperatorPodIO(removed *[]string, execCalls *[][]string, execErr error) func() {
	return stubOperatorPodIOWithRemoveErr(removed, execCalls, execErr, nil)
}

// stubOperatorPodIOWithRemoveErr additionally makes the quarantine delete fail,
// the case a rejection must never report as a success.
func stubOperatorPodIOWithRemoveErr(removed *[]string, execCalls *[][]string, execErr, removeErr error) func() {
	oldRemove, oldExec := operatorRemovePodFile, operatorExecInPod
	operatorRemovePodFile = func(_, podPath string) error {
		if removed != nil {
			*removed = append(*removed, podPath)
		}
		return removeErr
	}
	operatorExecInPod = func(_ context.Context, _, _, _ string, command []string) (string, error) {
		if execCalls != nil {
			*execCalls = append(*execCalls, command)
		}
		return "", execErr
	}
	return func() {
		operatorRemovePodFile, operatorExecInPod = oldRemove, oldExec
	}
}

// writeMockQuarantineFile creates a quarantined file at the mock-mode location
// (NfsMountPath/users/<userId>/.quarantine/<name>) and returns its directory.
func writeMockQuarantineFile(t *testing.T, userId, name string) string {
	t.Helper()
	dir := filepath.Join(NfsMountPath, "users", userId, quarantineDirName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("failed to create mock quarantine dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("payload"), 0o600); err != nil {
		t.Fatalf("failed to write mock quarantine file: %v", err)
	}
	return dir
}

func statMockPath(dir, name string) (os.FileInfo, error) {
	return os.Stat(filepath.Join(dir, name))
}

// callOperatorAPI issues an authenticated request against a freshly built
// router, mirroring callWhoami but for the transfer-case routes.
func callOperatorAPI(t *testing.T, method, path, bearer string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()

	r := SetupRouter()

	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("failed to marshal request body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}

	req, _ := http.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// asOperator configures a local-mode deployment whose only operator is "brice".
func asOperator(t *testing.T) string {
	t.Helper()
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")
	return "mock-token-brice"
}

func decodeListEnvelope(t *testing.T, w *httptest.ResponseRecorder) struct {
	Data      []map[string]interface{} `json:"data"`
	Truncated bool                     `json:"truncated"`
} {
	t.Helper()
	var resp struct {
		Data      []map[string]interface{} `json:"data"`
		Truncated bool                     `json:"truncated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("expected a JSON list envelope, got %q (%v)", w.Body.String(), err)
	}
	return resp
}

func getTransferCase(t *testing.T, namespace, name string) map[string]interface{} {
	t.Helper()
	obj, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to re-read transfer case %s/%s: %v", namespace, name, err)
	}
	status, _, _ := unstructured.NestedMap(obj.Object, "status")
	return status
}

// ---------------------------------------------------------------------------
// AC1 / AC7 — cross-namespace listing
// ---------------------------------------------------------------------------

func TestListOperatorTransferCases_FIFOAcrossNamespaces(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsBob, name: "bbbb-2222", user: "bob", direction: "DOWNLOAD",
			fileName: "secrets.txt", subPath: "secrets.txt",
			state: transferCaseStatePending, startedAt: "2026-08-01T09:00:00Z", sizeBytes: 42,
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z", sizeBytes: 99,
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-3333", user: "alice", direction: "UPLOAD",
			fileName: "done.txt", subPath: "done.txt",
			state: transferCaseStateApproved, startedAt: "2026-08-01T07:00:00Z",
		}),
	)
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?state=ATTENTE%20VALIDATION&order=asc", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}

	resp := decodeListEnvelope(t, w)
	if len(resp.Data) != 2 {
		t.Fatalf("expected only the 2 pending cases, got %d: %v", len(resp.Data), resp.Data)
	}
	if resp.Data[0]["id"] != "aaaa-1111" || resp.Data[1]["id"] != "bbbb-2222" {
		t.Fatalf("expected oldest-first FIFO order [aaaa-1111 bbbb-2222], got %v / %v", resp.Data[0]["id"], resp.Data[1]["id"])
	}
	if resp.Data[0]["namespace"] != nsAlice || resp.Data[0]["user"] != "alice" {
		t.Errorf("expected the flattened row to carry namespace/user, got %v", resp.Data[0])
	}
	if resp.Data[0]["fileName"] != "big.iso" || resp.Data[0]["direction"] != "UPLOAD" {
		t.Errorf("expected spec fields flattened onto the row, got %v", resp.Data[0])
	}
	if resp.Data[0]["reviewReason"] != "size" {
		t.Errorf("expected the gating reason on the row, got %v", resp.Data[0]["reviewReason"])
	}
	if resp.Truncated {
		t.Errorf("did not expect truncation for 2 rows")
	}
}

func TestListOperatorTransferCases_MissingStartedAtSortsLast(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "no-date", user: "alice", direction: "UPLOAD",
			fileName: "a.bin", subPath: "a.bin", state: transferCaseStatePending,
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "dated", user: "alice", direction: "UPLOAD",
			fileName: "b.bin", subPath: "b.bin", state: transferCaseStatePending,
			startedAt: "2026-08-01T08:00:00Z",
		}),
	)
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	resp := decodeListEnvelope(t, w)
	if len(resp.Data) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(resp.Data))
	}
	if resp.Data[0]["id"] != "dated" || resp.Data[1]["id"] != "no-date" {
		t.Fatalf("expected blank startedAt pushed last, got %v / %v", resp.Data[0]["id"], resp.Data[1]["id"])
	}
}

func TestListOperatorTransferCases_NonOperatorIs403(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "someone-else")
	_, restore := newOperatorFakeClient()
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases", "mock-token-brice", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a non-operator, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestListOperatorTransferCases_RejectsOversizedLimit(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient()
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?limit=5000", token, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a limit above the cap, got %d (%s)", w.Code, w.Body.String())
	}
	if code := decodeEnvelope(t, w)["error"]["code"]; code != "INVALID_PARAMETERS" {
		t.Fatalf("expected INVALID_PARAMETERS, got %v", code)
	}
}

func TestListOperatorTransferCases_TruncatesAtLimit(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{namespace: nsAlice, name: "c1", user: "alice", direction: "UPLOAD", fileName: "a", subPath: "a", state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z"}),
		newTransferCaseObject(testCaseSpec{namespace: nsAlice, name: "c2", user: "alice", direction: "UPLOAD", fileName: "b", subPath: "b", state: transferCaseStatePending, startedAt: "2026-08-01T09:00:00Z"}),
	)
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?limit=1&order=asc", token, nil)
	resp := decodeListEnvelope(t, w)
	if len(resp.Data) != 1 {
		t.Fatalf("expected the response capped at 1 row, got %d", len(resp.Data))
	}
	if !resp.Truncated {
		t.Fatalf("expected truncated=true when the cap is hit")
	}
	if resp.Data[0]["id"] != "c1" {
		t.Fatalf("expected the oldest row to survive truncation, got %v", resp.Data[0]["id"])
	}
}

func TestListOperatorTransferCases_OrderParam(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "case-old", user: "alice", direction: "UPLOAD",
			fileName: "old.txt", subPath: "old.txt", state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "case-new", user: "alice", direction: "UPLOAD",
			fileName: "new.txt", subPath: "new.txt", state: transferCaseStatePending, startedAt: "2026-08-01T10:00:00Z",
		}),
	)
	defer restore()

	// Default (no order param) should be desc (newest first)
	wDesc := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases", token, nil)
	if wDesc.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wDesc.Code)
	}
	respDesc := decodeListEnvelope(t, wDesc)
	if len(respDesc.Data) != 2 || respDesc.Data[0]["id"] != "case-new" || respDesc.Data[1]["id"] != "case-old" {
		t.Fatalf("expected desc order [case-new, case-old], got %v, %v", respDesc.Data[0]["id"], respDesc.Data[1]["id"])
	}

	// Explicit order=asc (oldest first)
	wAsc := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?order=asc", token, nil)
	if wAsc.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wAsc.Code)
	}
	respAsc := decodeListEnvelope(t, wAsc)
	if len(respAsc.Data) != 2 || respAsc.Data[0]["id"] != "case-old" || respAsc.Data[1]["id"] != "case-new" {
		t.Fatalf("expected asc order [case-old, case-new], got %v, %v", respAsc.Data[0]["id"], respAsc.Data[1]["id"])
	}
}

func TestListOperatorTransferCases_InvalidOrderIs400(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient()
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?order=invalid", token, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid order, got %d", w.Code)
	}
}

func TestListOperatorTransferCases_UserAndCaseIdFilters(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice-smith", direction: "UPLOAD",
			fileName: "a.txt", subPath: "a.txt", state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsBob, name: "bbbb-2222", user: "bob-jones", direction: "UPLOAD",
			fileName: "b.txt", subPath: "b.txt", state: transferCaseStatePending, startedAt: "2026-08-01T09:00:00Z",
		}),
	)
	defer restore()

	// Filter by user substring (case insensitive)
	wUser := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?user=ALICE", token, nil)
	if wUser.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wUser.Code)
	}
	respUser := decodeListEnvelope(t, wUser)
	if len(respUser.Data) != 1 || respUser.Data[0]["id"] != "aaaa-1111" {
		t.Fatalf("expected 1 row matching user=ALICE, got %v", respUser.Data)
	}

	// Filter by caseId substring (case insensitive)
	wCase := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?caseId=BBBB", token, nil)
	if wCase.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wCase.Code)
	}
	respCase := decodeListEnvelope(t, wCase)
	if len(respCase.Data) != 1 || respCase.Data[0]["id"] != "bbbb-2222" {
		t.Fatalf("expected 1 row matching caseId=BBBB, got %v", respCase.Data)
	}

	// Filter by q query parameter (matches either user or caseId)
	wQ := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?q=jones", token, nil)
	if wQ.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wQ.Code)
	}
	respQ := decodeListEnvelope(t, wQ)
	if len(respQ.Data) != 1 || respQ.Data[0]["id"] != "bbbb-2222" {
		t.Fatalf("expected 1 row matching q=jones, got %v", respQ.Data)
	}
}

func TestListOperatorTransferCases_TimezoneSorting(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "case-earlier-local", user: "alice", direction: "UPLOAD",
			fileName: "a", subPath: "a", state: transferCaseStatePending, startedAt: "2026-08-01T10:00:00+02:00", // 08:00:00Z
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "case-later-utc", user: "alice", direction: "UPLOAD",
			fileName: "b", subPath: "b", state: transferCaseStatePending, startedAt: "2026-08-01T09:00:00Z", // 09:00:00Z
		}),
	)
	defer restore()

	wDesc := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?order=desc", token, nil)
	if wDesc.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", wDesc.Code)
	}
	respDesc := decodeListEnvelope(t, wDesc)
	if len(respDesc.Data) != 2 || respDesc.Data[0]["id"] != "case-later-utc" {
		t.Fatalf("expected desc order [case-later-utc, case-earlier-local], got %v", respDesc.Data)
	}
}

// Truncation in the audit view's default order must keep the *newest* rows —
// the history an auditor actually searches — and flip the truncated flag.
func TestListOperatorTransferCases_TruncatesDescKeepsNewest(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "old", user: "alice", direction: "UPLOAD",
			fileName: "a", subPath: "a", state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "new", user: "alice", direction: "UPLOAD",
			fileName: "b", subPath: "b", state: transferCaseStatePending, startedAt: "2026-08-01T09:00:00Z",
		}),
	)
	defer restore()

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?limit=1&order=desc", token, nil)
	resp := decodeListEnvelope(t, w)
	if len(resp.Data) != 1 {
		t.Fatalf("expected the response capped at 1 row, got %d", len(resp.Data))
	}
	if !resp.Truncated {
		t.Fatalf("expected truncated=true when the cap is hit")
	}
	if resp.Data[0]["id"] != "new" {
		t.Fatalf("expected the newest row to survive desc truncation, got %v", resp.Data[0]["id"])
	}
}

// The mock branch implements the same order/user/caseId contract the live branch
// does; a regression there must be caught, not silently diverge from live mode.
func TestListOperatorTransferCases_MockOrderAndFilters(t *testing.T) {
	token := asOperator(t)
	old := DynamicClient
	DynamicClient = nil
	defer func() { DynamicClient = old }()
	ClearMockStore()

	createTransferCaseMock(nsAlice, "mock-1", "alice-smith", "UPLOAD", "a.bin", "a.bin")
	createTransferCaseMock(nsBob, "mock-2", "bob-jones", "DOWNLOAD", "b.bin", "b.bin")
	patchTransferCasePendingReviewMock(nsAlice, "mock-1", 123, "size")
	patchTransferCasePendingReviewMock(nsBob, "mock-2", 456, "pattern")

	// createTransferCaseMock stamps its own clock; pin deterministic start times
	// so the order assertions are stable.
	store.mu.Lock()
	store.transferCases[nsAlice+"/mock-1"]["startedAt"] = "2026-08-01T08:00:00Z"
	store.transferCases[nsBob+"/mock-2"]["startedAt"] = "2026-08-01T09:00:00Z"
	store.mu.Unlock()

	// Default order is desc (newest first): mock-2 (09:00) before mock-1 (08:00).
	wDesc := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases", token, nil)
	if wDesc.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", wDesc.Code, wDesc.Body.String())
	}
	respDesc := decodeListEnvelope(t, wDesc)
	if len(respDesc.Data) != 2 || respDesc.Data[0]["id"] != "mock-2" || respDesc.Data[1]["id"] != "mock-1" {
		t.Fatalf("expected desc order [mock-2, mock-1], got %v", respDesc.Data)
	}

	// Explicit order=asc (oldest first): mock-1 before mock-2.
	wAsc := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?order=asc", token, nil)
	if wAsc.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", wAsc.Code, wAsc.Body.String())
	}
	respAsc := decodeListEnvelope(t, wAsc)
	if len(respAsc.Data) != 2 || respAsc.Data[0]["id"] != "mock-1" || respAsc.Data[1]["id"] != "mock-2" {
		t.Fatalf("expected asc order [mock-1, mock-2], got %v", respAsc.Data)
	}

	// user substring filter (case-insensitive).
	wUser := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?user=ALICE", token, nil)
	if wUser.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", wUser.Code, wUser.Body.String())
	}
	respUser := decodeListEnvelope(t, wUser)
	if len(respUser.Data) != 1 || respUser.Data[0]["id"] != "mock-1" {
		t.Fatalf("expected 1 mock row matching user=ALICE, got %v", respUser.Data)
	}

	// caseId substring filter (case-insensitive).
	wCase := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?caseId=MOCK-2", token, nil)
	if wCase.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", wCase.Code, wCase.Body.String())
	}
	respCase := decodeListEnvelope(t, wCase)
	if len(respCase.Data) != 1 || respCase.Data[0]["id"] != "mock-2" {
		t.Fatalf("expected 1 mock row matching caseId=MOCK-2, got %v", respCase.Data)
	}
}

func TestListOperatorTransferCases_MockMode(t *testing.T) {
	token := asOperator(t)
	old := DynamicClient
	DynamicClient = nil
	defer func() { DynamicClient = old }()
	ClearMockStore()

	createTransferCaseMock(nsAlice, "mock-1", "alice", "UPLOAD", "a.bin", "a.bin")
	patchTransferCasePendingReviewMock(nsAlice, "mock-1", 123, "size")
	createTransferCaseMock(nsBob, "mock-2", "bob", "DOWNLOAD", "b.bin", "b.bin")

	w := callOperatorAPI(t, http.MethodGet, "/api/v1/operator/transfer-cases?state=ATTENTE%20VALIDATION", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	resp := decodeListEnvelope(t, w)
	if len(resp.Data) != 1 {
		t.Fatalf("expected 1 pending mock case, got %d: %v", len(resp.Data), resp.Data)
	}
	if resp.Data[0]["id"] != "mock-1" || resp.Data[0]["namespace"] != nsAlice {
		t.Fatalf("unexpected mock row %v", resp.Data[0])
	}
	if resp.Data[0]["sizeBytes"] != float64(123) {
		t.Errorf("expected sizeBytes 123, got %v", resp.Data[0]["sizeBytes"])
	}
}

// ---------------------------------------------------------------------------
// AC7 — path-parameter validation
// ---------------------------------------------------------------------------

func TestOperatorDecision_MalformedNamespaceIs400(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient()
	defer restore()

	for _, path := range []string{
		"/api/v1/operator/transfer-cases/kube-system/aaaa-1111/approve",
		"/api/v1/operator/transfer-cases/vdi-NOTHEX/aaaa-1111/reject",
	} {
		w := callOperatorAPI(t, http.MethodPost, path, token, map[string]string{"reason": "non"})
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", path, w.Code, w.Body.String())
		}
		if code := decodeEnvelope(t, w)["error"]["code"]; code != "INVALID_PARAMETERS" {
			t.Fatalf("expected INVALID_PARAMETERS for %s, got %v", path, code)
		}
	}
}

func TestOperatorDecision_MalformedNameIs400(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient()
	defer restore()

	// Names that reach the handler but don't match downloadIDPattern.
	for _, name := range []string{"NOT-lowercase", "case id", "case;rm", strings.Repeat("a", 129)} {
		w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/"+url.PathEscape(name)+"/approve", token, nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for name %q, got %d (%s)", name, w.Code, w.Body.String())
		}
		if code := decodeEnvelope(t, w)["error"]["code"]; code != "INVALID_PARAMETERS" {
			t.Fatalf("expected INVALID_PARAMETERS for name %q, got %v", name, code)
		}
	}

	// A traversal-shaped name is collapsed by the router before it ever reaches
	// the handler; what matters is that it is never served.
	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/..%2F..%2Fetc/approve", token, nil)
	if w.Code < 400 {
		t.Fatalf("expected a traversal-shaped name to be refused, got %d (%s)", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------------
// AC2 — reject
// ---------------------------------------------------------------------------

func TestRejectOperatorTransferCase_RequiresReason(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	for _, body := range []interface{}{nil, map[string]string{"reason": ""}, map[string]string{"reason": "   \n"}} {
		w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/reject", token, body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for a blank reason (%v), got %d (%s)", body, w.Code, w.Body.String())
		}
		if code := decodeEnvelope(t, w)["error"]["code"]; code != "INVALID_PARAMETERS" {
			t.Fatalf("expected INVALID_PARAMETERS, got %v", code)
		}
		if state := getTransferCase(t, nsAlice, "aaaa-1111")["state"]; state != transferCaseStatePending {
			t.Fatalf("a rejected-without-reason request must change nothing, state is now %v", state)
		}
	}
}

func TestRejectOperatorTransferCase_HappyPath(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	var removed []string
	restoreExec := stubOperatorPodIO(&removed, nil, nil)
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/reject", token,
		map[string]string{"reason": "Fichier non justifié par le ticket."})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}

	status := getTransferCase(t, nsAlice, "aaaa-1111")
	if status["state"] != transferCaseStateRejected {
		t.Fatalf("expected state %q, got %v", transferCaseStateRejected, status["state"])
	}
	if status["reviewedBy"] != "brice" {
		t.Errorf("expected reviewedBy brice, got %v", status["reviewedBy"])
	}
	if status["reviewDecisionReason"] != "Fichier non justifié par le ticket." {
		t.Errorf("expected the operator reason stored verbatim, got %v", status["reviewDecisionReason"])
	}
	if status["reviewedAt"] == nil || status["reviewedAt"] == "" {
		t.Errorf("expected reviewedAt to be set")
	}
	if status["completedAt"] == nil || status["completedAt"] == "" {
		t.Errorf("expected completedAt to be set")
	}
	msg, _ := status["message"].(string)
	if msg == "" || !bytes.Contains([]byte(msg), []byte("Fichier non justifié par le ticket.")) {
		t.Errorf("expected a French message carrying the operator reason, got %q", msg)
	}
	// The gating reason must survive untouched — it is not the operator's reason.
	if status["reviewReason"] != "size" {
		t.Errorf("expected the gating reviewReason to stay %q, got %v", "size", status["reviewReason"])
	}

	if len(removed) != 1 || removed[0] != "/home/user/.quarantine/aaaa-1111" {
		t.Fatalf("expected the quarantined file to be deleted, got %v", removed)
	}
}

// ---------------------------------------------------------------------------
// AC3 / AC4 — approve
// ---------------------------------------------------------------------------

func TestApproveOperatorTransferCase_UploadMovesFile(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	var execCalls [][]string
	restoreExec := stubOperatorPodIO(nil, &execCalls, nil)
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/approve", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}

	if len(execCalls) != 1 {
		t.Fatalf("expected exactly one move exec, got %v", execCalls)
	}
	cmd := execCalls[0]
	if cmd[len(cmd)-2] != "/home/user/.quarantine/aaaa-1111" || cmd[len(cmd)-1] != "/home/user/docs/big.iso" {
		t.Fatalf("expected a move from quarantine to the stored destination, got %v", cmd)
	}

	status := getTransferCase(t, nsAlice, "aaaa-1111")
	if status["state"] != transferCaseStateApproved {
		t.Fatalf("expected state %q, got %v", transferCaseStateApproved, status["state"])
	}
	if status["reviewedBy"] != "brice" || status["reviewedAt"] == "" || status["completedAt"] == "" {
		t.Errorf("expected reviewedBy/reviewedAt/completedAt set, got %v", status)
	}
}

func TestApproveOperatorTransferCase_UploadMoveFailureLeavesCasePending(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	restoreExec := stubOperatorPodIO(nil, nil, errors.New("no space left on device"))
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/approve", token, nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when the delivery fails, got %d (%s)", w.Code, w.Body.String())
	}
	if state := getTransferCase(t, nsAlice, "aaaa-1111")["state"]; state != transferCaseStatePending {
		t.Fatalf("a failed delivery must never be reported as approved, state is now %v", state)
	}
}

func TestApproveOperatorTransferCase_DownloadKeepsQuarantine(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsBob, name: "bbbb-2222", user: "bob", direction: "DOWNLOAD",
			fileName: "secrets.txt", subPath: "secrets.txt",
			state: transferCaseStatePending, startedAt: "2026-08-01T09:00:00Z",
		}),
	)
	defer restore()

	var removed []string
	var execCalls [][]string
	restoreExec := stubOperatorPodIO(&removed, &execCalls, nil)
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsBob+"/bbbb-2222/approve", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(execCalls) != 0 || len(removed) != 0 {
		t.Fatalf("approving a download must not touch the quarantine copy, exec=%v removed=%v", execCalls, removed)
	}
	if state := getTransferCase(t, nsBob, "bbbb-2222")["state"]; state != transferCaseStateApproved {
		t.Fatalf("expected state %q, got %v", transferCaseStateApproved, state)
	}
}

// ---------------------------------------------------------------------------
// AC5 — concurrency
// ---------------------------------------------------------------------------

func TestOperatorDecision_AlreadyDecidedIs409(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStateApproved, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	restoreExec := stubOperatorPodIO(nil, nil, nil)
	defer restoreExec()

	for _, action := range []string{"approve", "reject"} {
		w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/"+action, token,
			map[string]string{"reason": "trop tard"})
		if w.Code != http.StatusConflict {
			t.Fatalf("expected 409 on %s of an already-decided case, got %d (%s)", action, w.Code, w.Body.String())
		}
		if code := decodeEnvelope(t, w)["error"]["code"]; code != "CASE_ALREADY_DECIDED" {
			t.Fatalf("expected CASE_ALREADY_DECIDED, got %v", code)
		}
	}
}

// A case another operator is already deciding must be refused *before* the
// filesystem is touched — the losing request must not delete or move anything.
func TestOperatorDecision_ClaimedByAnotherOperatorIs409(t *testing.T) {
	token := asOperator(t)
	held := newTransferCaseObject(testCaseSpec{
		namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
		fileName: "big.iso", subPath: "docs/big.iso",
		state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
	})
	_ = unstructured.SetNestedField(held.Object, "other-operator", "status", "reviewedBy")
	_ = unstructured.SetNestedField(held.Object, time.Now().UTC().Format(time.RFC3339), "status", "reviewedAt")

	_, restore := newOperatorFakeClient(held, runningExplorerPod(nsAlice, "alice"))
	defer restore()

	var removed []string
	var execCalls [][]string
	restoreExec := stubOperatorPodIO(&removed, &execCalls, nil)
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/reject", token,
		map[string]string{"reason": "trop tard"})
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 while another operator holds the case, got %d (%s)", w.Code, w.Body.String())
	}
	if len(removed) != 0 || len(execCalls) != 0 {
		t.Fatalf("the losing operator must touch no file, exec=%v removed=%v", execCalls, removed)
	}
	if state := getTransferCase(t, nsAlice, "aaaa-1111")["state"]; state != transferCaseStatePending {
		t.Fatalf("expected the case to stay pending, got %v", state)
	}
}

// A stale claim (its owner's request died) must not lock the case out forever.
func TestOperatorDecision_ExpiredClaimIsTakenOver(t *testing.T) {
	token := asOperator(t)
	stale := newTransferCaseObject(testCaseSpec{
		namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "DOWNLOAD",
		fileName: "secrets.txt", subPath: "secrets.txt",
		state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
	})
	_ = unstructured.SetNestedField(stale.Object, "ghost-operator", "status", "reviewedBy")
	_ = unstructured.SetNestedField(stale.Object,
		time.Now().UTC().Add(-2*operatorClaimTTL).Format(time.RFC3339), "status", "reviewedAt")

	_, restore := newOperatorFakeClient(stale)
	defer restore()
	restoreExec := stubOperatorPodIO(nil, nil, nil)
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/approve", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected an expired claim to be taken over, got %d (%s)", w.Code, w.Body.String())
	}
	status := getTransferCase(t, nsAlice, "aaaa-1111")
	if status["state"] != transferCaseStateApproved || status["reviewedBy"] != "brice" {
		t.Fatalf("expected the case approved by brice, got %v", status)
	}
}

// Losing the compare-and-swap that claims the case must abort the decision
// before any filesystem side effect, and report the case's actual final state.
func TestOperatorDecision_LostClaimRaceDoesNoFileIO(t *testing.T) {
	token := asOperator(t)
	client, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	// The fake client does no optimistic concurrency of its own, so the race the
	// API server would arbitrate is injected here: the claiming write loses.
	client.PrependReactor("update", "vditransfercases", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(
			schema.GroupResource{Group: gvr.TransferCase.Group, Resource: gvr.TransferCase.Resource},
			"aaaa-1111", errors.New("the object has been modified"))
	})

	var removed []string
	var execCalls [][]string
	restoreExec := stubOperatorPodIO(&removed, &execCalls, nil)
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/reject", token,
		map[string]string{"reason": "non justifié"})
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when the claim loses the race, got %d (%s)", w.Code, w.Body.String())
	}
	if code := decodeEnvelope(t, w)["error"]["code"]; code != "CASE_ALREADY_DECIDED" {
		t.Fatalf("expected CASE_ALREADY_DECIDED, got %v", code)
	}
	if len(removed) != 0 || len(execCalls) != 0 {
		t.Fatalf("the operator who lost the claim must delete or move nothing, exec=%v removed=%v", execCalls, removed)
	}
}

// AC5's "shows the case's actual final state": the 409 envelope carries it, so
// the losing console can name it instead of just dropping the row.
func TestOperatorDecision_ConflictEnvelopeCarriesFinalState(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStateRejected, startedAt: "2026-08-01T08:00:00Z",
		}),
	)
	defer restore()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/approve", token, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			State   string `json:"state"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode the 409 envelope: %v", err)
	}
	if resp.Error.State != transferCaseStateRejected {
		t.Fatalf("expected the final state on the 409 envelope, got %q", resp.Error.State)
	}
	if !strings.Contains(resp.Error.Message, transferCaseStateRejected) {
		t.Errorf("expected the message to name the final state, got %q", resp.Error.Message)
	}
}

// A rejection promises the user the payload is destroyed. If the delete fails,
// say so — never report a refusal that left the file in quarantine.
func TestRejectOperatorTransferCase_DeleteFailureIsNotReportedAsRejected(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	restoreExec := stubOperatorPodIOWithRemoveErr(nil, nil, nil, errors.New("read-only file system"))
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/reject", token,
		map[string]string{"reason": "non justifié"})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when the quarantine delete fails, got %d (%s)", w.Code, w.Body.String())
	}
	if code := decodeEnvelope(t, w)["error"]["code"]; code != "QUARANTINE_DELETE_FAILED" {
		t.Fatalf("expected QUARANTINE_DELETE_FAILED, got %v", code)
	}
	status := getTransferCase(t, nsAlice, "aaaa-1111")
	if status["state"] != transferCaseStatePending {
		t.Fatalf("a failed delete must leave the case reviewable, state is now %v", status["state"])
	}
	// And the claim must be handed back, so another operator can retry at once.
	if by, ok := status["reviewedBy"]; ok && by != "" {
		t.Errorf("expected the claim released after the failure, reviewedBy is %v", by)
	}
}

// The claim released after a failed delivery must leave the case decidable
// immediately, not until the TTL expires.
func TestApproveOperatorTransferCase_FailedDeliveryReleasesTheClaim(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient(
		newTransferCaseObject(testCaseSpec{
			namespace: nsAlice, name: "aaaa-1111", user: "alice", direction: "UPLOAD",
			fileName: "big.iso", subPath: "docs/big.iso",
			state: transferCaseStatePending, startedAt: "2026-08-01T08:00:00Z",
		}),
		runningExplorerPod(nsAlice, "alice"),
	)
	defer restore()

	restoreExec := stubOperatorPodIO(nil, nil, errors.New("no space left on device"))
	defer restoreExec()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/aaaa-1111/approve", token, nil)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d (%s)", w.Code, w.Body.String())
	}
	status := getTransferCase(t, nsAlice, "aaaa-1111")
	if status["state"] != transferCaseStatePending {
		t.Fatalf("expected the case still pending, got %v", status["state"])
	}
	if by, ok := status["reviewedBy"]; ok && by != "" {
		t.Fatalf("expected the claim released after a failed delivery, reviewedBy is %v", by)
	}
	if at, ok := status["reviewedAt"]; ok && at != "" {
		t.Fatalf("expected reviewedAt cleared with the claim, got %v", at)
	}
}

func TestOperatorDecision_UnknownCaseIs404(t *testing.T) {
	token := asOperator(t)
	_, restore := newOperatorFakeClient()
	defer restore()

	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+nsAlice+"/does-not-exist/approve", token, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for an unknown case, got %d (%s)", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Mock-mode decisions
// ---------------------------------------------------------------------------

func TestOperatorDecision_MockMode(t *testing.T) {
	token := asOperator(t)
	old := DynamicClient
	DynamicClient = nil
	defer func() { DynamicClient = old }()

	tmp := t.TempDir()
	oldNfs := NfsMountPath
	NfsMountPath = tmp
	defer func() { NfsMountPath = oldNfs }()

	ClearMockStore()
	createTransferCaseMock(HashUserNamespace("alice"), "mock-1", "alice", "UPLOAD", "a.bin", "docs/a.bin")
	patchTransferCasePendingReviewMock(HashUserNamespace("alice"), "mock-1", 10, "size")

	quarantineDir := writeMockQuarantineFile(t, "alice", "mock-1")

	ns := HashUserNamespace("alice")
	w := callOperatorAPI(t, http.MethodPost, "/api/v1/operator/transfer-cases/"+ns+"/mock-1/approve", token, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}

	store.mu.RLock()
	tc := store.transferCases[ns+"/mock-1"]
	state, _ := tc["state"].(string)
	reviewedBy, _ := tc["reviewedBy"].(string)
	store.mu.RUnlock()
	if state != transferCaseStateApproved {
		t.Fatalf("expected mock case approved, got %v", state)
	}
	if reviewedBy != "brice" {
		t.Errorf("expected reviewedBy brice, got %q", reviewedBy)
	}
	if _, err := statMockPath(quarantineDir, "mock-1"); err == nil {
		t.Errorf("expected the quarantined file to be moved out of quarantine")
	}
}

// ---------------------------------------------------------------------------
// Task 4 — POSIX identity resolution
// ---------------------------------------------------------------------------

func TestResolveNamespacePosixIDs_ReadsTargetUserSession(t *testing.T) {
	session := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata":   map[string]interface{}{"name": "s1", "namespace": nsAlice},
			"spec":       map[string]interface{}{"posixUid": int64(4242), "posixGid": int64(4343)},
		},
	}
	client, restore := newOperatorFakeClient(session)
	defer restore()

	uid, gid, err := resolveNamespacePosixIDs(context.Background(), client, nsAlice)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if uid != 4242 || gid != 4343 {
		t.Fatalf("expected the target user's 4242/4343, got %d/%d", uid, gid)
	}
}

func TestResolveNamespacePosixIDs_DefaultsWithoutSession(t *testing.T) {
	client, restore := newOperatorFakeClient()
	defer restore()

	uid, gid, err := resolveNamespacePosixIDs(context.Background(), client, nsAlice)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if uid != 1000 || gid != 1000 {
		t.Fatalf("expected the 1000/1000 default, got %d/%d", uid, gid)
	}
}
