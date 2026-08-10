package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	"kube-vdi/backend/internal/scanner"
	"kube-vdi/backend/internal/security"
)

func newFilePodFakeClient(objects ...runtime.Object) (*fake.FakeDynamicClient, func()) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		podGVR: "PodList",
	}
	unstructuredObjs := make([]runtime.Object, 0, len(objects))
	for _, o := range objects {
		u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		if err != nil {
			panic(err)
		}
		unstructuredObjs = append(unstructuredObjs, &unstructured.Unstructured{Object: u})
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, unstructuredObjs...)
	old := DynamicClient
	DynamicClient = client
	return client, func() { DynamicClient = old }
}

func TestValidateFileSubPath(t *testing.T) {
	cases := []struct {
		path    string
		wantErr bool
	}{
		{"", false},
		{"docs", false},
		{"docs/reports", false},
		{"../etc/passwd", true},
		{"/etc/passwd", true},
		{"docs/../../etc", true},
		{"docs\\..\\etc", true},
	}
	for _, tc := range cases {
		err := validateFileSubPath(tc.path)
		if tc.wantErr && err == nil {
			t.Errorf("path %q: expected error, got nil", tc.path)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("path %q: expected no error, got %v", tc.path, err)
		}
	}
}

func TestParseFileListing(t *testing.T) {
	now := time.Date(2026, 7, 6, 10, 30, 0, 0, time.UTC)
	raw := "directory\t4096\t" + formatEpoch(now) + "\t/home/user/reports\x00" +
		"regular file\t128\t" + formatEpoch(now) + "\t/home/user/notes.txt\x00"

	entries, err := parseFileListing(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Name != "reports" || !entries[0].IsDir || entries[0].SizeBytes != 4096 {
		t.Errorf("unexpected first entry: %+v", entries[0])
	}
	if entries[1].Name != "notes.txt" || entries[1].IsDir || entries[1].SizeBytes != 128 {
		t.Errorf("unexpected second entry: %+v", entries[1])
	}
	if entries[1].ModifiedAt == "" {
		t.Error("expected non-empty ModifiedAt")
	}
}

func TestParseFileListing_AllowsTabsAndNewlinesInNames(t *testing.T) {
	now := time.Date(2026, 7, 6, 10, 30, 0, 0, time.UTC)
	raw := "regular file\t128\t" + formatEpoch(now) + "\t/home/user/report\tQ1\nfinal.txt\x00"

	entries, err := parseFileListing(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Name != "report\tQ1\nfinal.txt" {
		t.Errorf("unexpected filename: %q", entries[0].Name)
	}
}

func TestParseFileListing_Empty(t *testing.T) {
	entries, err := parseFileListing("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected empty listing, got %d entries", len(entries))
	}
}

func TestBuildFileExplorerPodSpec(t *testing.T) {
	pod := buildFileExplorerPod("vdi-abc123", "brice", 2001, 2002)

	if pod.Namespace != "vdi-abc123" {
		t.Errorf("expected namespace vdi-abc123, got %s", pod.Namespace)
	}
	if pod.Name != fileExplorerPodName {
		t.Errorf("expected pod name %s, got %s", fileExplorerPodName, pod.Name)
	}
	if pod.Spec.SecurityContext == nil || pod.Spec.SecurityContext.RunAsUser == nil || *pod.Spec.SecurityContext.RunAsUser != 2001 {
		t.Fatalf("expected pod securityContext.runAsUser=2001, got %+v", pod.Spec.SecurityContext)
	}
	if pod.Spec.SecurityContext.RunAsGroup == nil || *pod.Spec.SecurityContext.RunAsGroup != 2002 {
		t.Fatalf("expected pod securityContext.runAsGroup=2002, got %+v", pod.Spec.SecurityContext)
	}
	if len(pod.Spec.Containers) != 1 {
		t.Fatalf("expected exactly one container, got %d", len(pod.Spec.Containers))
	}
	if len(pod.Spec.Volumes) != 1 || pod.Spec.Volumes[0].PersistentVolumeClaim == nil {
		t.Fatalf("expected one PVC-backed volume, got %+v", pod.Spec.Volumes)
	}
	if pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName != userHomeClaimName {
		t.Errorf("expected claim name %s, got %s", userHomeClaimName, pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName)
	}
	if pod.Spec.Volumes[0].PersistentVolumeClaim.ReadOnly {
		t.Error("expected read-write mount so directory metadata (mtime) is accurate")
	}
	if len(pod.Spec.Containers[0].VolumeMounts) != 1 || pod.Spec.Containers[0].VolumeMounts[0].SubPath != "" {
		t.Errorf("expected no volume mount subPath (isolation happens via the PV's subdir mount option), got %+v", pod.Spec.Containers[0].VolumeMounts)
	}
}

func TestEnsureFileExplorerPod_CreatesWhenAbsent(t *testing.T) {
	client, restore := newFilePodFakeClient()
	defer restore()

	err := ensureFileExplorerPod(context.Background(), client, "vdi-abc123", "brice", 2001, 2002)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	obj, err := client.Resource(podGVR).Namespace("vdi-abc123").Get(context.Background(), fileExplorerPodName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected pod to be created: %v", err)
	}
	if obj == nil {
		t.Fatal("expected non-nil pod object")
	}
}

func TestEnsureFileExplorerPod_IdempotentWhenPresent(t *testing.T) {
	existing := buildFileExplorerPod("vdi-abc123", "brice", 2001, 2002)
	existing.Status.Phase = corev1.PodRunning
	client, restore := newFilePodFakeClient(existing)
	defer restore()

	err := ensureFileExplorerPod(context.Background(), client, "vdi-abc123", "brice", 2001, 2002)
	if err != nil {
		t.Fatalf("expected no error re-ensuring existing pod: %v", err)
	}
}

func TestEnsureFileExplorerPod_RecreatesTerminalPod(t *testing.T) {
	existing := buildFileExplorerPod("vdi-abc123", "brice", 2001, 2002)
	existing.Status.Phase = corev1.PodSucceeded
	client, restore := newFilePodFakeClient(existing)
	defer restore()

	err := ensureFileExplorerPod(context.Background(), client, "vdi-abc123", "brice", 2001, 2002)
	if err != nil {
		t.Fatalf("expected terminal pod to be recreated: %v", err)
	}

	obj, err := client.Resource(podGVR).Namespace("vdi-abc123").Get(context.Background(), fileExplorerPodName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected recreated pod: %v", err)
	}
	var pod corev1.Pod
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &pod); err != nil {
		t.Fatalf("failed to decode recreated pod: %v", err)
	}
	if pod.Status.Phase == corev1.PodSucceeded {
		t.Fatalf("expected a fresh pod, got terminal phase %s", pod.Status.Phase)
	}
}

func TestEnsureFileExplorerPod_RecreatesWrongPosixIdentity(t *testing.T) {
	existing := buildFileExplorerPod("vdi-abc123", "brice", 1000, 1000)
	existing.Status.Phase = corev1.PodRunning
	client, restore := newFilePodFakeClient(existing)
	defer restore()

	err := ensureFileExplorerPod(context.Background(), client, "vdi-abc123", "brice", 2001, 2002)
	if err != nil {
		t.Fatalf("expected wrong-identity pod to be recreated: %v", err)
	}

	obj, err := client.Resource(podGVR).Namespace("vdi-abc123").Get(context.Background(), fileExplorerPodName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected recreated pod: %v", err)
	}
	var pod corev1.Pod
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &pod); err != nil {
		t.Fatalf("failed to decode recreated pod: %v", err)
	}
	if pod.Spec.SecurityContext == nil || pod.Spec.SecurityContext.RunAsUser == nil || *pod.Spec.SecurityContext.RunAsUser != 2001 {
		t.Fatalf("expected recreated pod to run as UID 2001, got %+v", pod.Spec.SecurityContext)
	}
}

func TestWaitForPodRunning_SucceedsWhenAlreadyRunning(t *testing.T) {
	running := buildFileExplorerPod("vdi-abc123", "brice", 2001, 2002)
	running.Status.Phase = corev1.PodRunning
	client, restore := newFilePodFakeClient(running)
	defer restore()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := waitForPodRunning(ctx, client, "vdi-abc123", fileExplorerPodName, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("expected pod already running to succeed immediately: %v", err)
	}
}

func TestWaitForPodRunning_TimesOutWhenPending(t *testing.T) {
	pending := buildFileExplorerPod("vdi-abc123", "brice", 2001, 2002)
	pending.Status.Phase = corev1.PodPending
	client, restore := newFilePodFakeClient(pending)
	defer restore()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := waitForPodRunning(ctx, client, "vdi-abc123", fileExplorerPodName, 10*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error waiting for pending pod")
	}
}

func TestListFiles_MockMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = nil
	defer func() { DynamicClient = oldClient }()

	tmpDir := t.TempDir()
	oldNfs := NfsMountPath
	NfsMountPath = tmpDir
	defer func() { NfsMountPath = oldNfs }()

	userDir := filepath.Join(tmpDir, "users", "brice")
	if err := os.MkdirAll(filepath.Join(userDir, "subdir"), 0o750); err != nil {
		t.Fatalf("failed to seed test dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "file.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatalf("failed to seed test file: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/files", nil)
	c.Request.Header.Set("X-User-Id", "brice")

	ListFiles(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var entries []FileEntry
	if err := json.Unmarshal(w.Body.Bytes(), &entries); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %+v", len(entries), entries)
	}
}

func formatEpoch(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
}

func TestListFiles_MockMode_RejectsPathTraversal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = nil
	defer func() { DynamicClient = oldClient }()

	tmpDir := t.TempDir()
	oldNfs := NfsMountPath
	NfsMountPath = tmpDir
	defer func() { NfsMountPath = oldNfs }()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/files?path=../../etc", nil)
	c.Request.Header.Set("X-User-Id", "brice")

	ListFiles(c)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestListFiles_MockMode_RejectsInvalidUserID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = nil
	defer func() { DynamicClient = oldClient }()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/files", nil)
	c.Request.Header.Set("X-User-Id", "../alice")

	ListFiles(c)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

// TestResolveUserID_OIDCTakesPrecedenceOverHeader is the AD-7 regression test: the
// same human must land in the same vdi-<hash> namespace regardless of which endpoint
// they hit, so the OIDC-verified subject must always win over a mismatched or absent
// X-User-Id header (the header only matters in local/mock mode with no OIDC context).
func TestResolveUserID_OIDCTakesPrecedenceOverHeader(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-User-Id", "wrong-user")
	c.Set("userId", "real-oidc-user")

	if got := ResolveUserID(c); got != "real-oidc-user" {
		t.Errorf("expected OIDC-set userId to win over header, got %q", got)
	}
}

func TestResolveUserID_FallsBackToHeaderWhenNoOIDCContext(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-User-Id", "header-user")

	if got := ResolveUserID(c); got != "header-user" {
		t.Errorf("expected header fallback, got %q", got)
	}
}

func TestResolveUserID_DefaultsToBriceWhenNothingSet(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	if got := ResolveUserID(c); got != "brice" {
		t.Errorf("expected default 'brice', got %q", got)
	}
}

func TestResolveUserID_RespectsLocalMode(t *testing.T) {
	// Secure mode (LocalMode = false): should ignore X-User-Id header completely!
	oldVerifier := TokenVerifier
	TokenVerifier = &security.JWTVerifier{
		LocalMode: false,
	}
	defer func() {
		TokenVerifier = oldVerifier
	}()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-User-Id", "impersonator")

	if got := ResolveUserID(c); got != "brice" {
		t.Errorf("expected default 'brice' (X-User-Id ignored in secure mode), got %q", got)
	}

	// Local/Mock mode (LocalMode = true): should accept X-User-Id header!
	TokenVerifier.LocalMode = true
	if got := ResolveUserID(c); got != "impersonator" {
		t.Errorf("expected header 'impersonator' in local mode, got %q", got)
	}
}

func TestListFiles_RejectsSystemUIDs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = fake.NewSimpleDynamicClient(runtime.NewScheme()) // non-nil to bypass mock mode
	defer func() { DynamicClient = oldClient }()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/files?path=reports", nil)
	c.Set("userId", "valid-user")
	c.Set("posixUid", int64(0)) // root
	c.Set("posixGid", int64(1000))

	ListFiles(c)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d: %s", w.Code, w.Body.String())
	}
}

// fakeScanner is a test double for scanner.Client. It drains the reader (as
// a real client would, over the wire) before returning the canned verdict.
type fakeScanner struct {
	verdict scanner.Verdict
	err     error
}

func (f *fakeScanner) Scan(_ context.Context, r io.Reader) (scanner.Verdict, error) {
	_, _ = io.Copy(io.Discard, r)
	if f.err != nil {
		return scanner.Verdict{}, f.err
	}
	return f.verdict, nil
}

func setupMockModeTest(t *testing.T) (tmpDir string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = oldClient })

	tmpDir = t.TempDir()
	oldNfs := NfsMountPath
	NfsMountPath = tmpDir
	t.Cleanup(func() { NfsMountPath = oldNfs })

	oldScanner := ScannerClient
	t.Cleanup(func() { ScannerClient = oldScanner })

	// Seed default active session so that resolveTransferPolicyMock does not fail-closed by default
	namespace := HashUserNamespace("brice")
	store.mu.Lock()
	store.sessions[namespace+"/default"] = map[string]interface{}{
		"user":        "brice",
		"profileName": "",
		"phase":       "Running",
	}
	store.mu.Unlock()

	return tmpDir
}

func TestUploadFile_MockMode_CleanVerdict(t *testing.T) {
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=report.txt", strings.NewReader("clean contents"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	destPath := filepath.Join(tmpDir, "users", "brice", "report.txt")
	data, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("expected file to be moved to destination: %v", err)
	}
	if string(data) != "clean contents" {
		t.Fatalf("unexpected destination file contents: %q", data)
	}

	quarantineDir := filepath.Join(tmpDir, "users", "brice", quarantineDirName)
	remaining, _ := os.ReadDir(quarantineDir)
	if len(remaining) != 0 {
		t.Fatalf("expected quarantine directory to be empty after move, found %d entries", len(remaining))
	}
}

func TestUploadFile_MockMode_InfectedVerdict(t *testing.T) {
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: false, Signature: "Eicar-Test-Signature"}}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=malware.exe", strings.NewReader("evil"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Eicar-Test-Signature") {
		t.Fatalf("response must never leak the ClamAV signature name, got: %s", w.Body.String())
	}

	destPath := filepath.Join(tmpDir, "users", "brice", "malware.exe")
	if _, err := os.Stat(destPath); !os.IsNotExist(err) {
		t.Fatalf("infected file must never reach its destination path")
	}
	quarantineDir := filepath.Join(tmpDir, "users", "brice", quarantineDirName)
	remaining, _ := os.ReadDir(quarantineDir)
	if len(remaining) != 0 {
		t.Fatalf("expected quarantine copy to be deleted after an infected verdict, found %d entries", len(remaining))
	}
}

func TestUploadFile_MockMode_ScannerUnreachable(t *testing.T) {
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{err: errors.New("dial tcp: connection refused")}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=report.txt", strings.NewReader("contents"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 (fail closed), got %d: %s", w.Code, w.Body.String())
	}

	destPath := filepath.Join(tmpDir, "users", "brice", "report.txt")
	if _, err := os.Stat(destPath); !os.IsNotExist(err) {
		t.Fatalf("file must never reach its destination when the scanner is unreachable")
	}
	quarantineDir := filepath.Join(tmpDir, "users", "brice", quarantineDirName)
	remaining, _ := os.ReadDir(quarantineDir)
	if len(remaining) != 0 {
		t.Fatalf("expected quarantine copy to be deleted on scanner-unreachable, found %d entries", len(remaining))
	}
}

func TestUploadFile_MockMode_RejectsPathTraversal(t *testing.T) {
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=../../etc/passwd", strings.NewReader("x"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d: %s", w.Code, w.Body.String())
	}
}

// downloadTokenFrom extracts the token field from a download-token response body.
func downloadTokenFrom(t *testing.T, body []byte) string {
	t.Helper()
	var parsed struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("failed to parse response body %q: %v", body, err)
	}
	if parsed.Data.Token == "" {
		t.Fatalf("expected a non-empty token in response body %q", body)
	}
	return parsed.Data.Token
}

func TestRequestDownloadToken_MockMode_CleanVerdict_ThenStream(t *testing.T) {
	ClearMockStore()
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}
	r := SetupRouter()

	userDir := filepath.Join(tmpDir, "users", "brice")
	if err := os.MkdirAll(userDir, 0o750); err != nil {
		t.Fatalf("failed to seed user dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "report.txt"), []byte("clean contents"), 0o600); err != nil {
		t.Fatalf("failed to seed source file: %v", err)
	}

	id := "download-token-test-1"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/"+id+"/download-token?path=report.txt", nil)
	req.Header.Set("X-User-Id", "brice")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 from download-token, got %d: %s", w.Code, w.Body.String())
	}
	token := downloadTokenFrom(t, w.Body.Bytes())

	// Original file must be untouched; quarantine copy must still exist (not streamed yet).
	original, err := os.ReadFile(filepath.Join(userDir, "report.txt"))
	if err != nil || string(original) != "clean contents" {
		t.Fatalf("original file must be left untouched: err=%v contents=%q", err, original)
	}
	quarantineDir := filepath.Join(userDir, quarantineDirName)
	remaining, _ := os.ReadDir(quarantineDir)
	if len(remaining) != 1 {
		t.Fatalf("expected quarantine copy to be kept pending stream, found %d entries", len(remaining))
	}

	// Stream download using the minted token.
	streamReq := httptest.NewRequest(http.MethodGet, "/api/v1/transfers/"+id+"/download?token="+token, nil)
	streamW := httptest.NewRecorder()
	r.ServeHTTP(streamW, streamReq)

	if streamW.Code != http.StatusOK {
		t.Fatalf("expected 200 from stream download, got %d: %s", streamW.Code, streamW.Body.String())
	}
	if streamW.Body.String() != "clean contents" {
		t.Fatalf("unexpected streamed body: %q", streamW.Body.String())
	}
	if disp := streamW.Header().Get("Content-Disposition"); !strings.Contains(disp, "report.txt") {
		t.Fatalf("expected Content-Disposition to reference report.txt, got %q", disp)
	}

	remaining, _ = os.ReadDir(quarantineDir)
	if len(remaining) != 0 {
		t.Fatalf("expected quarantine copy to be deleted after streaming, found %d entries", len(remaining))
	}

	namespace := HashUserNamespace("brice")
	store.mu.RLock()
	tc := store.transferCases[namespace+"/"+id]
	store.mu.RUnlock()
	if tc["state"] != "APPROUVÉ" {
		t.Fatalf("expected transfer case to be APPROUVÉ after successful stream, got %v", tc["state"])
	}

	// The token is single-use: a second attempt must fail.
	replayW := httptest.NewRecorder()
	r.ServeHTTP(replayW, httptest.NewRequest(http.MethodGet, "/api/v1/transfers/"+id+"/download?token="+token, nil))
	if replayW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on token replay, got %d: %s", replayW.Code, replayW.Body.String())
	}
}

func TestRequestDownloadToken_MockMode_InfectedVerdict(t *testing.T) {
	ClearMockStore()
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: false, Signature: "Eicar-Test-Signature"}}
	r := SetupRouter()

	userDir := filepath.Join(tmpDir, "users", "brice")
	if err := os.MkdirAll(userDir, 0o750); err != nil {
		t.Fatalf("failed to seed user dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "malware.exe"), []byte("evil"), 0o600); err != nil {
		t.Fatalf("failed to seed source file: %v", err)
	}

	id := "download-token-test-infected"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/"+id+"/download-token?path=malware.exe", nil)
	req.Header.Set("X-User-Id", "brice")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Eicar-Test-Signature") {
		t.Fatalf("response must never leak the ClamAV signature name, got: %s", w.Body.String())
	}
}

func TestRequestDownloadToken_MockMode_ScannerUnreachable(t *testing.T) {
	ClearMockStore()
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{err: errors.New("dial tcp: connection refused")}
	r := SetupRouter()

	userDir := filepath.Join(tmpDir, "users", "brice")
	if err := os.MkdirAll(userDir, 0o750); err != nil {
		t.Fatalf("failed to seed user dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "report.txt"), []byte("contents"), 0o600); err != nil {
		t.Fatalf("failed to seed source file: %v", err)
	}

	id := "download-token-test-scanner-down"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/"+id+"/download-token?path=report.txt", nil)
	req.Header.Set("X-User-Id", "brice")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 (fail closed), got %d: %s", w.Code, w.Body.String())
	}
}

func TestRequestDownloadToken_MockMode_RejectsPathTraversal(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}
	r := SetupRouter()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/download-token-test-traversal/download-token?path=../../etc/passwd", nil)
	req.Header.Set("X-User-Id", "brice")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRequestDownloadToken_MockMode_MissingFile(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}
	r := SetupRouter()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/download-token-test-missing/download-token?path=does-not-exist.txt", nil)
	req.Header.Set("X-User-Id", "brice")
	req.Header.Set("Authorization", "Bearer mock-token-brice")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

func TestStreamTransferDownload_InvalidToken(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	r := SetupRouter()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/transfers/some-id/download?token=not-a-real-token", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid token, got %d: %s", w.Code, w.Body.String())
	}
}

// transferCaseIDFrom extracts the transferCaseId field from an upload/download
// JSON response body (shared by the 201/202 success paths).
func transferCaseIDFrom(t *testing.T, body []byte) string {
	t.Helper()
	var parsed struct {
		Data struct {
			TransferCaseID string `json:"transferCaseId"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("failed to parse response body %q: %v", body, err)
	}
	if parsed.Data.TransferCaseID == "" {
		t.Fatalf("expected a non-empty transferCaseId in response body %q", body)
	}
	return parsed.Data.TransferCaseID
}

func TestUploadFile_MockMode_CreatesApprovedTransferCase(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=report.txt", strings.NewReader("clean contents"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	id := transferCaseIDFrom(t, w.Body.Bytes())

	namespace := HashUserNamespace("brice")
	store.mu.RLock()
	tc, ok := store.transferCases[namespace+"/"+id]
	store.mu.RUnlock()
	if !ok {
		t.Fatalf("expected a transfer case to be recorded for %s/%s", namespace, id)
	}
	if tc["state"] != "APPROUVÉ" {
		t.Fatalf("expected state APPROUVÉ, got %v", tc["state"])
	}
	if tc["direction"] != "UPLOAD" {
		t.Fatalf("expected direction UPLOAD, got %v", tc["direction"])
	}
	if tc["fileName"] != "report.txt" {
		t.Fatalf("expected fileName report.txt, got %v", tc["fileName"])
	}
}

func TestUploadFile_MockMode_InfectedVerdict_RejectsTransferCase(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: false, Signature: "Eicar-Test-Signature"}}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=malware.exe", strings.NewReader("evil"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d: %s", w.Code, w.Body.String())
	}

	namespace := HashUserNamespace("brice")
	store.mu.RLock()
	defer store.mu.RUnlock()
	var found map[string]interface{}
	for key, tc := range store.transferCases {
		if strings.HasPrefix(key, namespace+"/") {
			found = tc
			break
		}
	}
	if found == nil {
		t.Fatalf("expected a transfer case to be recorded for namespace %s", namespace)
	}
	if found["state"] != "REJETÉ" {
		t.Fatalf("expected state REJETÉ, got %v", found["state"])
	}
	if found["scanSignature"] != "Eicar-Test-Signature" {
		t.Fatalf("expected scanSignature to be recorded, got %v", found["scanSignature"])
	}
	if msg, _ := found["message"].(string); msg == "" {
		t.Fatalf("expected a non-empty operator-facing message")
	}
}

func TestUploadFile_MockMode_ScannerUnreachable_DeletesTransferCase(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{err: errors.New("dial tcp: connection refused")}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=report.txt", strings.NewReader("contents"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", w.Code, w.Body.String())
	}

	namespace := HashUserNamespace("brice")
	store.mu.RLock()
	defer store.mu.RUnlock()
	found := false
	for key, tc := range store.transferCases {
		if strings.HasPrefix(key, namespace+"/") {
			found = true
			if state, _ := tc["state"].(string); state != "REJETÉ" {
				t.Errorf("expected transfer case state to be REJETÉ, got %q", state)
			}
			if msg, _ := tc["message"].(string); !strings.Contains(msg, "antivirus") {
				t.Errorf("expected scanner-specific error message, got %q", msg)
			}
		}
	}
	if !found {
		t.Fatalf("expected transfer case to survive scanner-unavailable failure")
	}
}

func TestUploadFile_MockMode_SizeGate_PendingReview(t *testing.T) {
	ClearMockStore()
	tmpDir := setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}

	namespace := HashUserNamespace("brice")
	store.mu.Lock()
	delete(store.sessions, namespace+"/default")
	store.sessions[namespace+"/main"] = map[string]interface{}{
		"user":        "brice",
		"profileName": "tiny-threshold",
		"phase":       "Running",
	}
	store.profiles["tiny-threshold"] = map[string]interface{}{"autoApproveMaxSizeBytes": int64(5)}
	store.mu.Unlock()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=report.txt", strings.NewReader("this is more than five bytes"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", w.Code, w.Body.String())
	}
	id := transferCaseIDFrom(t, w.Body.Bytes())

	store.mu.RLock()
	tc := store.transferCases[namespace+"/"+id]
	store.mu.RUnlock()
	if tc["state"] != "ATTENTE VALIDATION" {
		t.Fatalf("expected state ATTENTE VALIDATION, got %v", tc["state"])
	}
	if tc["reviewReason"] != "size" {
		t.Fatalf("expected reviewReason size, got %v", tc["reviewReason"])
	}

	// Gated uploads must never reach the destination, and the quarantine
	// copy must be preserved (an operator will need it later).
	destPath := filepath.Join(tmpDir, "users", "brice", "report.txt")
	if _, err := os.Stat(destPath); !os.IsNotExist(err) {
		t.Fatalf("gated file must not be moved to its destination")
	}
	quarantineDir := filepath.Join(tmpDir, "users", "brice", quarantineDirName)
	remaining, _ := os.ReadDir(quarantineDir)
	if len(remaining) != 1 {
		t.Fatalf("expected the quarantine copy to be preserved pending review, found %d entries", len(remaining))
	}
}

func TestUploadFile_MockMode_PatternGate_PendingReview(t *testing.T) {
	ClearMockStore()
	setupMockModeTest(t)
	ScannerClient = &fakeScanner{verdict: scanner.Verdict{Clean: true}}

	namespace := HashUserNamespace("brice")
	store.mu.Lock()
	delete(store.sessions, namespace+"/default")
	store.sessions[namespace+"/main"] = map[string]interface{}{
		"user":        "brice",
		"profileName": "sensitive-patterns",
		"phase":       "Running",
	}
	store.profiles["sensitive-patterns"] = map[string]interface{}{"sensitiveFilePatterns": []string{"*.key"}}
	store.mu.Unlock()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/files/upload?path=secret.key", strings.NewReader("tiny"))
	c.Request.Header.Set("X-User-Id", "brice")

	UploadFile(c)

	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", w.Code, w.Body.String())
	}
	id := transferCaseIDFrom(t, w.Body.Bytes())

	store.mu.RLock()
	tc := store.transferCases[namespace+"/"+id]
	store.mu.RUnlock()
	if tc["state"] != "ATTENTE VALIDATION" {
		t.Fatalf("expected state ATTENTE VALIDATION, got %v", tc["state"])
	}
	if tc["reviewReason"] != "pattern" {
		t.Fatalf("expected reviewReason pattern, got %v", tc["reviewReason"])
	}
}

func TestGetTransferCases_MockMode_EmptyList(t *testing.T) {
	ClearMockStore()
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = oldClient })

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/transfer-cases", nil)
	c.Request.Header.Set("X-User-Id", "brice")

	GetTransferCases(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var parsed struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(parsed.Data) != 0 {
		t.Fatalf("expected an empty ledger, got %d entries", len(parsed.Data))
	}
}

func TestGetTransferCases_MockMode_PopulatedAndNamespaceIsolated(t *testing.T) {
	ClearMockStore()
	gin.SetMode(gin.TestMode)
	oldClient := DynamicClient
	DynamicClient = nil
	t.Cleanup(func() { DynamicClient = oldClient })

	aliceNamespace := HashUserNamespace("alice")
	bobNamespace := HashUserNamespace("bob")
	createTransferCaseMock(aliceNamespace, "case-1", "alice", "UPLOAD", "alice-file.txt", "alice-file.txt")
	createTransferCaseMock(bobNamespace, "case-2", "bob", "UPLOAD", "bob-file.txt", "bob-file.txt")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/transfer-cases", nil)
	c.Request.Header.Set("X-User-Id", "alice")

	GetTransferCases(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var parsed struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(parsed.Data) != 1 {
		t.Fatalf("expected exactly 1 entry for alice (namespace isolation), got %d", len(parsed.Data))
	}
	if parsed.Data[0]["fileName"] != "alice-file.txt" {
		t.Fatalf("expected alice's own file, got %v", parsed.Data[0]["fileName"])
	}
}
