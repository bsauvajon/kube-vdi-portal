package api

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
)

func TestSweepMockQuarantineOnce_RemovesExpiredKeepsRecent(t *testing.T) {
	tempDir := t.TempDir()
	oldNfsMountPath := NfsMountPath
	NfsMountPath = tempDir
	defer func() { NfsMountPath = oldNfsMountPath }()

	quarantineDir := filepath.Join(tempDir, "users", "alice", quarantineDirName)
	if err := os.MkdirAll(quarantineDir, 0o755); err != nil {
		t.Fatalf("failed to create quarantine dir: %v", err)
	}

	expiredPath := filepath.Join(quarantineDir, "expired.bin")
	freshPath := filepath.Join(quarantineDir, "fresh.bin")
	if err := os.WriteFile(expiredPath, []byte("stale"), 0o644); err != nil {
		t.Fatalf("failed to write expired file: %v", err)
	}
	if err := os.WriteFile(freshPath, []byte("recent"), 0o644); err != nil {
		t.Fatalf("failed to write fresh file: %v", err)
	}

	now := time.Now()
	expiredMtime := now.Add(-(quarantineFileRetention + time.Hour))
	if err := os.Chtimes(expiredPath, expiredMtime, expiredMtime); err != nil {
		t.Fatalf("failed to backdate expired file: %v", err)
	}

	SweepMockQuarantineOnce(now)

	if _, err := os.Stat(expiredPath); !os.IsNotExist(err) {
		t.Errorf("expected expired quarantine file to be removed, stat err = %v", err)
	}
	if _, err := os.Stat(freshPath); err != nil {
		t.Errorf("expected fresh quarantine file to survive the sweep, got err = %v", err)
	}
}

// A file held for operator review (Story 7.2) must outlive the retention
// window: destroying it would leave the inbox full of un-actionable cases.
func TestSweepMockQuarantineOnce_KeepsFilesAwaitingOperatorReview(t *testing.T) {
	tempDir := t.TempDir()
	oldNfsMountPath := NfsMountPath
	NfsMountPath = tempDir
	defer func() { NfsMountPath = oldNfsMountPath }()

	ClearMockStore()
	namespace := HashUserNamespace("alice")
	createTransferCaseMock(namespace, "pending-case", "alice", "UPLOAD", "big.iso", "docs/big.iso")
	patchTransferCasePendingReviewMock(namespace, "pending-case", 99, "size")
	createTransferCaseMock(namespace, "rejected-case", "alice", "UPLOAD", "bad.exe", "bad.exe")
	rejectTransferCaseMockWithError(namespace, "rejected-case", "refusé")

	quarantineDir := filepath.Join(tempDir, "users", "alice", quarantineDirName)
	if err := os.MkdirAll(quarantineDir, 0o755); err != nil {
		t.Fatalf("failed to create quarantine dir: %v", err)
	}

	now := time.Now()
	stale := now.Add(-(quarantineFileRetention + time.Hour))
	paths := map[string]string{}
	for _, name := range []string{"pending-case", "rejected-case", "orphan-file"} {
		p := filepath.Join(quarantineDir, name)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
		if err := os.Chtimes(p, stale, stale); err != nil {
			t.Fatalf("failed to backdate %s: %v", name, err)
		}
		paths[name] = p
	}

	SweepMockQuarantineOnce(now)

	if _, err := os.Stat(paths["pending-case"]); err != nil {
		t.Errorf("expected the file awaiting operator review to survive the sweep, got err = %v", err)
	}
	if _, err := os.Stat(paths["rejected-case"]); !os.IsNotExist(err) {
		t.Errorf("expected a decided case's file to be swept, stat err = %v", err)
	}
	if _, err := os.Stat(paths["orphan-file"]); !os.IsNotExist(err) {
		t.Errorf("expected a file with no case at all to be swept, stat err = %v", err)
	}
}

func TestBuildQuarantineSweepCommand_ExcludesPendingCases(t *testing.T) {
	cmd, err := buildQuarantineSweepCommand(1440, []string{"case-one", "case-two"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, want := range []string{"-mmin +1440", "! -name 'case-one'", "! -name 'case-two'", "-delete"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("expected the find command to contain %q, got %q", want, cmd)
		}
	}
	if strings.Index(cmd, "! -name 'case-one'") > strings.Index(cmd, "-delete") {
		t.Errorf("exclusions must precede -delete, got %q", cmd)
	}
}

func TestBuildQuarantineSweepCommand_NoExclusionsMatchesLegacyShape(t *testing.T) {
	cmd, err := buildQuarantineSweepCommand(1440, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if strings.Contains(cmd, "! -name") {
		t.Errorf("expected no exclusion clause without pending cases, got %q", cmd)
	}
	if !strings.Contains(cmd, "-mmin +1440 -delete") {
		t.Errorf("expected the plain mtime sweep, got %q", cmd)
	}
}

// Past the exclusion cap the sweep must refuse to run rather than delete the
// pending files that fell off the end of a truncated exclusion list.
func TestBuildQuarantineSweepCommand_RefusesBeyondTheExclusionCap(t *testing.T) {
	names := make([]string, maxQuarantineSweepExclusions+1)
	for i := range names {
		names[i] = fmt.Sprintf("case-%d", i)
	}

	cmd, err := buildQuarantineSweepCommand(1440, names)
	if err == nil {
		t.Fatalf("expected an error past the cap, got the command %q", cmd)
	}
	if cmd != "" {
		t.Errorf("expected no command at all past the cap, got %q", cmd)
	}

	// Exactly at the cap it still builds, excluding every one of them.
	cmd, err = buildQuarantineSweepCommand(1440, names[:maxQuarantineSweepExclusions])
	if err != nil {
		t.Fatalf("expected the command to build at exactly the cap, got %v", err)
	}
	if got := strings.Count(cmd, "! -name "); got != maxQuarantineSweepExclusions {
		t.Errorf("expected %d exclusions at the cap, got %d", maxQuarantineSweepExclusions, got)
	}
}

// The cap on the number of exclusions is enforced by buildQuarantineSweepCommand
// (see TestBuildQuarantineSweepCommand above), not here: pendingReviewCaseNames
// only filters by state and well-formed name.
func TestPendingReviewCaseNames_FiltersByStateAndName(t *testing.T) {
	objects := []runtime.Object{
		newUnstructuredTestTransferCase("vdi-alice", "pending-1", "ATTENTE VALIDATION"),
		newUnstructuredTestTransferCase("vdi-alice", "approved-1", "APPROUVÉ"),
		newUnstructuredTestTransferCase("vdi-alice", "Bad Name", "ATTENTE VALIDATION"),
	}
	client := newTransferCaseFakeClient(objects...)

	names, err := pendingReviewCaseNames(t.Context(), client, "vdi-alice")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(names) != 1 || names[0] != "pending-1" {
		t.Fatalf("expected only the well-formed pending case, got %v", names)
	}
}

func newTransferCaseFakeClient(objects ...runtime.Object) *fake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vditransfercases"}: "VdiTransferCaseList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func newUnstructuredTestTransferCase(namespace, name, state string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiTransferCase",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"status": map[string]interface{}{"state": state},
		},
	}
}

func TestSweepMockQuarantineOnce_NoOpWhenNfsMountPathUnset(t *testing.T) {
	oldNfsMountPath := NfsMountPath
	NfsMountPath = ""
	defer func() { NfsMountPath = oldNfsMountPath }()

	// Must not panic and must not touch the filesystem when unset.
	SweepMockQuarantineOnce(time.Now())
}

func TestQuarantineSweepInterval_DefaultWhenUnset(t *testing.T) {
	old := os.Getenv("QUARANTINE_SWEEP_INTERVAL")
	os.Unsetenv("QUARANTINE_SWEEP_INTERVAL")
	defer os.Setenv("QUARANTINE_SWEEP_INTERVAL", old)

	got := QuarantineSweepInterval()
	if got != defaultQuarantineSweepInterval {
		t.Errorf("expected default interval %v, got %v", defaultQuarantineSweepInterval, got)
	}
}

func TestQuarantineSweepInterval_UsesValidOverride(t *testing.T) {
	old := os.Getenv("QUARANTINE_SWEEP_INTERVAL")
	os.Setenv("QUARANTINE_SWEEP_INTERVAL", "45m")
	defer os.Setenv("QUARANTINE_SWEEP_INTERVAL", old)

	got := QuarantineSweepInterval()
	if got != 45*time.Minute {
		t.Errorf("expected overridden interval 45m, got %v", got)
	}
}

func TestQuarantineSweepInterval_FallsBackOnInvalidValue(t *testing.T) {
	old := os.Getenv("QUARANTINE_SWEEP_INTERVAL")
	os.Setenv("QUARANTINE_SWEEP_INTERVAL", "not-a-duration")
	defer os.Setenv("QUARANTINE_SWEEP_INTERVAL", old)

	got := QuarantineSweepInterval()
	if got != defaultQuarantineSweepInterval {
		t.Errorf("expected fallback to default interval on invalid value, got %v", got)
	}
}

func newSessionFakeClient(objects ...runtime.Object) *fake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "vdi.corp.internal", Version: "v1alpha1", Resource: "vdisessions"}: "VdiSessionList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func newUnstructuredTestSession(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSession",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
		},
	}
}

func TestListUserNamespaces_DedupesAcrossSessions(t *testing.T) {
	client := newSessionFakeClient(
		newUnstructuredTestSession("vdi-alice", "session-1"),
		newUnstructuredTestSession("vdi-alice", "session-2"),
		newUnstructuredTestSession("vdi-bob", "session-1"),
	)

	namespaces, err := listUserNamespaces(t.Context(), client)
	if err != nil {
		t.Fatalf("listUserNamespaces returned error: %v", err)
	}
	if len(namespaces) != 2 {
		t.Fatalf("expected 2 distinct namespaces, got %d: %v", len(namespaces), namespaces)
	}

	seen := map[string]bool{}
	for _, ns := range namespaces {
		seen[ns] = true
	}
	if !seen["vdi-alice"] || !seen["vdi-bob"] {
		t.Errorf("expected vdi-alice and vdi-bob, got %v", namespaces)
	}
}

func TestBuildQuarantineSweeperPod_RunsAsRootWithHomeMount(t *testing.T) {
	pod := buildQuarantineSweeperPod("vdi-alice")

	if pod.Name != quarantineSweeperPodName {
		t.Errorf("expected pod name %q, got %q", quarantineSweeperPodName, pod.Name)
	}
	if pod.Namespace != "vdi-alice" {
		t.Errorf("expected namespace vdi-alice, got %q", pod.Namespace)
	}
	sc := pod.Spec.SecurityContext
	if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 0 || sc.RunAsGroup == nil || *sc.RunAsGroup != 0 {
		t.Errorf("expected pod to run as root (uid/gid 0), got %+v", sc)
	}
	if len(pod.Spec.Containers) != 1 {
		t.Fatalf("expected exactly one container, got %d", len(pod.Spec.Containers))
	}
	container := pod.Spec.Containers[0]
	if container.Image != fileExplorerImage {
		t.Errorf("expected image %q, got %q", fileExplorerImage, container.Image)
	}
	if len(container.VolumeMounts) != 1 || container.VolumeMounts[0].MountPath != "/home/user" {
		t.Errorf("expected a single /home/user volume mount, got %+v", container.VolumeMounts)
	}
	if len(pod.Spec.Volumes) != 1 || pod.Spec.Volumes[0].PersistentVolumeClaim == nil ||
		pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName != userHomeClaimName {
		t.Errorf("expected the user-home PVC to be mounted, got %+v", pod.Spec.Volumes)
	}
	if pod.Spec.RestartPolicy != corev1.RestartPolicyNever {
		t.Errorf("expected RestartPolicyNever, got %v", pod.Spec.RestartPolicy)
	}
}
