package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/scanner"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/gvr"
)

var podGVR = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}

const (
	fileExplorerPodName   = "file-explorer"
	fileExplorerContainer = "explorer"
	fileExplorerImage     = "busybox:1.36"
	// userHomeClaimName is the fixed per-namespace PVC name provisioned by
	// EnsureNamespace (see internal/api/k8s.go's ensureUserHomeVolume) for
	// every user namespace, backed by a JuiceFS PV scoped via mountOptions
	// (subdir=users/<userId>) — isolation happens at mount time, not here.
	userHomeClaimName        = "user-home"
	fileExplorerPodTimeout   = 15 * time.Second
	fileExplorerPollInterval = 250 * time.Millisecond

	// quarantineDirName is the per-user staging directory (inside the same
	// already-isolated user-home mount) that upload/download bytes pass
	// through while awaiting a ClamAV verdict (AD-2: mount-time isolation
	// only, never a shared/global quarantine location).
	quarantineDirName = ".quarantine"
	// fileTransferTimeout is longer than fileExplorerPodTimeout since it
	// must cover the pod-ensure preamble plus the actual copy/scan/move
	// exec calls for a potentially large file.
	fileTransferTimeout = 5 * time.Minute

	// DefaultAutoApproveMaxSizeBytes is the fallback auto-approve threshold
	// (50 MiB) used when the caller has no VdiSession yet, or their
	// VdiProfile does not set spec.autoApproveMaxSizeBytes (see Story 5.4).
	DefaultAutoApproveMaxSizeBytes int64 = 50 * 1024 * 1024
)

// ScannerClient is the shared ClamAV client used to scan quarantined
// uploads/downloads. Nil in mock/local dev without a reachable clamd,
// mirroring the TokenVerifier == nil optional-wiring convention. Set from
// cmd/server/main.go via scanner.NewTCPClientFromEnv().
var ScannerClient scanner.Client

// FileEntry describes one entry returned by the file explorer listing endpoint.
type FileEntry struct {
	Name       string `json:"name"`
	IsDir      bool   `json:"isDir"`
	SizeBytes  int64  `json:"sizeBytes"`
	ModifiedAt string `json:"modifiedAt"`
}

// validateFileSubPath rejects any relative path that could escape the
// caller's own home directory once joined onto the mounted root.
func validateFileSubPath(p string) error {
	if p == "" {
		return nil
	}
	if strings.Contains(p, "\\") || strings.HasPrefix(p, "/") {
		return fmt.Errorf("invalid path")
	}
	cleaned := filepath.Clean(p)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("invalid path")
	}
	return nil
}

// parseFileListing parses NUL-separated records in the form
// `<type>\t<size>\t<mtime>\t<path>\0` into FileEntry values. The path is last
// and records are NUL-delimited so valid filenames containing tabs/newlines do
// not corrupt the listing.
func parseFileListing(raw string) ([]FileEntry, error) {
	entries := []FileEntry{}
	for _, record := range strings.Split(raw, "\x00") {
		if record == "" {
			continue
		}
		fields := strings.SplitN(record, "\t", 4)
		if len(fields) != 4 {
			return nil, fmt.Errorf("unexpected listing record format: %q", record)
		}
		fileType, sizeStr, epochStr, fullPath := fields[0], fields[1], fields[2], fields[3]

		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid size in listing record %q: %w", record, err)
		}
		epoch, err := strconv.ParseInt(epochStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid mtime in listing record %q: %w", record, err)
		}

		entries = append(entries, FileEntry{
			Name:       filepath.Base(fullPath),
			IsDir:      strings.Contains(fileType, "directory"),
			SizeBytes:  size,
			ModifiedAt: time.Unix(epoch, 0).UTC().Format(time.RFC3339),
		})
	}
	return entries, nil
}

// buildFileExplorerPod builds the ephemeral, per-user Pod definition used to
// list files under real POSIX enforcement. It runs as the impersonated
// user's UID/GID so that directory listings inside it are subject to
// whatever permissions that user actually has on the shared NFS home volume.
func buildFileExplorerPod(namespace, userId string, uid, gid int64) *corev1.Pod {
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      fileExplorerPodName,
			Namespace: namespace,
			Labels: map[string]string{
				"app":                    "vdi-file-explorer",
				"vdi.corp.internal/user": userId,
			},
		},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsUser:  &uid,
				RunAsGroup: &gid,
			},
			Containers: []corev1.Container{
				{
					Name:    fileExplorerContainer,
					Image:   fileExplorerImage,
					Command: []string{"sleep", "3600"},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "home",
							MountPath: "/home/user",
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "home",
					VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
							ClaimName: userHomeClaimName,
						},
					},
				},
			},
		},
	}
}

func toUnstructuredPod(pod *corev1.Pod) (*unstructured.Unstructured, error) {
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(pod)
	if err != nil {
		return nil, err
	}
	return &unstructured.Unstructured{Object: obj}, nil
}

func fileExplorerPodCompatible(pod *corev1.Pod, userId string, uid, gid int64) bool {
	if pod.DeletionTimestamp != nil {
		return false
	}
	if pod.Status.Phase != corev1.PodPending && pod.Status.Phase != corev1.PodRunning {
		return false
	}
	if pod.Labels["vdi.corp.internal/user"] != userId {
		return false
	}
	if pod.Spec.SecurityContext == nil ||
		pod.Spec.SecurityContext.RunAsUser == nil ||
		pod.Spec.SecurityContext.RunAsGroup == nil ||
		*pod.Spec.SecurityContext.RunAsUser != uid ||
		*pod.Spec.SecurityContext.RunAsGroup != gid {
		return false
	}
	if len(pod.Spec.Containers) != 1 ||
		pod.Spec.Containers[0].Name != fileExplorerContainer ||
		pod.Spec.Containers[0].Image != fileExplorerImage {
		return false
	}
	if len(pod.Spec.Volumes) != 1 ||
		pod.Spec.Volumes[0].PersistentVolumeClaim == nil ||
		pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName != userHomeClaimName {
		return false
	}
	return true
}

func waitForPodDeleted(ctx context.Context, client dynamic.Interface, namespace, podName string, pollInterval time.Duration) error {
	for {
		_, err := client.Resource(podGVR).Namespace(namespace).Get(ctx, podName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to wait for old file explorer pod deletion: %w", err)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for old pod %s/%s to be deleted: %w", namespace, podName, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

// ensureFileExplorerPod creates the per-user file explorer Pod if it does not
// already exist. Compatible pending/running Pods are reused; terminal, stale,
// or wrong-identity Pods are deleted and recreated.
func ensureFileExplorerPod(ctx context.Context, client dynamic.Interface, namespace, userId string, uid, gid int64) error {
	obj, err := client.Resource(podGVR).Namespace(namespace).Get(ctx, fileExplorerPodName, metav1.GetOptions{})
	if err == nil {
		var pod corev1.Pod
		if convErr := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &pod); convErr != nil {
			return fmt.Errorf("failed to decode existing file explorer pod: %w", convErr)
		}
		if fileExplorerPodCompatible(&pod, userId, uid, gid) {
			return nil
		}
		grace := int64(0)
		if err := client.Resource(podGVR).Namespace(namespace).Delete(ctx, fileExplorerPodName, metav1.DeleteOptions{GracePeriodSeconds: &grace}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to delete stale file explorer pod: %w", err)
		}
		if err := waitForPodDeleted(ctx, client, namespace, fileExplorerPodName, fileExplorerPollInterval); err != nil {
			return err
		}
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to check for existing file explorer pod: %w", err)
	}

	u, err := toUnstructuredPod(buildFileExplorerPod(namespace, userId, uid, gid))
	if err != nil {
		return fmt.Errorf("failed to build file explorer pod: %w", err)
	}

	_, err = client.Resource(podGVR).Namespace(namespace).Create(ctx, u, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("failed to create file explorer pod: %w", err)
	}
	return nil
}

// waitForPodRunning polls the given pod until it reaches the Running phase
// or ctx is done.
func waitForPodRunning(ctx context.Context, client dynamic.Interface, namespace, podName string, pollInterval time.Duration) error {
	for {
		obj, err := client.Resource(podGVR).Namespace(namespace).Get(ctx, podName, metav1.GetOptions{})
		if err == nil {
			var pod corev1.Pod
			if convErr := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &pod); convErr == nil {
				if pod.Status.Phase == corev1.PodRunning {
					return nil
				}
				if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
					return fmt.Errorf("pod terminated in phase %s", pod.Status.Phase)
				}
			}
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for pod %s/%s to be running: %w", namespace, podName, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

// listFilesFromDisk lists files directly from the backend's own filesystem.
// Only safe in mock mode, where there is no real cluster and thus no
// per-user POSIX boundary to violate by reading as the backend's own UID.
func listFilesFromDisk(userId, subPath string) ([]FileEntry, error) {
	root := filepath.Join(NfsMountPath, "users", userId, subPath)
	dirEntries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}

	entries := []FileEntry{}
	for _, de := range dirEntries {
		info, err := de.Info()
		if err != nil {
			return nil, err
		}
		entries = append(entries, FileEntry{
			Name:       de.Name(),
			IsDir:      de.IsDir(),
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	return entries, nil
}

// ResolveUserID returns the canonical acting user for the request: the
// OIDC-verified subject set by OIDCAuthMiddleware ("userId" context key)
// first, falling back to the X-User-Id header (local/mock mode only), and
// finally to the "brice" dev default. Every handler that derives a user's
// namespace (via HashUserNamespace) must go through this helper so the same
// human always lands in the same vdi-<hash> namespace regardless of which
// endpoint they hit.
func ResolveUserID(c *gin.Context) string {
	userId := c.GetString("userId")
	if userId == "" && (TokenVerifier == nil || TokenVerifier.LocalMode) {
		userId = c.GetHeader("X-User-Id")
	}
	if userId == "" {
		userId = "brice"
	}
	return userId
}

// ResolveUsername returns the human-readable, filesystem-safe name for the
// request's acting user: the "username" context key set by OIDCAuthMiddleware
// (derived from claims.Username(), see jwt_verifier.go) first, falling back
// to a sanitized ResolveUserID when the middleware didn't populate it (e.g.
// tests exercising a handler directly). Unlike ResolveUserID, this value must
// never be used for HashUserNamespace - it is only for filesystem paths
// (NFS home mount, home directory) where userId's raw, provider-specific sub
// claim would be unsafe or unreadable.
func ResolveUsername(c *gin.Context) string {
	if username := c.GetString("username"); username != "" {
		return username
	}
	if username, ok := security.SanitizeUsername(ResolveUserID(c)); ok {
		return username
	}
	return "user"
}

// ListFiles handles GET /api/v1/files?path=<subPath>. In live mode it spins
// up (or reuses) an ephemeral Pod impersonating the caller's POSIX UID/GID
// and lists the directory via pod-exec, so the listing is subject to the
// user's real filesystem permissions rather than the backend's own. In mock
// mode (no cluster) it falls back to a direct filesystem read.
func ListFiles(c *gin.Context) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_USER", "message": "Utilisateur invalide."}})
		return
	}

	subPath := c.Query("path")
	if err := validateFileSubPath(subPath); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_PATH", "message": "Chemin invalide."}})
		return
	}

	if DynamicClient == nil {
		entries, err := listFilesFromDisk(userId, subPath)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "LIST_FAILED", "message": "Impossible de lister les fichiers."}})
			return
		}
		c.JSON(http.StatusOK, entries)
		return
	}

	namespace := HashUserNamespace(userId)
	uid, gid, ok := security.RequiredUserPosixIDs(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "MISSING_POSIX_IDENTITY", "message": "Identité POSIX absente du jeton OIDC."}})
		return
	}
	if uid < 1000 || gid < 1000 {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "INVALID_POSIX_IDENTITY", "message": "Les UID/GID inférieurs à 1000 ne sont pas autorisés."}})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), fileExplorerPodTimeout)
	defer cancel()

	if err := EnsureNamespace(ctx, namespace, userId); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "NAMESPACE_FAILED", "message": "Impossible de préparer l'espace utilisateur."}})
		return
	}

	if err := ensureFileExplorerPod(ctx, DynamicClient, namespace, userId, uid, gid); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "POD_UNAVAILABLE", "message": "Le pod d'exploration de fichiers n'a pas pu démarrer."}})
		return
	}

	if err := waitForPodRunning(ctx, DynamicClient, namespace, fileExplorerPodName, fileExplorerPollInterval); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "POD_NOT_READY", "message": "Le pod d'exploration de fichiers n'est pas prêt."}})
		return
	}

	targetPath := filepath.Join("/home/user", subPath)
	output, err := ExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{
		"find", targetPath, "-mindepth", "1", "-maxdepth", "1",
		"-exec", "sh", "-c", `for path do file_type=$(stat -c %F -- "$path") || continue; size=$(stat -c %s -- "$path") || continue; mtime=$(stat -c %Y -- "$path") || continue; printf "%s\t%s\t%s\t%s\000" "$file_type" "$size" "$mtime" "$path"; done`, "sh", "{}", "+",
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "EXEC_FAILED", "message": "Impossible de lister les fichiers."}})
		return
	}

	entries, err := parseFileListing(output)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "PARSE_FAILED", "message": "Impossible d'analyser le contenu du répertoire."}})
		return
	}

	c.JSON(http.StatusOK, entries)
}

// scanReader runs r through ScannerClient, or reports a clean verdict
// unscanned if no scanner is configured (mock/local-mode bypass, same
// posture as TokenVerifier == nil).
func scanReader(ctx context.Context, r io.Reader) (scanner.Verdict, error) {
	if ScannerClient == nil {
		return scanner.Verdict{Clean: true}, nil
	}
	return ScannerClient.Scan(ctx, r)
}

// scanPodFile reads back the given path inside the file explorer pod (via a
// second, concurrent ExecInPodStdin call) and scans it, without buffering
// the file's contents in backend memory.
func scanPodFile(ctx context.Context, namespace, podPath string) (scanner.Verdict, error) {
	pr, pw := io.Pipe()
	execErrCh := make(chan error, 1)
	go func() {
		err := ExecInPodStdin(ctx, namespace, fileExplorerPodName, fileExplorerContainer,
			[]string{"cat", podPath}, nil, pw)
		execErrCh <- err
		pw.CloseWithError(err)
	}()

	verdict, scanErr := scanReader(ctx, pr)
	_ = pr.Close()
	execErr := <-execErrCh
	if scanErr != nil {
		return scanner.Verdict{}, scanErr
	}
	if execErr != nil {
		return scanner.Verdict{}, execErr
	}
	return verdict, nil
}

// removePodFile best-effort deletes a file inside the file explorer pod.
// Errors are not surfaced to the caller: quarantine cleanup failing is a
// hygiene concern, not something that should mask the scan verdict already
// being returned to the HTTP caller.
func removePodFile(namespace, podPath string) {
	// Use background context with a separate timeout so cleanup is not aborted
	// if the main request context is cancelled (e.g. timeout or client disconnect).
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := ExecInPod(cleanupCtx, namespace, fileExplorerPodName, fileExplorerContainer, []string{"rm", "-f", podPath}); err != nil {
		slog.Error("failed to remove quarantine file", "path", podPath, "error", err)
	}
}

// resolveTransferPolicy reads the operator-configured (GPO-style) transfer
// policy from the caller's VdiProfile: found via their first active/running VdiSession in
// the namespace. Returns an error if Listing sessions or Getting the profile fails,
// or if no session is active.
func resolveTransferPolicy(ctx context.Context, namespace string) (int64, []string, error) {
	sessions, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, nil, fmt.Errorf("failed to list sessions: %w", err)
	}
	var activeSession *unstructured.Unstructured
	for _, item := range sessions.Items {
		// NOTE: status.phase is never actually set on VdiSession (the
		// authoritative field is status.status) - this "prefer a
		// running/starting session" selector is therefore always a no-op and
		// this loop always falls through to sessions.Items[0] below.
		// Pre-existing behavior, left as-is (out of Story 7.5's scope).
		phase, _, _ := unstructured.NestedString(item.Object, "status", "phase")
		if phase == "Running" || phase == "Starting" {
			activeSession = &item
			break
		}
	}
	if activeSession == nil && len(sessions.Items) > 0 {
		activeSession = &sessions.Items[0]
	}
	if activeSession == nil {
		return 0, nil, fmt.Errorf("no active VDI session found in namespace")
	}

	profileName, _, _ := unstructured.NestedString(activeSession.Object, "spec", "profileName")
	policy, _, err := ResolveEffectivePolicy(ctx, profileName)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to resolve policy for profile %s: %w", profileName, err)
	}
	return policy.AutoApproveMaxSizeBytes, policy.SensitiveFilePatterns, nil
}

// reviewReasonFor returns why a clean file should be held for manual review
// ("size" or "pattern"), or "" if it can be auto-approved.
func reviewReasonFor(fileName string, sizeBytes, maxSizeBytes int64, patterns []string) string {
	if sizeBytes > maxSizeBytes {
		return "size"
	}
	for _, p := range patterns {
		if ok, err := path.Match(p, fileName); err == nil && ok {
			return "pattern"
		}
	}
	return ""
}

// createTransferCase creates a VdiTransferCase audit record in state ANALYSE
// EN COURS for an in-flight upload/download (Story 5.4). name is shared with
// the quarantine file's UUID so the two are trivially correlated.
func createTransferCase(ctx context.Context, namespace, name, userId, direction, fileName, subPath string) error {
	tc := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiTransferCase",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"user":      userId,
				"direction": direction,
				"fileName":  fileName,
				"subPath":   subPath,
			},
		},
	}
	created, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Create(ctx, tc, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedField(created.Object, "ANALYSE EN COURS", "status", "state")
	_ = unstructured.SetNestedField(created.Object, time.Now().UTC().Format(time.RFC3339), "status", "startedAt")
	_, err = DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, created, metav1.UpdateOptions{})
	return err
}

// transferCaseDetails reads spec.fileName and status.sizeBytes off an existing VdiTransferCase.
func transferCaseDetails(ctx context.Context, namespace, name string) (string, int64, error) {
	tc, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", 0, err
	}
	fileName, _, _ := unstructured.NestedString(tc.Object, "spec", "fileName")
	if fileName == "" {
		return "", 0, fmt.Errorf("transfer case %s has no fileName", name)
	}
	sizeBytes, _, _ := unstructured.NestedInt64(tc.Object, "status", "sizeBytes")
	return fileName, sizeBytes, nil
}

// rejectTransferCase patches a VdiTransferCase to REJETÉ following a malware verdict.
func rejectTransferCase(ctx context.Context, namespace, name string, verdict scanner.Verdict) error {
	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedField(current.Object, "REJETÉ", "status", "state")
	_ = unstructured.SetNestedField(current.Object, verdict.Signature, "status", "scanSignature")
	_ = unstructured.SetNestedField(current.Object,
		"Une menace a été détectée par l'analyse antivirus. Contactez le support (helpdesk@corp.internal) en indiquant la signature ci-dessus.",
		"status", "message")
	_ = unstructured.SetNestedField(current.Object, time.Now().UTC().Format(time.RFC3339), "status", "completedAt")
	_, err = DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, current, metav1.UpdateOptions{})
	return err
}

// rejectTransferCaseWithError patches a VdiTransferCase to REJETÉ with a specific error message.
func rejectTransferCaseWithError(ctx context.Context, namespace, name, message string) error {
	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedField(current.Object, "REJETÉ", "status", "state")
	_ = unstructured.SetNestedField(current.Object, message, "status", "message")
	_ = unstructured.SetNestedField(current.Object, time.Now().UTC().Format(time.RFC3339), "status", "completedAt")
	_, err = DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, current, metav1.UpdateOptions{})
	return err
}

// patchTransferCasePendingReview patches a VdiTransferCase to ATTENTE VALIDATION
// for a clean file that exceeds the size threshold or matches a sensitive pattern.
func patchTransferCasePendingReview(ctx context.Context, namespace, name string, sizeBytes int64, reviewReason string) error {
	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedField(current.Object, "ATTENTE VALIDATION", "status", "state")
	_ = unstructured.SetNestedField(current.Object, sizeBytes, "status", "sizeBytes")
	_ = unstructured.SetNestedField(current.Object, reviewReason, "status", "reviewReason")
	_, err = DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, current, metav1.UpdateOptions{})
	return err
}

// patchTransferCaseApproved patches a VdiTransferCase to APPROUVÉ once the
// file has actually landed at (upload) or streamed from (download) its
// destination - never before, so the ledger never claims success prematurely.
func patchTransferCaseApproved(ctx context.Context, namespace, name string, sizeBytes int64) error {
	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedField(current.Object, "APPROUVÉ", "status", "state")
	_ = unstructured.SetNestedField(current.Object, sizeBytes, "status", "sizeBytes")
	_ = unstructured.SetNestedField(current.Object, time.Now().UTC().Format(time.RFC3339), "status", "completedAt")
	_, err = DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, current, metav1.UpdateOptions{})
	return err
}

// fileTransferPreamble runs the shared validation/pod-ensure sequence used
// by both UploadFile and RequestDownloadToken. On success it returns the namespace
// and a context scoped to fileTransferTimeout; on failure it has already
// written the JSON error response.
func fileTransferPreamble(c *gin.Context) (namespace string, ctx context.Context, cancel context.CancelFunc, ok bool) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_USER", "message": "Utilisateur invalide."}})
		return "", nil, nil, false
	}

	namespace = HashUserNamespace(userId)
	uid, gid, idOk := security.RequiredUserPosixIDs(c)
	if !idOk {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "MISSING_POSIX_IDENTITY", "message": "Identité POSIX absente du jeton OIDC."}})
		return "", nil, nil, false
	}
	if uid < 1000 || gid < 1000 {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "INVALID_POSIX_IDENTITY", "message": "Les UID/GID inférieurs à 1000 ne sont pas autorisés."}})
		return "", nil, nil, false
	}

	ctx, cancel = context.WithTimeout(c.Request.Context(), fileTransferTimeout)

	if err := EnsureNamespace(ctx, namespace, userId); err != nil {
		cancel()
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "NAMESPACE_FAILED", "message": "Impossible de préparer l'espace utilisateur."}})
		return "", nil, nil, false
	}
	if err := ensureFileExplorerPod(ctx, DynamicClient, namespace, userId, uid, gid); err != nil {
		cancel()
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "POD_UNAVAILABLE", "message": "Le pod d'exploration de fichiers n'a pas pu démarrer."}})
		return "", nil, nil, false
	}
	if err := waitForPodRunning(ctx, DynamicClient, namespace, fileExplorerPodName, fileExplorerPollInterval); err != nil {
		cancel()
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "POD_NOT_READY", "message": "Le pod d'exploration de fichiers n'est pas prêt."}})
		return "", nil, nil, false
	}

	return namespace, ctx, cancel, true
}

// UploadFile handles POST /api/v1/files/upload?path=<subPath>. The request
// body is streamed straight into a per-user quarantine directory, scanned by
// ClamAV, and only moved to its requested destination on a clean verdict.
func UploadFile(c *gin.Context) {
	subPath := c.Query("path")
	if subPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_PATH", "message": "Chemin invalide."}})
		return
	}
	if err := validateFileSubPath(subPath); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_PATH", "message": "Chemin invalide."}})
		return
	}

	quarantineName := uuid.NewString()

	if DynamicClient == nil {
		uploadFileMock(c, ResolveUserID(c), subPath, quarantineName)
		return
	}

	namespace, ctx, cancel, ok := fileTransferPreamble(c)
	if !ok {
		return
	}
	defer cancel()

	userId := ResolveUserID(c)
	quarantineDir := path.Join("/home/user", quarantineDirName)
	quarantinePath := path.Join(quarantineDir, quarantineName)
	destinationPath := path.Join("/home/user", subPath)
	fileName := path.Base(destinationPath)

	if err := ExecInPodStdin(ctx, namespace, fileExplorerPodName, fileExplorerContainer,
		[]string{"sh", "-c", `mkdir -p "$1" && cat > "$2"`, "sh", quarantineDir, quarantinePath},
		c.Request.Body, io.Discard); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "UPLOAD_FAILED", "message": "Échec du transfert vers la zone de quarantaine."}})
		return
	}

	if err := createTransferCase(ctx, namespace, quarantineName, userId, "UPLOAD", fileName, subPath); err != nil {
		removePodFile(namespace, quarantinePath)
		slog.Error("failed to create transfer case", "user", userId, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TRANSFER_CASE_FAILED", "message": "Impossible d'enregistrer le transfert."}})
		return
	}

	verdict, err := scanPodFile(ctx, namespace, quarantinePath)
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, quarantineName, "Le service d'analyse antivirus est momentanément indisponible."); rejectErr != nil {
			slog.Error("failed to patch failed-scan transfer case", "name", quarantineName, "error", rejectErr)
		}
		slog.Error("clamd scan failed", "user", userId, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "SCANNER_UNAVAILABLE", "message": "Le service d'analyse antivirus est momentanément indisponible."}})
		return
	}
	if !verdict.Clean {
		removePodFile(namespace, quarantinePath)
		if err := rejectTransferCase(ctx, namespace, quarantineName, verdict); err != nil {
			slog.Error("failed to patch rejected transfer case", "name", quarantineName, "error", err)
		}
		slog.Warn("malware detected on upload", "user", userId, "signature", verdict.Signature)
		auditTransfer(userId, namespace, transferActionUpload, quarantineName, fileName, 0, transferResultRejected, "", "malware:"+verdict.Signature)
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": gin.H{"code": "MALWARE_DETECTED", "message": "Fichier bloqué : une menace a été détectée par l'analyse antivirus."}})
		return
	}

	sizeOutput, err := ExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{"stat", "-c", "%s", "--", quarantinePath})
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, quarantineName, "Impossible de déterminer la taille du fichier."); rejectErr != nil {
			slog.Error("failed to patch failed-size transfer case", "name", quarantineName, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "SIZE_FAILED", "message": "Impossible de déterminer la taille du fichier."}})
		return
	}
	size, err := strconv.ParseInt(strings.TrimSpace(sizeOutput), 10, 64)
	if err != nil || size < 0 {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, quarantineName, "Taille de fichier invalide."); rejectErr != nil {
			slog.Error("failed to patch failed-size transfer case", "name", quarantineName, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "SIZE_FAILED", "message": "Taille de fichier invalide."}})
		return
	}

	maxSizeBytes, patterns, err := resolveTransferPolicy(ctx, namespace)
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, quarantineName, "Impossible de résoudre la politique de transfert."); rejectErr != nil {
			slog.Error("failed to patch failed-policy transfer case", "name", quarantineName, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "POLICY_FAILED", "message": "Impossible de résoudre la politique de transfert."}})
		return
	}
	if reviewReason := reviewReasonFor(fileName, size, maxSizeBytes, patterns); reviewReason != "" {
		if err := patchTransferCasePendingReview(ctx, namespace, quarantineName, size, reviewReason); err != nil {
			slog.Error("failed to patch pending-review transfer case", "name", quarantineName, "error", err)
		}
		auditTransfer(userId, namespace, transferActionUpload, quarantineName, fileName, size, transferResultPending, "", reviewReason)
		c.JSON(http.StatusAccepted, gin.H{"data": gin.H{
			"name": fileName, "sizeBytes": size, "status": "ATTENTE VALIDATION",
			"reviewReason": reviewReason, "transferCaseId": quarantineName,
		}})
		return
	}

	if _, err := ExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{
		"sh", "-c", `mkdir -p "$(dirname "$2")" && mv -- "$1" "$2"`, "sh", quarantinePath, destinationPath,
	}); err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, quarantineName, "Échec du transfert vers sa destination finale."); rejectErr != nil {
			slog.Error("failed to patch failed-move transfer case", "name", quarantineName, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "MOVE_FAILED", "message": "Impossible de déplacer le fichier vers sa destination."}})
		return
	}

	if err := patchTransferCaseApproved(ctx, namespace, quarantineName, size); err != nil {
		slog.Error("failed to patch approved transfer case", "name", quarantineName, "error", err)
	}
	auditTransfer(userId, namespace, transferActionUpload, quarantineName, fileName, size, transferResultApproved, "", "")
	c.JSON(http.StatusCreated, gin.H{"data": gin.H{
		"name": fileName, "sizeBytes": size, "status": "APPROUVÉ", "transferCaseId": quarantineName,
	}})
}

// downloadIDPattern restricts transfer-case IDs supplied by the client (used
// directly as the quarantine file name on disk/pod) to a safe charset, since
// an attacker-controlled id would otherwise be a path-traversal vector.
var downloadIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,128}$`)

// mintDownloadToken generates a short-lived, single-use download token bound
// to the given transfer case id, reusing the same visual-token store as the
// VNC console flow (RegisterVisualToken / ValidateAndConsumeVisualToken).
func mintDownloadToken(userId, id string) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	TokenVerifier.RegisterVisualToken(token, userId, id, 2*time.Minute)
	return token, nil
}

// RequestDownloadToken handles POST /api/v1/transfers/:id/download-token?path=<subPath>.
// It runs the same copy-to-quarantine/scan/policy pipeline that used to back
// GET /api/v1/files/download, but on a clean verdict it mints a single-use
// download token instead of streaming immediately: the file bytes are only
// ever sent to the browser by StreamTransferDownload, so the frontend never
// buffers the whole file into a JS Blob to get it there.
func RequestDownloadToken(c *gin.Context) {
	id := c.Param("id")
	if !downloadIDPattern.MatchString(id) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_ID", "message": "Identifiant de transfert invalide."}})
		return
	}
	subPath := c.Query("path")
	if subPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_PATH", "message": "Chemin invalide."}})
		return
	}
	if err := validateFileSubPath(subPath); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_PATH", "message": "Chemin invalide."}})
		return
	}

	if DynamicClient == nil {
		requestDownloadTokenMock(c, ResolveUserID(c), subPath, id)
		return
	}

	namespace, ctx, cancel, ok := fileTransferPreamble(c)
	if !ok {
		return
	}
	defer cancel()

	userId := ResolveUserID(c)
	quarantineDir := path.Join("/home/user", quarantineDirName)
	quarantinePath := path.Join(quarantineDir, id)
	sourcePath := path.Join("/home/user", subPath)
	fileName := path.Base(subPath)

	if _, err := ExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{"test", "-f", sourcePath}); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "FILE_NOT_FOUND", "message": "Fichier introuvable."}})
		return
	}
	if _, err := ExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{
		"sh", "-c", `mkdir -p "$1" && cp -- "$2" "$3"`, "sh", quarantineDir, sourcePath, quarantinePath,
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DOWNLOAD_FAILED", "message": "Échec de la préparation du fichier pour le téléchargement."}})
		return
	}

	if err := createTransferCase(ctx, namespace, id, userId, "DOWNLOAD", fileName, subPath); err != nil {
		if apierrors.IsAlreadyExists(err) {
			existing, getErr := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, id, metav1.GetOptions{})
			if getErr == nil {
				state, _, _ := unstructured.NestedString(existing.Object, "status", "state")
				if state == "APPROUVÉ" {
					sizeBytes, _, _ := unstructured.NestedInt64(existing.Object, "status", "sizeBytes")
					token, tokenErr := mintDownloadToken(userId, id)
					if tokenErr != nil {
						removePodFile(namespace, quarantinePath)
						c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TOKEN_GENERATION_FAILED", "message": "Impossible de générer le jeton de téléchargement."}})
						return
					}
					c.JSON(http.StatusOK, gin.H{"data": gin.H{"token": token, "fileName": fileName, "sizeBytes": sizeBytes}})
					return
				} else if state == "ATTENTE VALIDATION" {
					removePodFile(namespace, quarantinePath)
					sizeBytes, _, _ := unstructured.NestedInt64(existing.Object, "status", "sizeBytes")
					reviewReason, _, _ := unstructured.NestedString(existing.Object, "status", "reviewReason")
					c.JSON(http.StatusAccepted, gin.H{"data": gin.H{
						"name": fileName, "sizeBytes": sizeBytes, "status": "ATTENTE VALIDATION",
						"reviewReason": reviewReason, "transferCaseId": id,
					}})
					return
				} else if state == "REJETÉ" {
					removePodFile(namespace, quarantinePath)
					c.JSON(http.StatusUnprocessableEntity, gin.H{"error": gin.H{"code": "MALWARE_DETECTED", "message": "Fichier bloqué : une menace a été détectée par l'analyse antivirus."}})
					return
				}
			}
		}
		removePodFile(namespace, quarantinePath)
		slog.Error("failed to create transfer case", "user", userId, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TRANSFER_CASE_FAILED", "message": "Impossible d'enregistrer le transfert."}})
		return
	}

	verdict, err := scanPodFile(ctx, namespace, quarantinePath)
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, id, "Le service d'analyse antivirus est momentanément indisponible."); rejectErr != nil {
			slog.Error("failed to patch failed-scan transfer case", "name", id, "error", rejectErr)
		}
		slog.Error("clamd scan failed", "user", userId, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "SCANNER_UNAVAILABLE", "message": "Le service d'analyse antivirus est momentanément indisponible."}})
		return
	}
	if !verdict.Clean {
		removePodFile(namespace, quarantinePath)
		if err := rejectTransferCase(ctx, namespace, id, verdict); err != nil {
			slog.Error("failed to patch rejected transfer case", "name", id, "error", err)
		}
		slog.Warn("malware detected on download", "user", userId, "signature", verdict.Signature)
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": gin.H{"code": "MALWARE_DETECTED", "message": "Fichier bloqué : une menace a été détectée par l'analyse antivirus."}})
		return
	}

	sizeOutput, err := ExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{"stat", "-c", "%s", "--", quarantinePath})
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, id, "Impossible de déterminer la taille du fichier."); rejectErr != nil {
			slog.Error("failed to patch failed-size transfer case", "name", id, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "SIZE_FAILED", "message": "Impossible de déterminer la taille du fichier."}})
		return
	}
	size, err := strconv.ParseInt(strings.TrimSpace(sizeOutput), 10, 64)
	if err != nil || size < 0 {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, id, "Taille de fichier invalide."); rejectErr != nil {
			slog.Error("failed to patch failed-size transfer case", "name", id, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "SIZE_FAILED", "message": "Taille de fichier invalide."}})
		return
	}

	maxSizeBytes, patterns, err := resolveTransferPolicy(ctx, namespace)
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, id, "Impossible de résoudre la politique de transfert."); rejectErr != nil {
			slog.Error("failed to patch failed-policy transfer case", "name", id, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "POLICY_FAILED", "message": "Impossible de résoudre la politique de transfert."}})
		return
	}
	if reviewReason := reviewReasonFor(fileName, size, maxSizeBytes, patterns); reviewReason != "" {
		// Gated: leave the copy in quarantine for the operator (Epic 7) — do not removePodFile.
		if err := patchTransferCasePendingReview(ctx, namespace, id, size, reviewReason); err != nil {
			slog.Error("failed to patch pending-review transfer case", "name", id, "error", err)
		}
		c.JSON(http.StatusAccepted, gin.H{"data": gin.H{
			"name": fileName, "sizeBytes": size, "status": "ATTENTE VALIDATION",
			"reviewReason": reviewReason, "transferCaseId": id,
		}})
		return
	}

	token, err := mintDownloadToken(userId, id)
	if err != nil {
		removePodFile(namespace, quarantinePath)
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, id, "Impossible de générer le jeton de téléchargement."); rejectErr != nil {
			slog.Error("failed to patch failed-token transfer case", "name", id, "error", rejectErr)
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TOKEN_GENERATION_FAILED", "message": "Impossible de générer le jeton de téléchargement."}})
		return
	}
	// Note: the transfer case is left in ANALYSE EN COURS and the quarantine
	// copy is kept — the ledger only ever claims success once
	// StreamTransferDownload has actually streamed the bytes to the browser.
	c.JSON(http.StatusOK, gin.H{"data": gin.H{"token": token, "fileName": fileName, "sizeBytes": size}})
}

// StreamTransferDownload handles GET /api/v1/transfers/:id/download?token=<token>.
// The token is single-use and was minted by RequestDownloadToken for this
// same id, so this endpoint needs no Authorization header: a plain browser
// navigation (<a href> / window.location) can hit it directly and stream
// straight to disk instead of buffering the file into a JS Blob first.
func StreamTransferDownload(c *gin.Context) {
	id := c.Param("id")
	token := c.Query("token")
	userId, ok := TokenVerifier.ValidateAndConsumeVisualToken(token, id)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "INVALID_TOKEN", "message": "Jeton de téléchargement invalide ou expiré."}})
		return
	}

	if DynamicClient == nil {
		streamTransferDownloadMock(c, userId, id)
		return
	}

	namespace := HashUserNamespace(userId)
	ctx, cancel := context.WithTimeout(c.Request.Context(), fileTransferTimeout)
	defer cancel()

	fileName, size, err := transferCaseDetails(ctx, namespace, id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "TRANSFER_CASE_NOT_FOUND", "message": "Transfert introuvable."}})
		return
	}

	quarantinePath := path.Join("/home/user", quarantineDirName, id)

	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	c.Header("Content-Type", "application/octet-stream")
	if size > 0 {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
	}
	// SNDS §7 export trace: tee hash + volume counting in streaming mode
	// without buffering the whole file (D2). Result is success / partial /
	// error based on whether the exec failed and how many bytes were sent.
	h := sha256Hash()
	var volume int64
	cw := newCountingHashWriter(c.Writer, h, &volume)
	var streamErr error
	defer func() {
		result := "success"
		if streamErr != nil {
			if volume == 0 {
				result = "error"
			} else {
				result = "partial"
			}
		} else if size > 0 && volume > 0 && volume < size {
			result = "partial"
		}
		emitExport(c, userId, fmt.Sprintf("transfers/%s/download", id), volume, hashHex(h), result, "")
	}()
	if streamErr = ExecInPodStdin(ctx, namespace, fileExplorerPodName, fileExplorerContainer,
		[]string{"cat", quarantinePath}, nil, cw); streamErr != nil {
		slog.Error("failed to stream quarantined file to client", "error", streamErr)
		auditTransfer(userId, namespace, transferActionDownload, id, fileName, size, transferResultError, "", "stream_failed")
		if rejectErr := rejectTransferCaseWithError(ctx, namespace, id, "Échec du téléchargement en cours de streaming."); rejectErr != nil {
			slog.Error("failed to patch failed-stream transfer case", "name", id, "error", rejectErr)
		}
	} else {
		if err := patchTransferCaseApproved(ctx, namespace, id, size); err != nil {
			slog.Error("failed to patch approved transfer case", "name", id, "error", err)
		}
		auditTransfer(userId, namespace, transferActionDownload, id, fileName, size, transferResultStreamed, "", "")
	}
	removePodFile(namespace, quarantinePath)
}

// uploadFileMock is the mock-mode (no cluster) counterpart of UploadFile's
// live-mode path, writing directly under NfsMountPath as listFilesFromDisk
// does. Scanning is performed against a locally reachable clamd if
// ScannerClient is configured, else explicitly skipped.
func uploadFileMock(c *gin.Context, userId, subPath, quarantineName string) {
	quarantineDir := filepath.Join(NfsMountPath, "users", userId, quarantineDirName)
	if err := os.MkdirAll(quarantineDir, 0o750); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "UPLOAD_FAILED", "message": "Échec du transfert vers la zone de quarantaine."}})
		return
	}
	quarantinePath := filepath.Join(quarantineDir, quarantineName)

	f, err := os.OpenFile(quarantinePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "UPLOAD_FAILED", "message": "Échec du transfert vers la zone de quarantaine."}})
		return
	}
	if _, err := io.Copy(f, c.Request.Body); err != nil {
		_ = f.Close()
		os.Remove(quarantinePath)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "UPLOAD_FAILED", "message": "Échec du transfert vers la zone de quarantaine."}})
		return
	}
	if err := f.Close(); err != nil {
		os.Remove(quarantinePath)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "UPLOAD_FAILED", "message": "Échec du transfert vers la zone de quarantaine."}})
		return
	}

	namespace := HashUserNamespace(userId)
	fileName := filepath.Base(subPath)
	createTransferCaseMock(namespace, quarantineName, userId, "UPLOAD", fileName, subPath)

	verdict, err := scanLocalFile(c.Request.Context(), quarantinePath)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, quarantineName, "Le service d'analyse antivirus est momentanément indisponible.")
		slog.Error("clamd scan failed", "user", userId, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "SCANNER_UNAVAILABLE", "message": "Le service d'analyse antivirus est momentanément indisponible."}})
		return
	}
	if !verdict.Clean {
		os.Remove(quarantinePath)
		rejectTransferCaseMock(namespace, quarantineName, verdict)
		slog.Warn("malware detected on upload", "user", userId, "signature", verdict.Signature)
		auditTransfer(userId, namespace, transferActionUpload, quarantineName, fileName, 0, transferResultRejected, "", "malware:"+verdict.Signature)
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": gin.H{"code": "MALWARE_DETECTED", "message": "Fichier bloqué : une menace a été détectée par l'analyse antivirus."}})
		return
	}

	info, err := os.Stat(quarantinePath)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, quarantineName, "Impossible de déterminer la taille du fichier.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "SIZE_FAILED", "message": "Impossible de déterminer la taille du fichier."}})
		return
	}
	size := info.Size()

	maxSizeBytes, patterns, err := resolveTransferPolicyMock(namespace, userId)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, quarantineName, "Impossible de résoudre la politique de transfert.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "POLICY_FAILED", "message": "Impossible de résoudre la politique de transfert."}})
		return
	}
	if reviewReason := reviewReasonFor(fileName, size, maxSizeBytes, patterns); reviewReason != "" {
		patchTransferCasePendingReviewMock(namespace, quarantineName, size, reviewReason)
		auditTransfer(userId, namespace, transferActionUpload, quarantineName, fileName, size, transferResultPending, "", reviewReason)
		c.JSON(http.StatusAccepted, gin.H{"data": gin.H{
			"name": fileName, "sizeBytes": size, "status": "ATTENTE VALIDATION",
			"reviewReason": reviewReason, "transferCaseId": quarantineName,
		}})
		return
	}

	destinationPath := filepath.Join(NfsMountPath, "users", userId, subPath)
	if err := os.MkdirAll(filepath.Dir(destinationPath), 0o750); err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, quarantineName, "Échec du transfert vers sa destination finale.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "MOVE_FAILED", "message": "Impossible de déplacer le fichier vers sa destination."}})
		return
	}
	if err := os.Rename(quarantinePath, destinationPath); err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, quarantineName, "Échec du transfert vers sa destination finale.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "MOVE_FAILED", "message": "Impossible de déplacer le fichier vers sa destination."}})
		return
	}

	patchTransferCaseApprovedMock(namespace, quarantineName, size)
	auditTransfer(userId, namespace, transferActionUpload, quarantineName, fileName, size, transferResultApproved, "", "")
	c.JSON(http.StatusCreated, gin.H{"data": gin.H{
		"name": filepath.Base(destinationPath), "sizeBytes": size, "status": "APPROUVÉ", "transferCaseId": quarantineName,
	}})
}

// requestDownloadTokenMock is the mock-mode counterpart of RequestDownloadToken.
func requestDownloadTokenMock(c *gin.Context, userId, subPath, id string) {
	sourcePath := filepath.Join(NfsMountPath, "users", userId, subPath)
	quarantineDir := filepath.Join(NfsMountPath, "users", userId, quarantineDirName)
	if err := os.MkdirAll(quarantineDir, 0o750); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DOWNLOAD_FAILED", "message": "Échec du transfert depuis la zone de quarantaine."}})
		return
	}
	quarantinePath := filepath.Join(quarantineDir, id)

	src, err := os.Open(sourcePath)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "FILE_NOT_FOUND", "message": "Fichier introuvable."}})
		return
	}
	dst, err := os.OpenFile(quarantinePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = src.Close()
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DOWNLOAD_FAILED", "message": "Échec du transfert depuis la zone de quarantaine."}})
		return
	}
	_, copyErr := io.Copy(dst, src)
	_ = src.Close()
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		os.Remove(quarantinePath)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DOWNLOAD_FAILED", "message": "Échec du transfert depuis la zone de quarantaine."}})
		return
	}

	namespace := HashUserNamespace(userId)
	fileName := filepath.Base(subPath)

	store.mu.Lock()
	existing, exists := store.transferCases[namespace+"/"+id]
	if exists {
		state, _ := existing["state"].(string)
		if state == "APPROUVÉ" {
			sizeBytes, _ := existing["sizeBytes"].(int64)
			store.mu.Unlock()
			token, tokenErr := mintDownloadToken(userId, id)
			if tokenErr != nil {
				os.Remove(quarantinePath)
				c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TOKEN_GENERATION_FAILED", "message": "Impossible de générer le jeton de téléchargement."}})
				return
			}
			c.JSON(http.StatusOK, gin.H{"data": gin.H{"token": token, "fileName": fileName, "sizeBytes": sizeBytes}})
			return
		} else if state == "ATTENTE VALIDATION" {
			sizeBytes, _ := existing["sizeBytes"].(int64)
			reviewReason, _ := existing["reviewReason"].(string)
			store.mu.Unlock()
			os.Remove(quarantinePath)
			c.JSON(http.StatusAccepted, gin.H{"data": gin.H{
				"name": fileName, "sizeBytes": sizeBytes, "status": "ATTENTE VALIDATION",
				"reviewReason": reviewReason, "transferCaseId": id,
			}})
			return
		} else if state == "REJETÉ" {
			store.mu.Unlock()
			os.Remove(quarantinePath)
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": gin.H{"code": "MALWARE_DETECTED", "message": "Fichier bloqué : une menace a été détectée par l'analyse antivirus."}})
			return
		}
	}
	store.mu.Unlock()

	createTransferCaseMock(namespace, id, userId, "DOWNLOAD", fileName, subPath)

	verdict, err := scanLocalFile(c.Request.Context(), quarantinePath)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, id, "Le service d'analyse antivirus est momentanément indisponible.")
		slog.Error("clamd scan failed", "user", userId, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "SCANNER_UNAVAILABLE", "message": "Le service d'analyse antivirus est momentanément indisponible."}})
		return
	}
	if !verdict.Clean {
		os.Remove(quarantinePath)
		rejectTransferCaseMock(namespace, id, verdict)
		slog.Warn("malware detected on download", "user", userId, "signature", verdict.Signature)
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": gin.H{"code": "MALWARE_DETECTED", "message": "Fichier bloqué : une menace a été détectée par l'analyse antivirus."}})
		return
	}

	info, err := os.Stat(quarantinePath)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, id, "Impossible de déterminer la taille du fichier.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "SIZE_FAILED", "message": "Impossible de déterminer la taille du fichier."}})
		return
	}
	size := info.Size()

	maxSizeBytes, patterns, err := resolveTransferPolicyMock(namespace, userId)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, id, "Impossible de résoudre la politique de transfert.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "POLICY_FAILED", "message": "Impossible de résoudre la politique de transfert."}})
		return
	}
	if reviewReason := reviewReasonFor(fileName, size, maxSizeBytes, patterns); reviewReason != "" {
		// Gated: leave the copy in quarantine for the operator (Epic 7).
		patchTransferCasePendingReviewMock(namespace, id, size, reviewReason)
		c.JSON(http.StatusAccepted, gin.H{"data": gin.H{
			"name": fileName, "sizeBytes": size, "status": "ATTENTE VALIDATION",
			"reviewReason": reviewReason, "transferCaseId": id,
		}})
		return
	}

	token, err := mintDownloadToken(userId, id)
	if err != nil {
		os.Remove(quarantinePath)
		rejectTransferCaseMockWithError(namespace, id, "Impossible de générer le jeton de téléchargement.")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TOKEN_GENERATION_FAILED", "message": "Impossible de générer le jeton de téléchargement."}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": gin.H{"token": token, "fileName": fileName, "sizeBytes": size}})
}

// streamTransferDownloadMock is the mock-mode counterpart of StreamTransferDownload.
func streamTransferDownloadMock(c *gin.Context, userId, id string) {
	namespace := HashUserNamespace(userId)

	store.mu.RLock()
	tc, ok := store.transferCases[namespace+"/"+id]
	var fileName string
	var size int64
	if ok {
		fileName, _ = tc["fileName"].(string)
		size, _ = tc["sizeBytes"].(int64)
	}
	store.mu.RUnlock()
	if !ok || fileName == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "TRANSFER_CASE_NOT_FOUND", "message": "Transfert introuvable."}})
		return
	}

	quarantinePath := filepath.Join(NfsMountPath, "users", userId, quarantineDirName, id)
	quarantined, err := os.Open(quarantinePath)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "FILE_NOT_FOUND", "message": "Fichier introuvable."}})
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	c.Header("Content-Type", "application/octet-stream")
	if size > 0 {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
	}
	h := sha256Hash()
	var volume int64
	cw := newCountingHashWriter(c.Writer, h, &volume)
	copyErr := func() error {
		_, err := io.Copy(cw, quarantined)
		return err
	}()
	if copyErr != nil {
		slog.Error("failed to stream quarantined file to client", "error", copyErr)
		auditTransfer(userId, namespace, transferActionDownload, id, fileName, size, transferResultError, "", "stream_failed")
		rejectTransferCaseMockWithError(namespace, id, "Échec du téléchargement en cours de streaming.")
		result := "partial"
		if volume == 0 {
			result = "error"
		}
		emitExport(c, userId, fmt.Sprintf("transfers/%s/download", id), volume, hashHex(h), result, "")
	} else {
		patchTransferCaseApprovedMock(namespace, id, size)
		result := "success"
		if size > 0 && volume > 0 && volume < size {
			result = "partial"
		}
		emitExport(c, userId, fmt.Sprintf("transfers/%s/download", id), volume, hashHex(h), result, "")
		auditTransfer(userId, namespace, transferActionDownload, id, fileName, size, transferResultStreamed, "", "")
	}
	_ = quarantined.Close()
	os.Remove(quarantinePath)
}

// scanLocalFile is the mock-mode counterpart of scanPodFile: it scans a
// plain file on the backend's own filesystem rather than one inside a pod.
func scanLocalFile(ctx context.Context, path string) (scanner.Verdict, error) {
	if ScannerClient == nil {
		return scanner.Verdict{Clean: true}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return scanner.Verdict{}, err
	}
	defer f.Close()
	return ScannerClient.Scan(ctx, f)
}

// createTransferCaseMock is the mock-mode counterpart of createTransferCase,
// storing a flat record in store.transferCases keyed "namespace/name" like
// the other mock-storage collections (see image_handler.go's customImages).
func createTransferCaseMock(namespace, name, userId, direction, fileName, subPath string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.transferCases[namespace+"/"+name] = map[string]interface{}{
		"name":      name,
		"user":      userId,
		"direction": direction,
		"fileName":  fileName,
		"subPath":   subPath,
		"state":     "ANALYSE EN COURS",
		"startedAt": time.Now().UTC().Format(time.RFC3339),
	}
}

// rejectTransferCaseMock is the mock-mode counterpart of rejectTransferCase.
func rejectTransferCaseMock(namespace, name string, verdict scanner.Verdict) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if tc, ok := store.transferCases[namespace+"/"+name]; ok {
		tc["state"] = "REJETÉ"
		tc["scanSignature"] = verdict.Signature
		tc["message"] = "Une menace a été détectée par l'analyse antivirus. Contactez le support (helpdesk@corp.internal) en indiquant la signature ci-dessus."
		tc["completedAt"] = time.Now().UTC().Format(time.RFC3339)
	}
}

// rejectTransferCaseMockWithError is the mock-mode counterpart of rejectTransferCaseWithError.
func rejectTransferCaseMockWithError(namespace, name string, message string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if tc, ok := store.transferCases[namespace+"/"+name]; ok {
		tc["state"] = "REJETÉ"
		tc["message"] = message
		tc["completedAt"] = time.Now().UTC().Format(time.RFC3339)
	}
}

// patchTransferCasePendingReviewMock is the mock-mode counterpart of patchTransferCasePendingReview.
func patchTransferCasePendingReviewMock(namespace, name string, sizeBytes int64, reviewReason string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if tc, ok := store.transferCases[namespace+"/"+name]; ok {
		tc["state"] = "ATTENTE VALIDATION"
		tc["sizeBytes"] = sizeBytes
		tc["reviewReason"] = reviewReason
	}
}

// patchTransferCaseApprovedMock is the mock-mode counterpart of patchTransferCaseApproved.
func patchTransferCaseApprovedMock(namespace, name string, sizeBytes int64) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if tc, ok := store.transferCases[namespace+"/"+name]; ok {
		tc["state"] = "APPROUVÉ"
		tc["sizeBytes"] = sizeBytes
		tc["completedAt"] = time.Now().UTC().Format(time.RFC3339)
	}
}

// resolveTransferPolicyMock is the mock-mode counterpart of resolveTransferPolicy:
// finds the user's first mock session in the namespace, reads its profileName,
// and looks up that profile's threshold/pattern overrides in store.profiles.
func resolveTransferPolicyMock(namespace, userId string) (int64, []string, error) {
	store.mu.RLock()
	var profileName string
	var sessionFound bool
	for key, s := range store.sessions {
		if !strings.HasPrefix(key, namespace+"/") {
			continue
		}
		if u, _ := s["user"].(string); u == userId {
			sessionFound = true
			// NOTE: status.phase is never actually set on mock sessions
			// either (mirrors the live-mode selector in
			// resolveTransferPolicy) - this "prefer a running/starting
			// session" check is a no-op; pre-existing behavior, left as-is.
			phase, _ := s["phase"].(string)
			if phase == "" {
				if statusMap, ok := s["status"].(map[string]interface{}); ok {
					phase, _ = statusMap["phase"].(string)
				}
			}
			profileName, _ = s["profileName"].(string)
			if profileName == "" {
				if specMap, ok := s["spec"].(map[string]interface{}); ok {
					profileName, _ = specMap["profileName"].(string)
				}
			}
			if phase == "Running" || phase == "Starting" {
				break
			}
		}
	}
	store.mu.RUnlock()
	if !sessionFound {
		return 0, nil, fmt.Errorf("no active VDI session found in namespace")
	}

	policy, _, err := ResolveEffectivePolicy(context.Background(), profileName)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to resolve policy for profile %s: %w", profileName, err)
	}
	return policy.AutoApproveMaxSizeBytes, policy.SensitiveFilePatterns, nil
}

// GetTransferCases handles GET /api/v1/transfer-cases, listing the caller's
// own VdiTransferCase audit records so the frontend can render the transfer
// ledger table (Story 5.4, AC #2).
func GetTransferCases(c *gin.Context) {
	userId := ResolveUserID(c)
	namespace := HashUserNamespace(userId)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
				c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de lister les transferts.",
				},
			})
			return
		}
		cases := make([]interface{}, 0, len(list.Items))
		for _, item := range list.Items {
			cases = append(cases, item.Object)
		}
		c.JSON(http.StatusOK, gin.H{"data": cases})
		return
	}

	store.mu.RLock()
	cases := make([]interface{}, 0)
	for key, tc := range store.transferCases {
		parts := strings.SplitN(key, "/", 2)
		if len(parts) == 2 && parts[0] == namespace {
			cases = append(cases, copyMap(tc))
		}
	}
	store.mu.RUnlock()
	c.JSON(http.StatusOK, gin.H{"data": cases})
}
