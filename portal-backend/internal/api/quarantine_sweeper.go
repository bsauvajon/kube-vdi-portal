package api

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/pkg/gvr"
)

const (
	defaultQuarantineSweepInterval = 1 * time.Hour
	quarantineFileRetention        = 24 * time.Hour
	quarantineSweeperPodName       = "quarantine-sweeper"
	quarantineSweeperPodTimeout    = 2 * time.Minute

	// maxQuarantineSweepExclusions caps how many "! -name" clauses we append to
	// the find command, to keep it well clear of the exec argv length limit.
	// Past the cap the namespace is skipped entirely rather than swept with a
	// truncated exclusion list: keeping stale files is harmless, deleting a
	// file an operator still has to rule on is not.
	maxQuarantineSweepExclusions = 200
)

// QuarantineSweepInterval reads QUARANTINE_SWEEP_INTERVAL (a Go duration
// string, e.g. "30m") and falls back to defaultQuarantineSweepInterval when
// unset or invalid.
func QuarantineSweepInterval() time.Duration {
	raw := os.Getenv("QUARANTINE_SWEEP_INTERVAL")
	if raw == "" {
		return defaultQuarantineSweepInterval
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		slog.Warn("Invalid QUARANTINE_SWEEP_INTERVAL, using default", "value", raw, "default", defaultQuarantineSweepInterval)
		return defaultQuarantineSweepInterval
	}
	return d
}

// StartMockQuarantineSweeper periodically purges quarantined files older than
// quarantineFileRetention from the local NfsMountPath tree used by mock mode.
// It is safe to run unconditionally (including in live mode): when
// NfsMountPath isn't a real mock sandbox — live-mode quarantine files live
// inside per-user Pods on the "user-home" PVC, never under NfsMountPath — the
// scan simply finds nothing and no-ops.
func StartMockQuarantineSweeper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	slog.Info("Starting mock Quarantine Sweeper loop", "interval", interval)
	SweepMockQuarantineOnce(time.Now())
	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping mock Quarantine Sweeper")
			return
		case <-ticker.C:
			SweepMockQuarantineOnce(time.Now())
		}
	}
}

// SweepMockQuarantineOnce deletes files under NfsMountPath/users/*/.quarantine
// whose modification time is older than quarantineFileRetention relative to
// now. Exported as a pure, deterministic entry point so tests don't need to
// wait on a real ticker.
func SweepMockQuarantineOnce(now time.Time) {
	if NfsMountPath == "" {
		return
	}
	usersDir := filepath.Join(NfsMountPath, "users")
	entries, err := os.ReadDir(usersDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		quarantineDir := filepath.Join(usersDir, entry.Name(), quarantineDirName)
		files, err := os.ReadDir(quarantineDir)
		if err != nil {
			continue
		}
		pending := mockPendingReviewCaseNames(HashUserNamespace(entry.Name()))
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			// A quarantined file whose case still awaits an operator decision
			// must outlive the retention window: sweeping it would leave the
			// operator an undecidable case and silently drop the user's file.
			if pending[f.Name()] {
				continue
			}
			info, err := f.Info()
			if err != nil {
				continue
			}
			if now.Sub(info.ModTime()) > quarantineFileRetention {
				if err := os.Remove(filepath.Join(quarantineDir, f.Name())); err != nil {
					slog.Error("QuarantineSweeper: failed to remove expired quarantine file", "path", filepath.Join(quarantineDir, f.Name()), "error", err)
				}
			}
		}
	}
}

// mockPendingReviewCaseNames returns the set of case IDs in the given namespace
// that are still awaiting an operator decision, as tracked by the mock store.
func mockPendingReviewCaseNames(namespace string) map[string]bool {
	pending := make(map[string]bool)
	prefix := namespace + "/"
	store.mu.RLock()
	defer store.mu.RUnlock()
	for key, tc := range store.transferCases {
		name, found := strings.CutPrefix(key, prefix)
		if !found {
			continue
		}
		if state, _ := tc["state"].(string); state == transferCaseStatePending {
			pending[name] = true
		}
	}
	return pending
}

// pendingReviewCaseNames lists the case IDs in a namespace still awaiting an
// operator decision. Names that don't match downloadIDPattern are dropped: they
// are then interpolated into a shell command, and an unexpected name shape must
// never be able to escape the quoting.
func pendingReviewCaseNames(ctx context.Context, client dynamic.Interface, namespace string) ([]string, error) {
	list, err := client.Resource(gvr.TransferCase).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list transfer cases in %s: %w", namespace, err)
	}
	names := make([]string, 0)
	for _, item := range list.Items {
		state, _, _ := unstructured.NestedString(item.Object, "status", "state")
		if state != transferCaseStatePending {
			continue
		}
		name := item.GetName()
		if !downloadIDPattern.MatchString(name) {
			slog.Warn("QuarantineSweeper: skipping pending case with an unexpected name", "namespace", namespace, "name", name)
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// buildQuarantineSweepCommand renders the find(1) invocation that deletes
// expired quarantine files, skipping any case still awaiting operator review.
//
// Past maxQuarantineSweepExclusions it refuses to render a command at all. A
// truncated exclusion list would still be a *valid* find invocation, and it
// would delete exactly the files that fell off the end — the ones an operator
// has yet to rule on. Returning an error instead skips the namespace: the
// files pile up until the queue is worked down, which is the recoverable
// failure of the two.
func buildQuarantineSweepCommand(retentionMinutes int, excludedNames []string) (string, error) {
	if len(excludedNames) > maxQuarantineSweepExclusions {
		return "", fmt.Errorf("%d cases await operator review, more than the %d the sweep command can exclude",
			len(excludedNames), maxQuarantineSweepExclusions)
	}
	var exclusions strings.Builder
	for _, name := range excludedNames {
		fmt.Fprintf(&exclusions, " ! -name '%s'", name)
	}
	// Guard against a non-existent quarantine directory to prevent spurious syslog errors.
	return fmt.Sprintf(
		"[ -d /home/user/%[1]s ] && find /home/user/%[1]s -mindepth 1 -maxdepth 1 -type f -mmin +%[2]d%[3]s -delete || true",
		quarantineDirName, retentionMinutes, exclusions.String(),
	), nil
}

// StartLiveQuarantineSweeper periodically purges expired quarantine files
// from every live user namespace's "user-home" PVC.
func StartLiveQuarantineSweeper(ctx context.Context, client dynamic.Interface, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	slog.Info("Starting live Quarantine Sweeper loop", "interval", interval)
	sweepLiveQuarantine(ctx, client)
	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping live Quarantine Sweeper")
			return
		case <-ticker.C:
			sweepLiveQuarantine(ctx, client)
		}
	}
}

func sweepLiveQuarantine(ctx context.Context, client dynamic.Interface) {
	namespaces, err := listUserNamespaces(ctx, client)
	if err != nil {
		slog.Error("QuarantineSweeper: failed to list user namespaces", "error", err)
		return
	}
	var wg sync.WaitGroup
	for _, ns := range namespaces {
		wg.Add(1)
		go func(namespace string) {
			defer wg.Done()
			if err := sweepQuarantineInNamespace(ctx, client, namespace); err != nil {
				slog.Error("QuarantineSweeper: failed to sweep namespace", "namespace", namespace, "error", err)
			}
		}(ns)
	}
	wg.Wait()
}

// listUserNamespaces returns the distinct set of namespaces holding a
// VdiSession or matching the vdi-<md5> user namespace naming convention.
// This ensures that even when VdiSessions are deleted (orphaned users),
// their persistent quarantine files are still swept.
func listUserNamespaces(ctx context.Context, client dynamic.Interface) (namespaces []string, err error) {
	// Recover from any panics (e.g. from the fake dynamic client in tests lacking namespace list kind registration)
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("QuarantineSweeper: recovered from namespace listing panic, falling back to VdiSessions", "panic", r)
			namespaces, err = listUserNamespacesFallback(ctx, client)
		}
	}()

	// Try listing all namespaces in the cluster
	nsGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}
	list, err := client.Resource(nsGVR).List(ctx, metav1.ListOptions{})
	if err == nil {
		seen := make(map[string]bool)
		namespaces = make([]string, 0)
		for _, item := range list.Items {
			name := item.GetName()
			// Matches namespaces of form "vdi-<32-char-md5>"
			if len(name) == 36 && strings.HasPrefix(name, "vdi-") {
				isHex := true
				for i := 4; i < 36; i++ {
					c := name[i]
					if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
						isHex = false
						break
					}
				}
				if isHex && !seen[name] {
					seen[name] = true
					namespaces = append(namespaces, name)
				}
			}
		}
		return namespaces, nil
	}

	// Fallback to active sessions listing if namespace listing fails
	return listUserNamespacesFallback(ctx, client)
}

func listUserNamespacesFallback(ctx context.Context, client dynamic.Interface) ([]string, error) {
	sessionList, err := client.Resource(gvr.Session).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	namespaces := make([]string, 0)
	for _, item := range sessionList.Items {
		ns := item.GetNamespace()
		if !seen[ns] {
			seen[ns] = true
			namespaces = append(namespaces, ns)
		}
	}
	return namespaces, nil
}

// sweepQuarantineInNamespace runs a dedicated, single-use Pod (distinct from
// the per-user "file-explorer" Pod) that deletes expired quarantine files.
// It runs as root rather than the requesting user's impersonated UID/GID:
// unlike interactive file-explorer operations, no HTTP request (and thus no
// JWT-derived POSIX identity) is available in this background loop, and since
// the "user-home" PVC mount is already namespace-scoped to exactly one user,
// running as root only ever grants access to that same user's own files.
func sweepQuarantineInNamespace(ctx context.Context, client dynamic.Interface, namespace string) error {
	sweepCtx, cancel := context.WithTimeout(ctx, quarantineSweeperPodTimeout)
	defer cancel()

	// Settle what the sweep will delete before spending a Pod on it. Both of
	// these are fail-safe: neither an unreadable case list nor a queue too long
	// to fit in the find command may degrade into deleting files an operator
	// still has to rule on, so either one skips the namespace outright.
	pending, err := pendingReviewCaseNames(sweepCtx, client, namespace)
	if err != nil {
		return fmt.Errorf("failed to enumerate cases awaiting review: %w", err)
	}
	findCmd, err := buildQuarantineSweepCommand(int(quarantineFileRetention.Minutes()), pending)
	if err != nil {
		return fmt.Errorf("refusing to sweep: %w", err)
	}

	u, err := toUnstructuredPod(buildQuarantineSweeperPod(namespace))
	if err != nil {
		return fmt.Errorf("failed to build quarantine sweeper pod: %w", err)
	}

	if _, err := client.Resource(podGVR).Namespace(namespace).Create(sweepCtx, u, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Check if the pod has been stuck for more than 10 minutes
			existingPod, getErr := client.Resource(podGVR).Namespace(namespace).Get(sweepCtx, quarantineSweeperPodName, metav1.GetOptions{})
			if getErr == nil {
				creationTime := existingPod.GetCreationTimestamp().Time
				if !creationTime.IsZero() && time.Since(creationTime) > 10*time.Minute {
					slog.Warn("QuarantineSweeper: force deleting stuck sweeper pod", "namespace", namespace, "age", time.Since(creationTime))
					grace := int64(0)
					_ = client.Resource(podGVR).Namespace(namespace).Delete(context.Background(), quarantineSweeperPodName, metav1.DeleteOptions{GracePeriodSeconds: &grace})
				}
			}
			return nil
		}
		return fmt.Errorf("failed to create quarantine sweeper pod: %w", err)
	}
	defer func() {
		grace := int64(0)
		_ = client.Resource(podGVR).Namespace(namespace).Delete(context.Background(), quarantineSweeperPodName, metav1.DeleteOptions{GracePeriodSeconds: &grace})
	}()

	if err := waitForPodRunning(sweepCtx, client, namespace, quarantineSweeperPodName, fileExplorerPollInterval); err != nil {
		return fmt.Errorf("quarantine sweeper pod did not start: %w", err)
	}

	if _, err := ExecInPod(sweepCtx, namespace, quarantineSweeperPodName, fileExplorerContainer, []string{"sh", "-c", findCmd}); err != nil {
		return fmt.Errorf("quarantine sweep exec failed: %w", err)
	}

	slog.Info("QuarantineSweeper: swept namespace", "namespace", namespace)
	return nil
}

func buildQuarantineSweeperPod(namespace string) *corev1.Pod {
	root := int64(0)
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      quarantineSweeperPodName,
			Namespace: namespace,
			Labels: map[string]string{
				"app": "vdi-quarantine-sweeper",
			},
		},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsUser:  &root,
				RunAsGroup: &root,
			},
			Containers: []corev1.Container{
				{
					Name:    fileExplorerContainer,
					Image:   fileExplorerImage,
					Command: []string{"sleep", "120"},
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
