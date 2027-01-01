package controllers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/gvr"
)

var BatchJobGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdibatchjobs",
}

// batchVMIRetention is D1: a finished batch VMI is kept this long after
// completionTime so its logs stay reachable through the DIAL_REQ tunnel, then
// reaped. The VdiBatchJob itself is untouched - only the user deletes it.
const batchVMIRetention = time.Hour

// defaultBatchProfileName is the VdiProfile used when a batch job specifies
// neither a custom image nor a profileName (D2/AD-3).
const defaultBatchProfileName = "default"

// errImageStillBuilding is not a failure: the reconcile returns nil without
// creating a VMI and leaves the VdiBatchJob at its current status, so the
// next tick re-checks the custom image's build progress.
var errImageStillBuilding = errors.New("image de base encore en cours de construction")

type BatchController struct {
	DynamicClient dynamic.Interface
	NfsMountPath  string
	NfsServerAddr string
	SkelPath      string
}

func NewBatchController(client dynamic.Interface, nfsMountPath, nfsServerAddr string) *BatchController {
	return &BatchController{DynamicClient: client, NfsMountPath: nfsMountPath, NfsServerAddr: nfsServerAddr}
}

func (c *BatchController) Start(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	slog.Info("Starting Batch Controller reconciliation loop")

	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping Batch Controller")
			return
		case <-ticker.C:
			list, err := c.DynamicClient.Resource(BatchJobGVR).List(ctx, metav1.ListOptions{})
			if err != nil {
				continue
			}
			for _, item := range list.Items {
				if err := c.ReconcileBatchJob(ctx, item.GetNamespace(), item.GetName()); err != nil {
					slog.Error("Failed to reconcile VdiBatchJob",
						"namespace", item.GetNamespace(),
						"name", item.GetName(),
						"error", err)
				}
			}
		}
	}
}

// ReconcileBatchJob drives a VdiBatchJob to completion using a headless
// VirtualMachineInstance as its execution unit (AD-1/AD-3): never a
// batch/v1 Job, never a bare Pod.
func (c *BatchController) ReconcileBatchJob(ctx context.Context, namespace, name string) error {
	return c.reconcileBatchJobAt(ctx, namespace, name, time.Now())
}

// reconcileBatchJobAt is ReconcileBatchJob with an injected clock, so TTL
// reap logic (D1) can be tested without sleeping (mirrors scheduling_
// controller.go's CurrentPriorityClassAt convention).
func (c *BatchController) reconcileBatchJobAt(ctx context.Context, namespace, name string, now time.Time) error {
	batchJob, err := c.DynamicClient.Resource(BatchJobGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get VdiBatchJob %s/%s: %w", namespace, name, err)
	}

	status, _, _ := unstructured.NestedString(batchJob.Object, "status", "status")
	if status == "Completed" || status == "Failed" {
		return c.reapExpiredBatchVMI(ctx, namespace, name, batchJob, now)
	}

	spec := readBatchJobSpec(batchJob)

	// Chantier 1: defense-in-depth re-validation of the guest identity (the
	// API already rejects reserved names/ids, but the CRD can be edited
	// out-of-band). On violation the VMI is never created and the job moves
	// to Failed with an explicit summary.
	if err := security.ValidateGuestIdentity(spec.Username, spec.UID, spec.GID); err != nil {
		return c.markTerminal(ctx, namespace, batchJob, "Failed", fmt.Sprintf("Identité invalide : %v", err), now)
	}

	// Planification différée : si scheduledAt est dans le futur, ne pas
	// créer le VMI et maintenir le statut Scheduled.
	if spec.ScheduledAt != nil && now.Before(*spec.ScheduledAt) {
		if status != "Scheduled" {
			_ = unstructured.SetNestedField(batchJob.Object, "Scheduled", "status", "status")
			_ = updateBatchStatus(ctx, c.DynamicClient, namespace, batchJob)
		}
		return nil
	}

	image, parityGap, err := c.resolveBatchImage(ctx, namespace, spec)
	if err != nil {
		if errors.Is(err, errImageStillBuilding) {
			return nil
		}
		return c.markTerminal(ctx, namespace, batchJob, "Failed", err.Error(), now)
	}

	// The home NFS export may not exist yet: a batch job can be the very
	// first thing a user submits, before any VdiSession ever existed.
	if err := EnsureUserHomeDir(c.NfsMountPath, spec.Username, int(spec.UID), int(spec.GID), c.SkelPath); err != nil {
		return fmt.Errorf("failed to initialize user home directory: %w", err)
	}

	existingVmi, vmiErr := c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(vmiErr) {
		startTime, _, _ := unstructured.NestedString(batchJob.Object, "status", "startTime")
		if startTime != "" {
			// The VMI existed (startTime was set by a previous createBatchVmi)
			// and has since disappeared - manual deletion, eviction, lost
			// node. Never recreate it: the job would silently re-execute.
			return c.markTerminal(ctx, namespace, batchJob,
				"Failed", "L'unité d'exécution du job a disparu avant sa complétion.", now)
		}
		// KPI SPEC (D4): the parity gap is observed exactly once, on the
		// transition that actually creates the VMI - never on the
		// status-sync ticks that follow (the VMI exists then, so this
		// branch is not reached again).
		if parityGap {
			metrics.IncEnvParityMismatch("batch_base_image_fallback")
		}
		return c.createBatchVmi(ctx, namespace, name, batchJob, spec, image, now)
	}
	if vmiErr != nil {
		return fmt.Errorf("failed to get VirtualMachineInstance %s/%s: %w", namespace, name, vmiErr)
	}

	return c.syncBatchJobStatus(ctx, namespace, name, batchJob, existingVmi, spec, status, now)
}

// batchJobSpec is the subset of VdiBatchJob.spec the controller needs,
// resolved once per reconcile with its defaults already applied.
type batchJobSpec struct {
	User            string
	Username        string
	Command         string
	CustomImageName string
	ProfileName     string
	CPU, RAM, GPU   string
	UID, GID        int64
	ScheduledAt     *time.Time
}

func readBatchJobSpec(batchJob *unstructured.Unstructured) batchJobSpec {
	user, _, _ := unstructured.NestedString(batchJob.Object, "spec", "user")

	// username is the human-readable, filesystem-safe name (Étape 1). Jobs
	// created before that field existed fall back to a sanitized user (the
	// opaque OIDC sub claim), same split as VdiSessionSpec.
	username, _, _ := unstructured.NestedString(batchJob.Object, "spec", "username")
	if username == "" {
		if sanitized, ok := security.SanitizeUsername(user); ok {
			username = sanitized
		} else {
			username = "user"
		}
	}

	command, _, _ := unstructured.NestedString(batchJob.Object, "spec", "command")
	customImageName, _, _ := unstructured.NestedString(batchJob.Object, "spec", "customImageName")
	profileName, _, _ := unstructured.NestedString(batchJob.Object, "spec", "profileName")

	cpu, _, _ := unstructured.NestedString(batchJob.Object, "spec", "resources", "cpu")
	ram, _, _ := unstructured.NestedString(batchJob.Object, "spec", "resources", "ram")
	gpu, _, _ := unstructured.NestedString(batchJob.Object, "spec", "resources", "gpu")
	if cpu == "" {
		cpu = "4"
	}
	if ram == "" {
		ram = "16Gi"
	}

	uid, foundUID, _ := unstructured.NestedInt64(batchJob.Object, "spec", "posixUid")
	if !foundUID {
		uid = 1000
	}
	gid, foundGID, _ := unstructured.NestedInt64(batchJob.Object, "spec", "posixGid")
	if !foundGID {
		gid = 1000
	}

	var scheduledAt *time.Time
	if s, found, _ := unstructured.NestedString(batchJob.Object, "spec", "scheduledAt"); found && s != "" {
		if t, err := ParseScheduledAt(s); err == nil {
			scheduledAt = &t
		} else {
			slog.Warn("Failed to parse spec.scheduledAt, treating as immediate", "value", s)
		}
	}

	return batchJobSpec{
		User:            user,
		Username:        username,
		Command:         command,
		CustomImageName: customImageName,
		ProfileName:     profileName,
		CPU:             cpu,
		RAM:             ram,
		GPU:             gpu,
		UID:             uid,
		GID:             gid,
		ScheduledAt:     scheduledAt,
	}
}

// resolveBatchImage implements AD-3/CAP-9: a batch VMI boots the exact same
// disk artifact as the interactive session - the custom image's builtImage
// when it is built, the VdiProfile base image otherwise. There is no ad-hoc
// container image fallback any more (D2).
//
// The second return value reports the KPI-SPEC parity gap (D4): it is true
// when the job asked for a custom image (spec.CustomImageName != "") but
// the resolved bootable image comes from a VdiProfile - either the
// VdiCustomImage never reached Built, or it was deleted mid-flight.
func (c *BatchController) resolveBatchImage(ctx context.Context, namespace string, spec batchJobSpec) (string, bool, error) {
	customRequested := spec.CustomImageName != ""
	if customRequested {
		ci, err := c.DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Get(ctx, spec.CustomImageName, metav1.GetOptions{})
		if err == nil {
			built, _, _ := unstructured.NestedString(ci.Object, "status", "builtImage")
			st, _, _ := unstructured.NestedString(ci.Object, "status", "status")
			if built != "" && st == "Built" {
				return built, false, nil
			}
			if st == "Building" || st == "Pending" {
				return "", false, errImageStillBuilding
			}
		} else if !apierrors.IsNotFound(err) {
			return "", false, err
		}
		// NotFound: batch_handler already accepts a VdiProfile name in
		// customImageName (see CreateVdiBatchJob) - fall through to the
		// profile lookup below.
	}

	profileName := spec.ProfileName
	if profileName == "" {
		profileName = spec.CustomImageName
	}
	if profileName == "" {
		profileName = defaultBatchProfileName
	}
	profile, err := c.DynamicClient.Resource(ProfileGVR).Get(ctx, profileName, metav1.GetOptions{})
	if err != nil {
		return "", false, fmt.Errorf("aucune image bootable résolue : profil %q introuvable", profileName)
	}
	img, found, _ := unstructured.NestedString(profile.Object, "spec", "image")
	if !found || img == "" || img == "n/a" {
		return "", false, fmt.Errorf("le profil %q ne déclare pas d'image bootable", profileName)
	}
	return img, customRequested, nil
}

// createBatchVmi creates the headless VMI backing a Pending VdiBatchJob and
// records status.startTime - the anti-double-execution guard in
// reconcileBatchJobAt relies on that field being set exactly once, here.
func (c *BatchController) createBatchVmi(ctx context.Context, namespace, name string,
	batchJob *unstructured.Unstructured, spec batchJobSpec, image string, now time.Time) error {

	ownerRef := metav1.OwnerReference{
		APIVersion:         batchJob.GetAPIVersion(),
		Kind:               batchJob.GetKind(),
		Name:               batchJob.GetName(),
		UID:                batchJob.GetUID(),
		Controller:         func(b bool) *bool { return &b }(true),
		BlockOwnerDeletion: func(b bool) *bool { return &b }(true),
	}

	// Secrets are owned by the VdiBatchJob, not the VMI: they must survive
	// the TTL-driven VMI reap (D1) and are only GC'd when the job itself is
	// deleted.
	agentSecret, err := ensureAgentCredentialSecretFor(ctx, c.DynamicClient, namespace, name, ownerRef)
	if err != nil {
		return fmt.Errorf("failed to ensure agent credential secret: %w", err)
	}

	userData, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       name,
		Username:      spec.Username,
		HomeMountPath: fmt.Sprintf("/home/%s", spec.Username),
		NfsServerAddr: c.NfsServerAddr,
		NfsExportPath: filepath.Join("/users", spec.Username),
		Command:       spec.Command,
		UID:           spec.UID,
		GID:           spec.GID,
		LogPath:       DefaultBatchLogPath,
		AgentEnvLines: c.batchEnvLines(ctx, namespace, name, spec, agentSecret),
	})
	if err != nil {
		return fmt.Errorf("failed to build batch cloud-init userData: %w", err)
	}

	cloudInitSecret, err := ensureCloudInitSecretFor(ctx, c.DynamicClient, namespace, name, ownerRef, userData)
	if err != nil {
		return fmt.Errorf("failed to ensure cloud-init secret: %w", err)
	}

	vmi := buildVMI(vmiOptions{
		Name: name, Namespace: namespace, Image: image,
		CPU: spec.CPU, RAM: spec.RAM, GPU: spec.GPU,
		Labels: map[string]string{
			"vdi.corp.internal/batch-job": name,
			"vdi.corp.internal/user":      spec.Username,
			"vdi.corp.internal/headless":  "true",
		},
		OwnerRef:            ownerRef,
		CloudInitSecretName: cloudInitSecret,
		PriorityClassName:   CurrentPriorityClass(),
	})

	if _, err := c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Create(ctx, vmi, metav1.CreateOptions{}); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("failed to create batch VirtualMachineInstance %s/%s: %w", namespace, name, err)
		}
	}

	// KPI SPEC (D4): the environment is only really started once its
	// execution unit (the VMI) exists - the batch-side denominator of the
	// environment-parity ratio. A create that durably fails (quota,
	// webhook admission) must not inflate this counter on every 5s tick
	// for a job that never ran: the increment happens only on the single
	// transition that created the VMI, never on the status-sync ticks.
	metrics.IncBatchJobStarts()

	_ = unstructured.SetNestedField(batchJob.Object, "Pending", "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, now.Format(time.RFC3339), "status", "startTime")
	return updateBatchStatus(ctx, c.DynamicClient, namespace, batchJob)
}

// batchEnvLines are the /etc/vdi-env lines a headless batch VMI's agent
// needs. AGENT_SECRET/VDI_SESSION_NAMESPACE/VDI_SESSION_NAME are mandatory -
// cmd/kube-vdi-agent/main.go's loadConfig() errors out otherwise and the
// logstream leg never starts. There is deliberately no desktop account token, no
// DISPLAY/XAUTHORITY: none of that makes sense on a headless VMI.
func (c *BatchController) batchEnvLines(ctx context.Context, namespace, name string, spec batchJobSpec, agentSecretValue string) []string {
	return []string{
		fmt.Sprintf("AGENT_SECRET=%q", agentSecretValue),
		fmt.Sprintf("VDI_SESSION_NAMESPACE=%q", namespace),
		fmt.Sprintf("VDI_SESSION_NAME=%q", name),
		fmt.Sprintf("VDI_API_BASE=%q", resolveAPIBase(ctx, c.DynamicClient)),
		fmt.Sprintf("VDI_USER_ID=%q", spec.User),
		fmt.Sprintf("VDI_USERNAME=%q", spec.Username),
		// Switches the agent into headless mode (cmd/kube-vdi-agent/main.go):
		// no desktop, no activity leg, logstream leg active.
		`VDI_BATCH_MODE="true"`,
		fmt.Sprintf("VDI_BATCH_LOG_PATH=%q", DefaultBatchLogPath),
	}
}

// syncBatchJobStatus maps the VMI's observed state onto VdiBatchJob.status
// (Running/Completed/Failed), including the exit-code sentinel (D6) and the
// status.ip mirror (AC3).
func (c *BatchController) syncBatchJobStatus(ctx context.Context, namespace, name string,
	batchJob, vmi *unstructured.Unstructured, spec batchJobSpec, previousStatus string, now time.Time) error {

	exitCode := c.readBatchExitCode(spec.Username, name)
	newStatus := batchStatusFromVMI(vmi, exitCode)
	ipChanged := syncBatchJobIP(ctx, c.DynamicClient, batchJob, namespace, name)

	changed := ipChanged || newStatus != previousStatus
	// KPI SPEC (D4): capture the terminal result + duration off
	// status.startTime on the transition into a terminal status only
	// (skipped when startTime is absent or fails RFC3339 parsing), and
	// observe it once the status write below has succeeded.
	var terminalResult string
	var terminalDuration float64
	if newStatus != previousStatus {
		_ = unstructured.SetNestedField(batchJob.Object, newStatus, "status", "status")
		if uid := string(vmi.GetUID()); uid != "" {
			_ = unstructured.SetNestedField(batchJob.Object, uid, "status", "executionId")
		}
		if newStatus == "Completed" || newStatus == "Failed" {
			_ = unstructured.SetNestedField(batchJob.Object, now.Format(time.RFC3339), "status", "completionTime")
			if startTimeStr, found, _ := unstructured.NestedString(batchJob.Object, "status", "startTime"); found && startTimeStr != "" {
				if startTime, parseErr := time.Parse(time.RFC3339, startTimeStr); parseErr == nil {
					terminalResult = newStatus
					terminalDuration = now.Sub(startTime).Seconds()
				}
			}
			if exitCode != nil {
				_ = unstructured.SetNestedField(batchJob.Object, *exitCode, "status", "exitCode")
			}
			if newStatus == "Failed" {
				_ = unstructured.SetNestedField(batchJob.Object, batchFailureSummary(vmi, exitCode), "status", "logSummary")
			}
		}
	}
	if !changed {
		return nil
	}
	if err := updateBatchStatus(ctx, c.DynamicClient, namespace, batchJob); err != nil {
		return err
	}
	// Observe only after the terminal status is durably persisted: a failed
	// write re-runs this branch next tick and would double-count the same
	// transition. Note: the two production replicas run this controller
	// without leader election, so a transition can be observed by both in
	// the same tick - full dedup needs leader election (tracked as a
	// follow-up, see docs/observability.md).
	if terminalResult != "" {
		metrics.ObserveBatchJobDuration(terminalResult, terminalDuration)
	}
	return nil
}

// batchStatusFromVMI maps a VMI phase to a VdiBatchJob status. A "Succeeded"
// phase only means the guest domain shut down cleanly, so the guest-written
// exit-code sentinel (D6) is what decides Completed vs Failed; when it is
// unreadable (no NFS mount on the backend, guest killed before the write) the
// phase alone is trusted.
//
// "Unknown" is transient in KubeVirt (virt-handler losing contact with a
// node, a live migration in flight) and not a verdict on the workload
// itself: mapping it straight to "Failed" would set completionTime, trip the
// anti-double-execution guard, and start the TTL reap clock on a job that
// may go back to "Running" a moment later. It is treated as non-terminal
// here - same as the not-yet-scheduled phases - so the next reconcile tick
// simply re-checks it.
func batchStatusFromVMI(vmi *unstructured.Unstructured, exitCode *int64) string {
	phase, _, _ := unstructured.NestedString(vmi.Object, "status", "phase")
	switch phase {
	case "Running", "Unknown":
		return "Running"
	case "Succeeded":
		if exitCode != nil && *exitCode != 0 {
			return "Failed"
		}
		return "Completed"
	case "Failed":
		return "Failed"
	default: // "", Pending, Scheduling, Scheduled
		return "Pending"
	}
}

// batchFailureSummary renders status.logSummary for a Failed job.
func batchFailureSummary(vmi *unstructured.Unstructured, exitCode *int64) string {
	if exitCode != nil {
		return fmt.Sprintf("La commande s'est terminée avec le code de sortie %d.", *exitCode)
	}
	phase, _, _ := unstructured.NestedString(vmi.Object, "status", "phase")
	return fmt.Sprintf("L'unité d'exécution du job est passée en phase %q.", phase)
}

// readBatchExitCode reads the guest's exit-code sentinel from the backend's
// own mount of the NFS root. Returns nil when it is absent or unreadable -
// never an error: the sentinel is best-effort by design (guest killed before
// it could write, backend has no NFS mount in dev/mock mode, etc).
func (c *BatchController) readBatchExitCode(username, jobName string) *int64 {
	safeUsername, ok := security.SanitizeUsername(username)
	if !ok {
		return nil
	}
	path := filepath.Join(c.NfsMountPath, "users", safeUsername, "jobs", jobName, batchExitCodeFile)

	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, 16))
	if err != nil {
		return nil
	}
	code, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return nil
	}
	return &code
}

// markTerminal moves a VdiBatchJob straight to Failed - used both for a
// non-resolvable image (D2) and for the anti-double-execution guard.
func (c *BatchController) markTerminal(ctx context.Context, namespace string, batchJob *unstructured.Unstructured, status, logSummary string, now time.Time) error {
	_ = unstructured.SetNestedField(batchJob.Object, status, "status", "status")
	_ = unstructured.SetNestedField(batchJob.Object, logSummary, "status", "logSummary")
	_ = unstructured.SetNestedField(batchJob.Object, now.Format(time.RFC3339), "status", "completionTime")
	return updateBatchStatus(ctx, c.DynamicClient, namespace, batchJob)
}

// reapExpiredBatchVMI deletes a finished job's VMI once batchVMIRetention has
// elapsed since completionTime (D1). It is the terminal branch of the
// reconcile: a Completed/Failed VdiBatchJob is never re-launched, so deleting
// the VMI here can never resurrect it.
func (c *BatchController) reapExpiredBatchVMI(ctx context.Context, namespace, name string,
	batchJob *unstructured.Unstructured, now time.Time) error {

	raw, _, _ := unstructured.NestedString(batchJob.Object, "status", "completionTime")
	completed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		// completionTime absent/illisible : on ne peut pas dater le TTL. On le
		// pose maintenant plutôt que de garder le VMI indéfiniment.
		_ = unstructured.SetNestedField(batchJob.Object, now.Format(time.RFC3339), "status", "completionTime")
		return updateBatchStatus(ctx, c.DynamicClient, namespace, batchJob)
	}
	if now.Sub(completed) < batchVMIRetention {
		return nil
	}

	err = c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to delete finished batch VMI %s/%s: %w", namespace, name, err)
	}
	return nil
}

// updateBatchStatus persists batchJob.status, falling back to a full Update
// when the fake/test client (or an older API server) doesn't expose the
// status subresource separately.
func updateBatchStatus(ctx context.Context, client dynamic.Interface, namespace string, batchJob *unstructured.Unstructured) error {
	_, err := client.Resource(BatchJobGVR).Namespace(namespace).UpdateStatus(ctx, batchJob, metav1.UpdateOptions{})
	if err != nil {
		_, err = client.Resource(BatchJobGVR).Namespace(namespace).Update(ctx, batchJob, metav1.UpdateOptions{})
	}
	return err
}

// syncBatchJobIP writes the batch VMI's IP to VdiBatchJob.status.ip (AC3),
// mirroring session_controller.go's status.ip write/remove. Returns whether
// the in-memory batchJob.Object was mutated.
func syncBatchJobIP(ctx context.Context, client dynamic.Interface, batchJob *unstructured.Unstructured, namespace, name string) bool {
	previousIP, _, _ := unstructured.NestedString(batchJob.Object, "status", "ip")

	ip := ""
	vmi, err := client.Resource(gvr.Vmi).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			slog.Error("Failed to fetch VMI for batch job IP sync", "namespace", namespace, "name", name, "error", err)
			return false
		}
	} else {
		if interfaces, found, _ := unstructured.NestedSlice(vmi.Object, "status", "interfaces"); found {
			for _, iface := range interfaces {
				if ifaceMap, ok := iface.(map[string]interface{}); ok {
					if candidate, ok := ifaceMap["ipAddress"].(string); ok && candidate != "" && candidate != "127.0.0.1" {
						ip = candidate
						break
					}
				}
			}
		}
	}

	if ip != "" {
		_ = unstructured.SetNestedField(batchJob.Object, ip, "status", "ip")
	} else {
		unstructured.RemoveNestedField(batchJob.Object, "status", "ip")
	}
	return ip != previousIP
}

// StartMockBatchController simulates batch job state transitions when DEV_MODE=true.
func StartMockBatchController(ctx context.Context, client dynamic.Interface) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	slog.Info("Starting Mock Batch Controller reconciliation loop")

	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping Mock Batch Controller")
			return
		case <-ticker.C:
			list, err := client.Resource(BatchJobGVR).List(ctx, metav1.ListOptions{})
			if err != nil {
				continue
			}
			for _, item := range list.Items {
				if err := reconcileMockBatchJob(ctx, client, &item); err != nil {
					slog.Error("Mock Batch Controller failed to reconcile VdiBatchJob",
						"namespace", item.GetNamespace(),
						"name", item.GetName(),
						"error", err)
				}
			}
		}
	}
}

func reconcileMockBatchJob(ctx context.Context, client dynamic.Interface, job *unstructured.Unstructured) error {
	namespace := job.GetNamespace()
	status, _, _ := unstructured.NestedString(job.Object, "status", "status")

	var newStatus string
	var logSummary string

	switch status {
	case "", "Pending":
		newStatus = "Running"
		logSummary = "Initialisation de l'environnement de calcul..."
	case "Running":
		newStatus = "Completed"
		logSummary = "Exécution terminée avec succès (simulation)"
	default:
		return nil
	}

	statusMap := map[string]interface{}{
		"status":     newStatus,
		"logSummary": logSummary,
	}
	if startTime, found, _ := unstructured.NestedString(job.Object, "status", "startTime"); found {
		statusMap["startTime"] = startTime
	} else {
		statusMap["startTime"] = time.Now().Format(time.RFC3339)
	}
	if newStatus == "Completed" || newStatus == "Failed" {
		statusMap["completionTime"] = time.Now().Format(time.RFC3339)
	}

	_ = unstructured.SetNestedMap(job.Object, statusMap, "status")
	_, err := client.Resource(BatchJobGVR).Namespace(namespace).UpdateStatus(ctx, job, metav1.UpdateOptions{})
	if err != nil {
		_, err = client.Resource(BatchJobGVR).Namespace(namespace).Update(ctx, job, metav1.UpdateOptions{})
	}
	return err
}
