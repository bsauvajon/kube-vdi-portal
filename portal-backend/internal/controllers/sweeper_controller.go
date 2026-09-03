package controllers

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

const (
	defaultInactivityTimeout = 120 * time.Minute
	inactivityWarningLead    = 30 * time.Minute
	minInactivityTimeout     = 15 * time.Minute
	maxInactivityTimeout     = 240 * time.Minute
	daemonGraceWindow        = 10 * time.Minute

	sweeperTickInterval = 60 * time.Second
	// maxReclaimAccrualDelta caps a single accrual step at 5 ticks' worth of
	// wall-clock time, so a stalled/paused sweeper (e.g. across a backend
	// restart) doesn't over-credit idle-reclaimed CPU/GPU-seconds once it
	// resumes.
	maxReclaimAccrualDelta = 5 * sweeperTickInterval
	// idleReclaimWindow bounds how long after an inactivity auto-stop its
	// freed capacity keeps accruing into vdi_idle_reclaimed_seconds_total -
	// a session stopped a week ago is not meaningfully "just reclaimed"
	// capacity anymore.
	idleReclaimWindow = 24 * time.Hour
)

type SweepingController struct {
	DynamicClient dynamic.Interface

	// lastReclaimSample is the wall-clock time of the previous reconcile
	// tick, used to compute the delta accrued into idle-reclaimed
	// CPU/GPU-seconds. Zero until the first tick runs.
	lastReclaimSample time.Time
}

func NewSweepingController(client dynamic.Interface) *SweepingController {
	return &SweepingController{DynamicClient: client}
}

func (c *SweepingController) Start(ctx context.Context) {
	ticker := time.NewTicker(sweeperTickInterval)
	defer ticker.Stop()
	slog.Info("Starting Sweeping Controller reconciliation loop")
	c.reconcile(ctx, time.Now())
	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping Sweeping Controller")
			return
		case <-ticker.C:
			c.reconcile(ctx, time.Now())
		}
	}
}

func (c *SweepingController) reconcile(ctx context.Context, now time.Time) {
	list, err := c.DynamicClient.Resource(gvr.Session).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		slog.Error("Sweeper: failed to list VdiSessions", "error", err)
		return
	}

	batchList, err := c.DynamicClient.Resource(BatchJobGVR).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		slog.Error("Sweeper: failed to list VdiBatchJobs", "error", err)
		return
	}

	runningBatchNS := make(map[string]bool)
	pendingBatchJobs := 0
	for _, bj := range batchList.Items {
		s, _, _ := unstructured.NestedString(bj.Object, "status", "status")
		if s == "Running" {
			runningBatchNS[bj.GetNamespace()] = true
		}
		if s == "" || s == "Pending" || s == "Scheduled" {
			pendingBatchJobs++
		}
	}

	// accrue is false on the very first tick only: there is no prior sample
	// to diff against. The delta itself is clamped to maxReclaimAccrualDelta
	// so a stalled sweeper (e.g. across a backend restart) doesn't
	// over-credit the recovered capacity once it resumes.
	delta := now.Sub(c.lastReclaimSample)
	accrue := !c.lastReclaimSample.IsZero()
	if delta > maxReclaimAccrualDelta {
		delta = maxReclaimAccrualDelta
	}
	c.lastReclaimSample = now

	activeSessions := 0
	provisionedCPU := 0.0
	provisionedGPU := 0.0
	for i := range list.Items {
		item := &list.Items[i]

		if status, _, _ := unstructured.NestedString(item.Object, "status", "status"); status == v1alpha1.VdiSessionStatusRunning {
			activeSessions++
			cpuStr, _, _ := unstructured.NestedString(item.Object, "spec", "resources", "cpu")
			provisionedCPU += float64(parseCpuCores(cpuStr))
			if gpuStr, _, _ := unstructured.NestedString(item.Object, "spec", "resources", "gpu"); gpuStr != "" {
				if gpuCores, err := strconv.Atoi(strings.TrimSpace(gpuStr)); err == nil && gpuCores > 0 {
					provisionedGPU += float64(gpuCores)
				}
			}
		}
		if accrue {
			accrueIdleReclaim(item, now, delta)
		}

		c.reconcileOne(ctx, item, runningBatchNS, now)
	}

	// Queued/running batch jobs also hold provisioned capacity.
	// Scheduled jobs only count once their scheduledAt deadline has passed:
	// a job planned weeks ahead must not reserve GPU capacity today and
	// block immediate jobs (review CAP-10). A Scheduled job whose deadline
	// has passed but that BatchController has not reclassified yet is about
	// to start, so it still holds capacity.
	for _, bj := range batchList.Items {
		s, _, _ := unstructured.NestedString(bj.Object, "status", "status")
		switch s {
		case "", "Pending", "Running":
			// Falls through to capacity accounting below.
		case "Scheduled":
			at, found, _ := unstructured.NestedString(bj.Object, "spec", "scheduledAt")
			if !found || at == "" {
				// Scheduled sans scheduledAt (état incohérent) : ne pas compter.
				continue
			}
			t, err := ParseScheduledAt(at)
			if err != nil {
				// scheduledAt illisible (état incohérent) : ne pas compter.
				continue
			}
			if now.Before(t) {
				// Échéance future : pas encore de capacité réservée.
				continue
			}
			// Échéance passée : le job va démarrer, il compte.
		default:
			continue
		}
		cpuStr, _, _ := unstructured.NestedString(bj.Object, "spec", "resources", "cpu")
		provisionedCPU += float64(parseCpuCores(cpuStr))
		if gpuStr, _, _ := unstructured.NestedString(bj.Object, "spec", "resources", "gpu"); gpuStr != "" {
			if gpuCores, err := strconv.Atoi(strings.TrimSpace(gpuStr)); err == nil && gpuCores > 0 {
				provisionedGPU += float64(gpuCores)
			}
		}
	}

	metrics.SetActiveSessions(float64(activeSessions))
	metrics.SetPendingBatchJobs(float64(pendingBatchJobs))
	metrics.SetProvisionedCPUCores(provisionedCPU)
	metrics.SetProvisionedGPUCores(provisionedGPU)
}

// accrueIdleReclaim credits delta's worth of CPU/GPU-seconds to the
// idle-reclaim counter for a session that is currently stopped on the
// sweeper's own inactivity auto-stop, as long as that stop is still within
// idleReclaimWindow (lastActiveTime is left untouched by a stop, so it
// doubles as the "time since this capacity was freed" marker).
func accrueIdleReclaim(item *unstructured.Unstructured, now time.Time, delta time.Duration) {
	stopReason, _, _ := unstructured.NestedString(item.Object, "status", "stopReason")
	if stopReason != "inactivity" {
		return
	}
	lastActiveStr, _, _ := unstructured.NestedString(item.Object, "status", "lastActiveTime")
	if lastActiveStr == "" {
		return
	}
	lastActive, err := time.Parse(time.RFC3339, lastActiveStr)
	if err != nil || now.Sub(lastActive) > idleReclaimWindow {
		return
	}

	cpu, _, _ := unstructured.NestedString(item.Object, "spec", "resources", "cpu")
	cores := parseCpuCores(cpu)
	metrics.AddIdleReclaimedSeconds("cpu", delta.Seconds()*float64(cores))

	gpu, _, _ := unstructured.NestedString(item.Object, "spec", "resources", "gpu")
	if gpu = strings.TrimSpace(gpu); gpu != "" {
		if gpuCores, err := strconv.Atoi(gpu); err == nil && gpuCores > 0 {
			metrics.AddIdleReclaimedSeconds("gpu", delta.Seconds()*float64(gpuCores))
		}
	}
}

func (c *SweepingController) reconcileOne(ctx context.Context, item *unstructured.Unstructured, runningBatchNS map[string]bool, now time.Time) {
	sessionStatus, _, _ := unstructured.NestedString(item.Object, "status", "status")
	if sessionStatus != v1alpha1.VdiSessionStatusRunning {
		return
	}

	ns := item.GetNamespace()
	name := item.GetName()

	if runningBatchNS[ns] {
		return
	}

	timeoutMin, _, _ := unstructured.NestedInt64(item.Object, "spec", "inactivityTimeoutMinutes")
	timeout := effectiveInactivityTimeout(timeoutMin)
	warnAt := timeout - inactivityWarningLead
	shortTimeout := warnAt <= 0 // timeout ≤ warning lead: skip warning phase, stop directly

	lastActiveStr, _, _ := unstructured.NestedString(item.Object, "status", "lastActiveTime")
	if lastActiveStr == "" {
		// AC5: daemon offline — apply grace window, then warn immediately
		created := item.GetCreationTimestamp().Time
		if created.IsZero() || now.Sub(created) <= daemonGraceWindow {
			return
		}
		warningTime, _, _ := unstructured.NestedString(item.Object, "status", "inactivityWarningTime")
		if warningTime == "" {
			c.issueWarning(ctx, item, ns, name, now)
		}
		return
	}

	lastActive, err := time.Parse(time.RFC3339, lastActiveStr)
	if err != nil {
		// Malformed timestamp → treat as daemon offline (same path as empty lastActiveTime)
		slog.Warn("Sweeper: malformed lastActiveTime, applying daemon-offline path", "session", name, "value", lastActiveStr)
		created := item.GetCreationTimestamp().Time
		if created.IsZero() || now.Sub(created) <= daemonGraceWindow {
			return
		}
		warningTime, _, _ := unstructured.NestedString(item.Object, "status", "inactivityWarningTime")
		if warningTime == "" {
			c.issueWarning(ctx, item, ns, name, now)
		}
		return
	}
	idleDuration := now.Sub(lastActive)

	if shortTimeout {
		if idleDuration >= timeout {
			c.stopSession(ctx, ns, name)
			return
		}
		// Short-timeout mode has no warning phase: clear stale warning fields if present.
		warningTime, _, _ := unstructured.NestedString(item.Object, "status", "inactivityWarningTime")
		deadline, _, _ := unstructured.NestedString(item.Object, "status", "inactivityDeadline")
		if warningTime != "" || deadline != "" {
			unstructured.RemoveNestedField(item.Object, "status", "inactivityWarningTime")
			unstructured.RemoveNestedField(item.Object, "status", "inactivityDeadline")
			_, err := c.DynamicClient.Resource(gvr.Session).Namespace(ns).UpdateStatus(ctx, item, metav1.UpdateOptions{})
			if apierrors.IsMethodNotSupported(err) {
				_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, item, metav1.UpdateOptions{})
			}
			if err != nil {
				slog.Error("Sweeper: failed to clear stale inactivity warning fields", "session", name, "error", err)
			}
		}
		return
	}

	// Deadline elapsed → stop session
	deadlineStr, _, _ := unstructured.NestedString(item.Object, "status", "inactivityDeadline")
	if deadlineStr != "" {
		deadline, err := time.Parse(time.RFC3339, deadlineStr)
		if err == nil && now.After(deadline) {
			c.stopSession(ctx, ns, name)
			return
		}
	}

	// Warning threshold crossed → issue warning
	warningTime, _, _ := unstructured.NestedString(item.Object, "status", "inactivityWarningTime")
	if warningTime == "" && idleDuration >= warnAt {
		c.issueWarning(ctx, item, ns, name, now)
	}
}

func (c *SweepingController) issueWarning(ctx context.Context, item *unstructured.Unstructured, ns, name string, now time.Time) {
	deadline := now.Add(inactivityWarningLead)
	_ = unstructured.SetNestedField(item.Object, now.Format(time.RFC3339), "status", "inactivityWarningTime")
	_ = unstructured.SetNestedField(item.Object, deadline.Format(time.RFC3339), "status", "inactivityDeadline")

	_, err := c.DynamicClient.Resource(gvr.Session).Namespace(ns).UpdateStatus(ctx, item, metav1.UpdateOptions{})
	if apierrors.IsMethodNotSupported(err) {
		_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, item, metav1.UpdateOptions{})
	}
	if err != nil {
		slog.Error("Sweeper: failed to issue inactivity warning", "session", name, "error", err)
	} else {
		slog.Info("Sweeper: inactivity warning issued", "session", name, "deadline", deadline)
	}
}

// stopSession sets spec.running=false then clears inactivity warning fields.
// Two separate calls because spec and status cannot be patched together.
func (c *SweepingController) stopSession(ctx context.Context, ns, name string) {
	// Step 1: set spec.running = false
	session, err := c.DynamicClient.Resource(gvr.Session).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		slog.Error("Sweeper: failed to get session for stop", "session", name, "error", err)
		return
	}
	_ = unstructured.SetNestedField(session.Object, false, "spec", "running")
	_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, session, metav1.UpdateOptions{})
	if err != nil {
		if apierrors.IsConflict(err) {
			slog.Warn("Sweeper: conflict stopping session — will retry next tick", "session", name)
		} else {
			slog.Error("Sweeper: failed to stop idle session", "session", name, "error", err)
		}
		return
	}
	slog.Info("Sweeper: idle session stopped", "session", name)

	// CAP-25: an inactivity auto-stop must revoke any live git credential
	// grant the same way the HTTP stop/delete handlers do
	// (internal/api/session_handler.go) - otherwise a session restarted
	// within the grant's 15-minute TTL would silently re-deliver it.
	// NOTE (review fix): this intentionally does NOT mirror RestartVdiSession
	// - restart does not revoke (deliberate: same VM, same owner, tmpfs is
	// wiped by the reboot and the grant re-delivers on the next heartbeat).
	security.GitCredentials.RevokeSession(ns, name)

	// The auto-stop itself is now durable (spec.running=false persisted), so
	// count it here: a failure below to record status.stopReason must not
	// lose the auto-stop signal for a session that really was stopped.
	metrics.IncSessionAutoStop("inactivity")

	// Step 2: clear status warning fields and record the auto-stop reason
	// (fresh Get for updated resourceVersion)
	fresh, err := c.DynamicClient.Resource(gvr.Session).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return
	}
	unstructured.RemoveNestedField(fresh.Object, "status", "inactivityWarningTime")
	unstructured.RemoveNestedField(fresh.Object, "status", "inactivityDeadline")
	_ = unstructured.SetNestedField(fresh.Object, "inactivity", "status", "stopReason")
	_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).UpdateStatus(ctx, fresh, metav1.UpdateOptions{})
	if apierrors.IsMethodNotSupported(err) {
		_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, fresh, metav1.UpdateOptions{})
	}
	if err != nil {
		slog.Error("Sweeper: failed to record auto-stop status", "session", name, "error", err)
		return
	}
}

func effectiveInactivityTimeout(minutes int64) time.Duration {
	if minutes == 0 {
		return defaultInactivityTimeout
	}
	d := time.Duration(minutes) * time.Minute
	if d < minInactivityTimeout {
		return minInactivityTimeout
	}
	if d > maxInactivityTimeout {
		return maxInactivityTimeout
	}
	return d
}

// ReconcileMockSweeperData applies sweeper logic against plain maps (mock/test mode).
// sessions keys are "namespace/name"; batchJobs keys are "namespace/name".
func ReconcileMockSweeperData(
	sessions map[string]map[string]interface{},
	batchJobs map[string]map[string]interface{},
	now time.Time,
) {
	runningBatchNS := make(map[string]bool)
	for _, bj := range batchJobs {
		bjStatus, _ := bj["status"].(map[string]interface{})
		bjMeta, _ := bj["metadata"].(map[string]interface{})
		if bjStatus != nil && bjStatus["status"] == "Running" {
			if ns, _ := bjMeta["namespace"].(string); ns != "" {
				runningBatchNS[ns] = true
			}
		}
	}

	for key, sess := range sessions {
		status, _ := sess["status"].(map[string]interface{})
		if status == nil || status["status"] != v1alpha1.VdiSessionStatusRunning {
			continue
		}

		ns := strings.SplitN(key, "/", 2)[0]
		if runningBatchNS[ns] {
			continue
		}

		spec, _ := sess["spec"].(map[string]interface{})
		timeout := effectiveInactivityTimeout(extractInt64(spec, "inactivityTimeoutMinutes"))
		warnAt := timeout - inactivityWarningLead
		shortTimeout := warnAt <= 0

		lastActiveStr, _ := status["lastActiveTime"].(string)
		if lastActiveStr == "" {
			// AC5: daemon offline — apply grace window, then warn immediately
			created := extractTime(sess, "metadata", "creationTimestamp")
			if created.IsZero() || now.Sub(created) <= daemonGraceWindow {
				continue
			}
			warningStr, _ := status["inactivityWarningTime"].(string)
			if warningStr == "" {
				status["inactivityWarningTime"] = now.Format(time.RFC3339)
				status["inactivityDeadline"] = now.Add(inactivityWarningLead).Format(time.RFC3339)
			}
			continue
		}

		lastActive, err := time.Parse(time.RFC3339, lastActiveStr)
		if err != nil {
			// Malformed timestamp → daemon-offline path
			created := extractTime(sess, "metadata", "creationTimestamp")
			if created.IsZero() || now.Sub(created) <= daemonGraceWindow {
				continue
			}
			warningStr, _ := status["inactivityWarningTime"].(string)
			if warningStr == "" {
				status["inactivityWarningTime"] = now.Format(time.RFC3339)
				status["inactivityDeadline"] = now.Add(inactivityWarningLead).Format(time.RFC3339)
			}
			continue
		}
		idleDuration := now.Sub(lastActive)

		if shortTimeout {
			delete(status, "inactivityWarningTime")
			delete(status, "inactivityDeadline")
			if idleDuration >= timeout {
				if spec != nil {
					spec["running"] = false
				}
				status["stopReason"] = "inactivity"
			}
			continue
		}

		// Deadline elapsed → stop
		deadlineStr, _ := status["inactivityDeadline"].(string)
		if deadlineStr != "" {
			deadline, err := time.Parse(time.RFC3339, deadlineStr)
			if err == nil && now.After(deadline) {
				if spec != nil {
					spec["running"] = false
				}
				delete(status, "inactivityWarningTime")
				delete(status, "inactivityDeadline")
				status["stopReason"] = "inactivity"
				continue
			}
		}

		// Warning threshold crossed → issue warning
		warningStr, _ := status["inactivityWarningTime"].(string)
		if warningStr == "" && idleDuration >= warnAt {
			status["inactivityWarningTime"] = now.Format(time.RFC3339)
			status["inactivityDeadline"] = now.Add(inactivityWarningLead).Format(time.RFC3339)
		}
	}
}

func extractInt64(m map[string]interface{}, key string) int64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	}
	return 0
}

func extractTime(obj map[string]interface{}, metaKey, timeKey string) time.Time {
	meta, _ := obj[metaKey].(map[string]interface{})
	if meta == nil {
		return time.Time{}
	}
	switch v := meta[timeKey].(type) {
	case string:
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}
		}
		return t
	case time.Time:
		return v
	}
	return time.Time{}
}
