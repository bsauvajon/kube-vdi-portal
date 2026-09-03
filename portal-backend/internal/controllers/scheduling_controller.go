package controllers

import (
	"context"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

const (
	businessHoursStart        = 8
	businessHoursEnd          = 18
	preemptionWarningDuration = 15 * time.Minute
	pendingBatchThreshold     = 5 * time.Minute
)

var priorityClassGVR = schema.GroupVersionResource{
	Group:    "scheduling.k8s.io",
	Version:  "v1",
	Resource: "priorityclasses",
}

type SchedulingController struct {
	DynamicClient dynamic.Interface
}

func NewSchedulingController(client dynamic.Interface) *SchedulingController {
	return &SchedulingController{DynamicClient: client}
}

func IsBusinessHours(t time.Time) bool {
	t = t.UTC()
	weekday := t.Weekday()
	if weekday == time.Saturday || weekday == time.Sunday {
		return false
	}
	hour := t.Hour()
	return hour >= businessHoursStart && hour < businessHoursEnd
}

func NextWindowChange(t time.Time) time.Time {
	t = t.UTC()
	weekday := t.Weekday()
	hour := t.Hour()

	if weekday == time.Saturday || weekday == time.Sunday {
		daysUntilMonday := (8 - int(weekday)) % 7
		return time.Date(t.Year(), t.Month(), t.Day()+daysUntilMonday, businessHoursStart, 0, 0, 0, time.UTC)
	}
	if hour >= businessHoursStart && hour < businessHoursEnd {
		return time.Date(t.Year(), t.Month(), t.Day(), businessHoursEnd, 0, 0, 0, time.UTC)
	}
	if hour < businessHoursStart {
		return time.Date(t.Year(), t.Month(), t.Day(), businessHoursStart, 0, 0, 0, time.UTC)
	}
	// After 18:00 on a weekday → next weekday at 08:00
	nextDay := t.AddDate(0, 0, 1)
	if nextDay.Weekday() == time.Saturday {
		nextDay = nextDay.AddDate(0, 0, 2)
	}
	return time.Date(nextDay.Year(), nextDay.Month(), nextDay.Day(), businessHoursStart, 0, 0, 0, time.UTC)
}

// HasPendingBatchJobOlderThan is exported so the schedule_handler can reuse the logic.
func HasPendingBatchJobOlderThan(ctx context.Context, client dynamic.Interface, threshold time.Duration) (bool, error) {
	return HasPendingBatchJobOlderThanAt(ctx, client, threshold, time.Now())
}

// HasPendingBatchJobOlderThanAt allows injecting a reference time for deterministic testing.
func HasPendingBatchJobOlderThanAt(ctx context.Context, client dynamic.Interface, threshold time.Duration, now time.Time) (bool, error) {
	list, err := client.Resource(BatchJobGVR).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, err
	}
	for _, item := range list.Items {
		status, _, _ := unstructured.NestedString(item.Object, "status", "status")

		// ref est l'horodatage à partir duquel l'attente du job est mesurée
		// pour la préemption GPU.
		var ref time.Time
		switch status {
		case "Scheduled":
			// Exclure les jobs planifiés dont l'échéance est future : ils ne
			// sont pas encore en attente réelle et ne doivent pas déclencher
			// la préemption GPU (spec AC).
			s, found, _ := unstructured.NestedString(item.Object, "spec", "scheduledAt")
			if !found || s == "" {
				// Scheduled sans scheduledAt (état incohérent) : ne pas compter.
				continue
			}
			t, err := ParseScheduledAt(s)
			if err != nil {
				// scheduledAt illisible (état incohérent) : ne pas compter.
				continue
			}
			if now.Before(t) {
				// Échéance future : pas encore en attente réelle.
				continue
			}
			// Échu mais pas encore reclassé par BatchController : l'attente
			// démarre à l'échéance, pas à la création du CRD — un job planifié
			// 30 j plus tôt ne doit pas déclencher la préemption via l'âge de
			// création.
			ref = t
		case "Pending":
			ref = item.GetCreationTimestamp().Time
		default:
			continue
		}
		// P7: skip jobs with a zero timestamp (mock mode / missing metadata)
		if ref.IsZero() {
			continue
		}
		if now.Sub(ref) > threshold {
			return true, nil
		}
	}
	return false, nil
}

func (c *SchedulingController) Start(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	slog.Info("Starting Scheduling Controller reconciliation loop")
	c.Reconcile(ctx)

	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping Scheduling Controller")
			return
		case <-ticker.C:
			c.Reconcile(ctx)
		}
	}
}

func (c *SchedulingController) Reconcile(ctx context.Context) {
	c.reconcileWithTime(ctx, time.Now())
}

func (c *SchedulingController) reconcileWithTime(ctx context.Context, now time.Time) {
	// P8: stop reconciliation if PriorityClasses cannot be ensured — batch pods would get stuck
	if err := c.ensurePriorityClasses(ctx); err != nil {
		slog.Error("Failed to ensure PriorityClasses — skipping reconcile", "error", err)
		return
	}

	if IsBusinessHours(now) {
		c.clearAllPreemptionWarnings(ctx)
		return
	}

	hasPendingBatch, err := HasPendingBatchJobOlderThanAt(ctx, c.DynamicClient, pendingBatchThreshold, now)
	if err != nil {
		slog.Error("Failed to check pending batch jobs", "error", err)
		return
	}
	if !hasPendingBatch {
		c.clearAllPreemptionWarnings(ctx)
		return
	}

	c.reconcilePreemption(ctx, now)
}

func (c *SchedulingController) ensurePriorityClasses(ctx context.Context) error {
	classes := []struct {
		name             string
		value            int64
		preemptionPolicy string
		description      string
	}{
		// P16: vdi-batch-high uses Never so K8s-native preemption is disabled;
		// the scheduling controller is the sole eviction mechanism (15-min grace).
		{"vdi-interactive", 1000, "Never", "High priority for interactive VDI sessions (always)"},
		{"vdi-batch-high", 1001, "Never", "High priority for batch jobs during off-peak hours (controller-managed eviction only)"},
		{"vdi-batch-normal", 500, "Never", "Normal priority for batch jobs during business hours (cannot preempt)"},
	}

	for _, pc := range classes {
		_, err := c.DynamicClient.Resource(priorityClassGVR).Get(ctx, pc.name, metav1.GetOptions{})
		if err == nil {
			continue
		}
		if !apierrors.IsNotFound(err) {
			return err
		}

		obj := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion":       "scheduling.k8s.io/v1",
				"kind":             "PriorityClass",
				"metadata":         map[string]interface{}{"name": pc.name},
				"value":            pc.value,
				"globalDefault":    false,
				"preemptionPolicy": pc.preemptionPolicy,
				"description":      pc.description,
			},
		}
		_, err = c.DynamicClient.Resource(priorityClassGVR).Create(ctx, obj, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
		slog.Info("Created PriorityClass", "name", pc.name)
	}
	return nil
}

func (c *SchedulingController) clearAllPreemptionWarnings(ctx context.Context) {
	list, err := c.DynamicClient.Resource(gvr.Session).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		slog.Error("Failed to list VdiSessions for warning clear", "error", err)
		return
	}
	for i := range list.Items {
		item := &list.Items[i]
		warningTime, _, _ := unstructured.NestedString(item.Object, "status", "preemptionWarningTime")
		if warningTime == "" {
			continue
		}
		// P3+P4: modify item in-place (has correct resourceVersion; RemoveNestedField avoids null serialisation)
		unstructured.RemoveNestedField(item.Object, "status", "preemptionWarningTime")
		unstructured.RemoveNestedField(item.Object, "status", "preemptionDeadline")

		ns := item.GetNamespace()
		_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).UpdateStatus(ctx, item, metav1.UpdateOptions{})
		// P5: only fall back to Update when the status subresource doesn't exist
		if apierrors.IsMethodNotSupported(err) {
			_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, item, metav1.UpdateOptions{})
		}
		if err != nil {
			slog.Error("Failed to clear preemption warning", "session", item.GetName(), "error", err)
		}
	}
}

func (c *SchedulingController) reconcilePreemption(ctx context.Context, now time.Time) {
	list, err := c.DynamicClient.Resource(gvr.Session).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		slog.Error("Failed to list VdiSessions for preemption", "error", err)
		return
	}

	for i := range list.Items {
		item := &list.Items[i]
		ns := item.GetNamespace()

		gpu, _, _ := unstructured.NestedString(item.Object, "spec", "resources", "gpu")
		// P6: treat "0" as no GPU, same as ""
		if gpu == "" || gpu == "0" {
			continue
		}
		sessionStatus, _, _ := unstructured.NestedString(item.Object, "status", "status")
		if sessionStatus != v1alpha1.VdiSessionStatusRunning {
			continue
		}

		warningTime, _, _ := unstructured.NestedString(item.Object, "status", "preemptionWarningTime")
		deadlineStr, _, _ := unstructured.NestedString(item.Object, "status", "preemptionDeadline")

		if warningTime == "" {
			// Issue preemption warning — modify item in-place (P3+P4)
			deadline := now.Add(preemptionWarningDuration)
			_ = unstructured.SetNestedField(item.Object, now.Format(time.RFC3339), "status", "preemptionWarningTime")
			_ = unstructured.SetNestedField(item.Object, deadline.Format(time.RFC3339), "status", "preemptionDeadline")

			_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).UpdateStatus(ctx, item, metav1.UpdateOptions{})
			if apierrors.IsMethodNotSupported(err) { // P5
				_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, item, metav1.UpdateOptions{})
			}
			if err != nil {
				slog.Error("Failed to set preemption warning", "session", item.GetName(), "error", err)
			} else {
				slog.Info("Preemption warning issued", "session", item.GetName(), "deadline", deadline)
			}
			continue
		}

		if deadlineStr == "" {
			continue
		}
		deadline, err := time.Parse(time.RFC3339, deadlineStr)
		if err != nil {
			continue
		}
		if now.Before(deadline) {
			continue
		}

		// Deadline passed — set spec.running=false using full item (P3+P4: preserves all fields)
		_ = unstructured.SetNestedField(item.Object, false, "spec", "running")
		_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, item, metav1.UpdateOptions{})
		if err != nil {
			// P9: 409 Conflict means concurrent write; will retry on next 60s tick
			if apierrors.IsConflict(err) {
				slog.Warn("Conflict stopping session — will retry next tick", "session", item.GetName())
			} else {
				slog.Error("Failed to stop session after preemption deadline", "session", item.GetName(), "error", err)
			}
			continue
		}
		slog.Info("Session stopped by preemption controller", "session", item.GetName())

		// CAP-25: same as the sweeper's inactivity auto-stop - a preemption
		// stop is another spec.running=false transition outside the HTTP
		// handlers, so it must revoke any live git credential grant too.
		security.GitCredentials.RevokeSession(ns, item.GetName())

		// Clear status fields — re-read to get updated resourceVersion after spec update
		fresh, readErr := c.DynamicClient.Resource(gvr.Session).Namespace(ns).Get(ctx, item.GetName(), metav1.GetOptions{})
		if readErr == nil {
			unstructured.RemoveNestedField(fresh.Object, "status", "preemptionWarningTime")
			unstructured.RemoveNestedField(fresh.Object, "status", "preemptionDeadline")
			_, err = c.DynamicClient.Resource(gvr.Session).Namespace(ns).UpdateStatus(ctx, fresh, metav1.UpdateOptions{})
			if apierrors.IsMethodNotSupported(err) {
				_, _ = c.DynamicClient.Resource(gvr.Session).Namespace(ns).Update(ctx, fresh, metav1.UpdateOptions{})
			}
		}
	}
}

// CurrentPriorityClass returns the appropriate PriorityClass name based on the current time.
func CurrentPriorityClass() string {
	return CurrentPriorityClassAt(time.Now())
}

// CurrentPriorityClassAt returns the appropriate PriorityClass name based on the time.
func CurrentPriorityClassAt(t time.Time) string {
	if IsBusinessHours(t) {
		return "vdi-batch-normal"
	}
	return "vdi-batch-high"
}
