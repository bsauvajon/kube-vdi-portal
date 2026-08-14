package controllers

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/pkg/gvr"
)

var BatchJobGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdibatchjobs",
}

var k8sJobGVR = schema.GroupVersionResource{
	Group:    "batch",
	Version:  "v1",
	Resource: "jobs",
}

// defaultBatchFallbackImage is the base desktop image a batch job's
// container falls back to when it has no resolved custom-image builtImage
// (either no customImageName was set, or the referenced VdiCustomImage
// hasn't finished building yet). Used both to pick the fallback image and,
// in ReconcileBatchJob's Job-creation branch, to detect an environment
// parity gap: a job that asked for a custom image but ran on the base one.
const defaultBatchFallbackImage = "kasmweb/ubuntu-sharing-desktop:1.14.0"

type BatchController struct {
	DynamicClient dynamic.Interface
}

func NewBatchController(client dynamic.Interface) *BatchController {
	return &BatchController{DynamicClient: client}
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

func (c *BatchController) ReconcileBatchJob(ctx context.Context, namespace, name string) error {
	batchJob, err := c.DynamicClient.Resource(BatchJobGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get VdiBatchJob %s/%s: %w", namespace, name, err)
	}

	status, _, _ := unstructured.NestedString(batchJob.Object, "status", "status")
	if status == "Completed" || status == "Failed" {
		return nil
	}

	command, _, _ := unstructured.NestedString(batchJob.Object, "spec", "command")
	customImageName, _, _ := unstructured.NestedString(batchJob.Object, "spec", "customImageName")
	cpu, _, _ := unstructured.NestedString(batchJob.Object, "spec", "resources", "cpu")
	ram, _, _ := unstructured.NestedString(batchJob.Object, "spec", "resources", "ram")
	gpu, _, _ := unstructured.NestedString(batchJob.Object, "spec", "resources", "gpu")

	uid, foundUID, _ := unstructured.NestedInt64(batchJob.Object, "spec", "posixUid")
	if !foundUID {
		uid = 1000
	}
	gid, foundGID, _ := unstructured.NestedInt64(batchJob.Object, "spec", "posixGid")
	if !foundGID {
		gid = 1000
	}

	if cpu == "" {
		cpu = "4"
	}
	if ram == "" {
		ram = "16Gi"
	}

	// Resolve image from custom image's builtImage, or fall back to profile base
	image := ""
	if customImageName != "" {
		customImage, err := c.DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Get(ctx, customImageName, metav1.GetOptions{})
		if err == nil {
			image, _, _ = unstructured.NestedString(customImage.Object, "status", "builtImage")
		}
	}
	if image == "" {
		image = defaultBatchFallbackImage
	}

	existingJob, jobErr := c.DynamicClient.Resource(k8sJobGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(jobErr) {
		if customImageName != "" && image == defaultBatchFallbackImage {
			metrics.IncEnvParityMismatch("batch_base_image_fallback")
		}

		wrappedCmd := fmt.Sprintf("mkdir -p /home/ubuntu/jobs/%s && cd /home/ubuntu/jobs/%s && exec %s", name, name, command)

		resourceRequests := map[string]interface{}{
			"cpu":    cpu,
			"memory": ram,
		}
		resourceLimits := map[string]interface{}{
			"cpu":    cpu,
			"memory": ram,
		}
		if gpu != "" {
			resourceLimits["nvidia.com/gpu"] = gpu
			resourceRequests["nvidia.com/gpu"] = gpu
		}

		// Execution unit is a batch/v1 Job (baseline model). Converting this to a headless
		// VMI reusing the desktop image is owned by a separate batch rework story,
		// blocked on the guest-agent log-streaming channel.
		// The decoupling design guarantees session-stop non-interference from this execution unit,
		// independent of whether it is a Kubernetes Job or a KubeVirt VMI.
		k8sJob := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "batch/v1",
				"kind":       "Job",
				"metadata": map[string]interface{}{
					"name":      name,
					"namespace": namespace,
					"ownerReferences": []interface{}{
						map[string]interface{}{
							"apiVersion":         "vdi.corp.internal/v1alpha1",
							"kind":               "VdiBatchJob",
							"name":               batchJob.GetName(),
							"uid":                string(batchJob.GetUID()),
							"controller":         true,
							"blockOwnerDeletion": true,
						},
					},
				},
				"spec": map[string]interface{}{
					"template": map[string]interface{}{
						"spec": map[string]interface{}{
							"priorityClassName": CurrentPriorityClass(),
							"restartPolicy":     "Never",
							"containers": []interface{}{
								map[string]interface{}{
									"name":    "batch-worker",
									"image":   image,
									"command": []interface{}{"/bin/sh", "-c", wrappedCmd},
									"resources": map[string]interface{}{
										"requests": resourceRequests,
										"limits":   resourceLimits,
									},
									"securityContext": map[string]interface{}{
										"runAsUser":  uid,
										"runAsGroup": gid,
									},
									"volumeMounts": []interface{}{
										map[string]interface{}{
											"name":      "home",
											"mountPath": "/home/ubuntu",
										},
									},
								},
							},
							"volumes": []interface{}{
								map[string]interface{}{
									"name": "home",
									"persistentVolumeClaim": map[string]interface{}{
										"claimName": "user-home",
									},
								},
							},
						},
					},
				},
			},
		}

		_, err = c.DynamicClient.Resource(k8sJobGVR).Namespace(namespace).Create(ctx, k8sJob, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("failed to create K8s Job %s/%s: %w", namespace, name, err)
		}

		_ = unstructured.SetNestedField(batchJob.Object, "Pending", "status", "status")
		_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "startTime")
		_, _ = c.DynamicClient.Resource(BatchJobGVR).Namespace(namespace).UpdateStatus(ctx, batchJob, metav1.UpdateOptions{})
		return nil
	} else if jobErr != nil {
		return fmt.Errorf("failed to get K8s Job %s/%s: %w", namespace, name, jobErr)
	}

	// Sync Job status back to VdiBatchJob
	active, _, _ := unstructured.NestedInt64(existingJob.Object, "status", "active")
	succeeded, _, _ := unstructured.NestedInt64(existingJob.Object, "status", "succeeded")
	failed, _, _ := unstructured.NestedInt64(existingJob.Object, "status", "failed")

	newStatus := "Pending"
	if active > 0 {
		newStatus = "Running"
	} else if succeeded > 0 {
		newStatus = "Completed"
	} else if failed > 0 {
		newStatus = "Failed"
	}

	// Mirror VdiSession's status.ip convention (session_controller.go). Today's
	// execution unit is a Job, which has no IP; once Story 4.1 flips batch jobs
	// to VMIs, a VMI named after this VdiBatchJob will start showing up here and
	// its IP will start flowing through automatically. Until then this is a
	// harmless no-op remove, so the current Job path never spuriously writes one.
	ipChanged := syncBatchJobIP(ctx, c.DynamicClient, batchJob, namespace, name)

	if newStatus != status || ipChanged {
		_ = unstructured.SetNestedField(batchJob.Object, newStatus, "status", "status")
		if newStatus != status && (newStatus == "Completed" || newStatus == "Failed") {
			_ = unstructured.SetNestedField(batchJob.Object, time.Now().Format(time.RFC3339), "status", "completionTime")
			if startTimeStr, found, _ := unstructured.NestedString(batchJob.Object, "status", "startTime"); found && startTimeStr != "" {
				if startTime, parseErr := time.Parse(time.RFC3339, startTimeStr); parseErr == nil {
					metrics.ObserveBatchJobDuration(newStatus, time.Since(startTime).Seconds())
				}
			}
		}
		_, err = c.DynamicClient.Resource(BatchJobGVR).Namespace(namespace).UpdateStatus(ctx, batchJob, metav1.UpdateOptions{})
		if err != nil {
			_, err = c.DynamicClient.Resource(BatchJobGVR).Namespace(namespace).Update(ctx, batchJob, metav1.UpdateOptions{})
			return err
		}
	}
	return nil
}

// syncBatchJobIP writes the batch execution unit's IP to VdiBatchJob.status.ip
// (AC3), mirroring session_controller.go's status.ip write/remove. It looks
// for a VMI sharing this VdiBatchJob's name/namespace (the shape Story 4.1's
// VMI-backed batch reconcile is expected to produce); if none exists (today's
// Job-backed path) or it has no IP yet, the field is removed. Returns whether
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
