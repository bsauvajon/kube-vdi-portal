package controllers

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/security"
)

// vmiOptions is the shared shape of every VMI this backend creates - desktop
// (session_controller) and headless batch (batch_controller) alike. AD-3: the
// desktop/headless distinction lives entirely in the cloud-init userData
// referenced by CloudInitSecretName, never in the VMI skeleton itself.
type vmiOptions struct {
	Name        string
	Namespace   string
	Image       string // containerDisk image (builtImage or profile base)
	CPU         string // Kubernetes quantity, e.g. "4" / "500m"
	RAM         string // e.g. "16Gi"
	GPU         string // count as string; "" = none
	Labels      map[string]string
	Annotations map[string]string
	OwnerRef    metav1.OwnerReference

	CloudInitSecretName string
	PriorityClassName   string // "" = leave unset (desktop today)
}

// buildVMI renders the VirtualMachineInstance object. It never talks to the
// API server, so it is directly unit-testable.
func buildVMI(opts vmiOptions) *unstructured.Unstructured {
	cpuCores := parseCpuCores(opts.CPU)

	limits := map[string]interface{}{
		"cpu":    opts.CPU,
		"memory": opts.RAM,
	}
	requests := map[string]interface{}{
		"cpu":    opts.CPU,
		"memory": opts.RAM,
	}
	var gpus []interface{}
	if opts.GPU != "" {
		limits["nvidia.com/gpu"] = opts.GPU
		requests["nvidia.com/gpu"] = opts.GPU
		gpus = []interface{}{
			map[string]interface{}{
				"name":       "gpu1",
				"deviceName": "nvidia.com/gpu",
			},
		}
	}

	devices := map[string]interface{}{
		"disks": []interface{}{
			map[string]interface{}{
				"name": "containerdisk",
				"disk": map[string]interface{}{"bus": "virtio"},
			},
			map[string]interface{}{
				"name": "cloudinitdisk",
				"disk": map[string]interface{}{"bus": "virtio"},
			},
		},
	}
	if opts.GPU != "" {
		devices["gpus"] = gpus
	}

	labels := map[string]interface{}{}
	for k, v := range opts.Labels {
		labels[k] = v
	}

	metadata := map[string]interface{}{
		"name":      opts.Name,
		"namespace": opts.Namespace,
		"labels":    labels,
		"ownerReferences": []interface{}{
			map[string]interface{}{
				"apiVersion":         opts.OwnerRef.APIVersion,
				"kind":               opts.OwnerRef.Kind,
				"name":               opts.OwnerRef.Name,
				"uid":                string(opts.OwnerRef.UID),
				"controller":         *opts.OwnerRef.Controller,
				"blockOwnerDeletion": *opts.OwnerRef.BlockOwnerDeletion,
			},
		},
	}
	if len(opts.Annotations) > 0 {
		annotations := map[string]interface{}{}
		for k, v := range opts.Annotations {
			annotations[k] = v
		}
		metadata["annotations"] = annotations
	}

	vmi := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata":   metadata,
			"spec": map[string]interface{}{
				"domain": map[string]interface{}{
					"cpu": map[string]interface{}{
						"cores": int64(cpuCores),
					},
					"resources": map[string]interface{}{
						"requests": requests,
						"limits":   limits,
					},
					"devices": devices,
				},
				"volumes": []interface{}{
					map[string]interface{}{
						"name": "containerdisk",
						"containerDisk": map[string]interface{}{
							"image": opts.Image,
						},
					},
					map[string]interface{}{
						"name": "cloudinitdisk",
						"cloudInitNoCloud": map[string]interface{}{
							// "secretRef" is the wire name of KubeVirt's
							// UserDataSecretRef field - the Go field name is
							// not the JSON key, and an unknown key here is
							// silently pruned, leaving the webhook to reject
							// the volume for having no userdata source at all.
							"secretRef": map[string]interface{}{
								"name": opts.CloudInitSecretName,
							},
						},
					},
				},
			},
		},
	}

	if opts.PriorityClassName != "" {
		_ = unstructured.SetNestedField(vmi.Object, opts.PriorityClassName, "spec", "priorityClassName")
	}

	return vmi
}

var secretGVR = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}

// ensureAgentCredentialSecretFor fetches the target's per-VM agent credential
// Secret, creating it with a fresh random value the first time (mirrors the
// existing "generate once, when empty" vncToken pattern). The value is
// stable across reconciles once created. Shared by SessionController and
// BatchController - the wire shape (Secret name, labels, stringData key) must
// stay identical for both, since internal/api/agent_handler.go reads it back
// without caring which controller created it.
func ensureAgentCredentialSecretFor(ctx context.Context, client dynamic.Interface, namespace, name string, ownerRef metav1.OwnerReference) (string, error) {
	secretName := name + AgentCredentialSecretSuffix

	existing, err := client.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err == nil {
		val := SecretValue(*existing)
		if val != "" {
			return val, nil
		}
		// Empty existing secret: delete it to force recreation in the next block.
		_ = client.Resource(secretGVR).Namespace(namespace).Delete(ctx, secretName, metav1.DeleteOptions{})
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("failed to get agent credential secret %s/%s: %w", namespace, secretName, err)
	}

	value, genErr := generateRandomToken()
	if genErr != nil {
		return "", fmt.Errorf("failed to generate agent credential: %w", genErr)
	}

	secretObj := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      secretName,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"vdi.corp.internal/secret-type": "agent-credential",
				},
				"ownerReferences": []interface{}{
					map[string]interface{}{
						"apiVersion":         ownerRef.APIVersion,
						"kind":               ownerRef.Kind,
						"name":               ownerRef.Name,
						"uid":                string(ownerRef.UID),
						"controller":         true,
						"blockOwnerDeletion": true,
					},
				},
			},
			"stringData": map[string]interface{}{
				"value": value,
			},
			"type": "Opaque",
		},
	}

	if _, err := client.Resource(secretGVR).Namespace(namespace).Create(ctx, secretObj, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			existing, getErr := client.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
			if getErr != nil {
				return "", fmt.Errorf("failed to get agent credential secret after create race: %w", getErr)
			}
			return SecretValue(*existing), nil
		}
		return "", fmt.Errorf("failed to create agent credential secret %s/%s: %w", namespace, secretName, err)
	}

	return value, nil
}

// SelkiesMasterSecretSuffix names the per-session Secret holding the Selkies
// master token. Kept separate from user secrets (own secret-type label) so it
// is never swept into the user-secret projection loop, and never written to
// VdiSession.status.
const SelkiesMasterSecretSuffix = "-selkies-master"

// ensureSelkiesMasterSecretFor crée (une fois) le secret maître Selkies de la
// session. Jamais dans status : seuls le backend et l'agent (heartbeat) le
// lisent.
func ensureSelkiesMasterSecretFor(ctx context.Context, client dynamic.Interface, namespace, name string, ownerRef metav1.OwnerReference) (string, error) {
	secretName := name + SelkiesMasterSecretSuffix

	existing, err := client.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err == nil {
		val := SecretValue(*existing)
		if val != "" {
			return val, nil
		}
		// Empty existing secret: delete it to force recreation in the next block.
		_ = client.Resource(secretGVR).Namespace(namespace).Delete(ctx, secretName, metav1.DeleteOptions{})
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("failed to get selkies master secret %s/%s: %w", namespace, secretName, err)
	}

	value, genErr := generateRandomToken()
	if genErr != nil {
		return "", fmt.Errorf("failed to generate selkies master token: %w", genErr)
	}

	secretObj := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      secretName,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"vdi.corp.internal/secret-type": "selkies-master",
				},
				"ownerReferences": []interface{}{
					map[string]interface{}{
						"apiVersion":         ownerRef.APIVersion,
						"kind":               ownerRef.Kind,
						"name":               ownerRef.Name,
						"uid":                string(ownerRef.UID),
						"controller":         true,
						"blockOwnerDeletion": true,
					},
				},
			},
			"stringData": map[string]interface{}{
				"value": value,
			},
			"type": "Opaque",
		},
	}

	if _, err := client.Resource(secretGVR).Namespace(namespace).Create(ctx, secretObj, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			existing, getErr := client.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
			if getErr != nil {
				return "", fmt.Errorf("failed to get selkies master secret after create race: %w", getErr)
			}
			return SecretValue(*existing), nil
		}
		return "", fmt.Errorf("failed to create selkies master secret %s/%s: %w", namespace, secretName, err)
	}

	return value, nil
}

// ensureCloudInitSecretFor creates the target's cloud-init Secret, or updates
// it when the rendered userData changed. Updating a Secret behind an
// already-running VMI is a no-op for that VMI - KubeVirt materializes the
// NoCloud disk when the virt-launcher pod starts - so the new content takes
// effect on the next start. Shared by SessionController and BatchController.
func ensureCloudInitSecretFor(ctx context.Context, client dynamic.Interface, namespace, name string, ownerRef metav1.OwnerReference, userData string) (string, error) {
	secretName := name + CloudInitSecretSuffix

	secretObj := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      secretName,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"vdi.corp.internal/secret-type": "cloud-init",
					"vdi.corp.internal/session":     name,
				},
				"ownerReferences": []interface{}{
					map[string]interface{}{
						"apiVersion":         ownerRef.APIVersion,
						"kind":               ownerRef.Kind,
						"name":               ownerRef.Name,
						"uid":                string(ownerRef.UID),
						"controller":         true,
						"blockOwnerDeletion": true,
					},
				},
			},
			"stringData": map[string]interface{}{
				cloudInitSecretKey: userData,
			},
			"type": "Opaque",
		},
	}

	existing, err := client.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err == nil {
		if cloudInitSecretUserData(*existing) == userData {
			return secretName, nil
		}
		secretObj.SetResourceVersion(existing.GetResourceVersion())
		if _, err := client.Resource(secretGVR).Namespace(namespace).Update(ctx, secretObj, metav1.UpdateOptions{}); err != nil {
			return "", fmt.Errorf("failed to update cloud-init secret %s/%s: %w", namespace, secretName, err)
		}
		return secretName, nil
	}
	if !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("failed to get cloud-init secret %s/%s: %w", namespace, secretName, err)
	}

	if _, err := client.Resource(secretGVR).Namespace(namespace).Create(ctx, secretObj, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Lost a create race with another reconcile - the winner wrote the
			// same rendered userData, so the existing object is already correct.
			return secretName, nil
		}
		return "", fmt.Errorf("failed to create cloud-init secret %s/%s: %w", namespace, secretName, err)
	}

	return secretName, nil
}

// EnsureUserHomeDir creates <nfsMountPath>/users/<username> (0750, chown
// uid:gid) if absent, copying skelPath when provided. Shared by the session
// and batch controllers: a batch job can be the very first thing a user
// submits, before any VdiSession ever existed.
//
// skelPath is plumbed all the way from SessionController.SkelPath /
// BatchController.SkelPath, but neither cmd/server/main.go's
// NewSessionController nor NewBatchController call site ever sets it today -
// in production this parameter is always "" and the skeleton-copy step below
// never runs. It exists for callers (tests, a future config flag) that do
// set it explicitly.
func EnsureUserHomeDir(nfsMountPath, username string, uid, gid int, skelPath string) error {
	if _, ok := security.SanitizeUsername(username); !ok {
		return fmt.Errorf("invalid userID: not a filesystem-safe username")
	}

	userHome := filepath.Join(nfsMountPath, "users", username)

	// Check if it exists
	if _, err := os.Stat(userHome); err == nil {
		return nil // already exists
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to check user home directory: %w", err)
	}

	// Create directory with 0750 permissions
	if err := os.MkdirAll(userHome, 0750); err != nil {
		return fmt.Errorf("failed to create user home directory: %w", err)
	}

	var success bool
	defer func() {
		if !success {
			_ = os.RemoveAll(userHome)
		}
	}()

	// Copy templates from skelPath if it exists
	if skelPath != "" {
		if _, err := os.Stat(skelPath); err == nil {
			if err := copyDir(skelPath, userHome); err != nil {
				return fmt.Errorf("failed to copy skeleton files: %w", err)
			}
		}
	}

	// NFS enforces standard uid/gid-based permissions server-side, so the
	// export is simply owned by the user's real uid/gid - no virtiofsd
	// group-write workaround needed.
	if err := chownRecursive(userHome, uid, gid); err != nil {
		return fmt.Errorf("failed to chown user home directory: %w", err)
	}

	success = true
	return nil
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0750)
		}
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				return err
			}
			return os.Symlink(linkTarget, target)
		}
		return copyFile(p, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	stat, err := in.Stat()
	if err != nil {
		return err
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, stat.Mode().Perm())
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

func chownRecursive(path string, uid, gid int) error {
	isRoot := os.Getuid() == 0

	return filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !isRoot {
			return nil
		}
		return os.Lchown(p, uid, gid) // Finding 13
	})
}
