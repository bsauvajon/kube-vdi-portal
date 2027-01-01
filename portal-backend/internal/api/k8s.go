package api

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"kube-vdi/backend/internal/security"
)

// DynamicClient holds the dynamic client interface for CRD management.
var DynamicClient dynamic.Interface

// Clientset holds the standard typed Kubernetes clientset.
var Clientset *kubernetes.Clientset

// RestConfig holds the raw REST config, needed for APIs (e.g. pod exec)
// that the dynamic/typed clients don't expose directly.
var RestConfig *rest.Config

// HashUserNamespace hashes the userId to a safe Kubernetes namespace name.
func HashUserNamespace(userId string) string {
	return security.HashUserNamespace(userId)
}

// InitK8sClient initializes the Kubernetes client.
func InitK8sClient() {
	var config *rest.Config
	var err error

	// 1. Try KUBECONFIG env var
	kubeconfigEnv := os.Getenv("KUBECONFIG")
	if kubeconfigEnv != "" {
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfigEnv)
		if err == nil {
			log.Printf("Successfully loaded Kubernetes config from KUBECONFIG env: %s", kubeconfigEnv)
		}
	}

	// 2. Try default local ~/.kube/config
	if config == nil {
		home, homeErr := os.UserHomeDir()
		if homeErr == nil {
			kubeconfig := filepath.Join(home, ".kube", "config")
			if _, errExists := os.Stat(kubeconfig); errExists == nil {
				config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
				if err == nil {
					log.Printf("Successfully loaded Kubernetes config from %s", kubeconfig)
				}
			}
		}
	}

	// 3. Fall back to In-Cluster configuration
	if config == nil {
		config, err = rest.InClusterConfig()
		if err == nil {
			log.Println("Successfully loaded Kubernetes In-Cluster config.")
		}
	}

	// If no config could be loaded, warn and run in mock fallback mode
	if config == nil {
		log.Println("Warning: no Kubernetes configuration could be resolved. Backend will run in fallback mock mode.")
		return
	}

	config.QPS = 100.0
	config.Burst = 200

	// Create dynamic client
	DynamicClient, err = dynamic.NewForConfig(config)
	if err != nil {
		log.Printf("Warning: failed to build dynamic clientset: %v. Backend will run in fallback mock mode.", err)
		return
	}

	// Create standard typed clientset
	Clientset, err = kubernetes.NewForConfig(config)
	if err != nil {
		log.Printf("Warning: failed to build standard clientset: %v.", err)
	}

	RestConfig = config

	log.Println("Connected successfully to Kubernetes API server.")
}

// EnsureNamespace ensures that a namespace exists, creating it if it does not.
// It labels the namespace with the owner's username if provided.
func EnsureNamespace(ctx context.Context, name string, owner string) error {
	if DynamicClient == nil {
		return nil
	}

	nsGVR := schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "namespaces",
	}

	// Try to get it first
	existing, err := DynamicClient.Resource(nsGVR).Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		labels, _, _ := unstructured.NestedStringMap(existing.Object, "metadata", "labels")
		if labels == nil {
			labels = make(map[string]string)
		}
		if owner != "" && labels["vdi.corp.internal/owner"] != owner {
			labels["vdi.corp.internal/owner"] = owner
			_ = unstructured.SetNestedStringMap(existing.Object, labels, "metadata", "labels")
			_, _ = DynamicClient.Resource(nsGVR).Update(ctx, existing, metav1.UpdateOptions{})
		}
		if err := EnsureRBAC(ctx, name); err != nil {
			return err
		}
		if err := EnsureNetworkPolicies(ctx, name); err != nil {
			return err
		}
		return ensureUserHomeVolume(ctx, name, owner)
	}

	// Proceed to creation only if the error is a NotFound error
	if !errors.IsNotFound(err) {
		return err
	}

	labels := make(map[string]interface{})
	if owner != "" {
		labels["vdi.corp.internal/owner"] = owner
	}

	// If it doesn't exist, create it
	ns := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Namespace",
			"metadata": map[string]interface{}{
				"name":   name,
				"labels": labels,
			},
		},
	}

	_, err = DynamicClient.Resource(nsGVR).Create(ctx, ns, metav1.CreateOptions{})
	nsCreated := err == nil

	if err != nil && !errors.IsAlreadyExists(err) {
		return err
	}

	if err := EnsureRBAC(ctx, name); err != nil {
		if nsCreated {
			_ = DynamicClient.Resource(nsGVR).Delete(ctx, name, metav1.DeleteOptions{})
		}
		return err
	}

	err = EnsureNetworkPolicies(ctx, name)
	if err != nil {
		if nsCreated {
			_ = DynamicClient.Resource(nsGVR).Delete(ctx, name, metav1.DeleteOptions{})
		}
		return err
	}

	if err := ensureUserHomeVolume(ctx, name, owner); err != nil {
		if nsCreated {
			_ = DynamicClient.Resource(nsGVR).Delete(ctx, name, metav1.DeleteOptions{})
		}
		pvGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}
		pvName := fmt.Sprintf("juicefs-pv-%s", name)
		_ = DynamicClient.Resource(pvGVR).Delete(ctx, pvName, metav1.DeleteOptions{})
		return err
	}

	return nil
}

// backendServiceAccountNamespace is the namespace the portal-backend ServiceAccount
// runs in, matching the subject namespace in deploy/production/rbac.yaml.
const backendServiceAccountNamespace = "kube-vdi"

// namespacedClusterRoleName is the ClusterRole holding namespace-scoped rules
// (pods, secrets, kubevirt VMs, vdi CRDs, ...). It is never bound cluster-wide;
// EnsureRBAC binds it per-namespace via a RoleBinding so the backend only ever
// gets those permissions inside vdi-<hash> namespaces it actually manages.
const namespacedClusterRoleName = "kube-vdi-portal-backend-namespaced"

// EnsureRBAC grants the portal-backend ServiceAccount the namespaced permissions it
// needs inside the given user namespace, by binding the shared
// kube-vdi-portal-backend-namespaced ClusterRole via a namespace-local RoleBinding.
// This keeps secrets/pods/jobs access scoped to vdi-<hash> namespaces instead of
// requiring a cluster-wide ClusterRoleBinding.
func EnsureRBAC(ctx context.Context, namespace string) error {
	if DynamicClient == nil {
		return nil
	}

	// 1. Ensure RoleBinding exists first — creating the Kaniko ServiceAccount
	// below needs the "serviceaccounts" grant from namespacedClusterRoleName,
	// which is only in effect in this namespace once this binding exists.
	rbGVR := schema.GroupVersionResource{
		Group:    "rbac.authorization.k8s.io",
		Version:  "v1",
		Resource: "rolebindings",
	}

	rbName := "kube-vdi-portal-backend"

	if _, err := DynamicClient.Resource(rbGVR).Namespace(namespace).Get(ctx, rbName, metav1.GetOptions{}); err != nil {
		if !errors.IsNotFound(err) {
			return err
		}

		rb := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "RoleBinding",
				"metadata": map[string]interface{}{
					"name":      rbName,
					"namespace": namespace,
					"labels": map[string]interface{}{
						"app.kubernetes.io/name":    "portal-backend",
						"app.kubernetes.io/part-of": "kube-vdi",
					},
				},
				"roleRef": map[string]interface{}{
					"apiGroup": "rbac.authorization.k8s.io",
					"kind":     "ClusterRole",
					"name":     namespacedClusterRoleName,
				},
				"subjects": []interface{}{
					map[string]interface{}{
						"kind":      "ServiceAccount",
						"name":      "portal-backend",
						"namespace": backendServiceAccountNamespace,
					},
				},
			},
		}

		if _, err := DynamicClient.Resource(rbGVR).Namespace(namespace).Create(ctx, rb, metav1.CreateOptions{}); err != nil && !errors.IsAlreadyExists(err) {
			return err
		}
	}

	// 2. Ensure Kaniko ServiceAccount exists in the namespace if configured
	kanikoSA := os.Getenv("KANIKO_SERVICE_ACCOUNT")
	if kanikoSA == "" {
		kanikoSA = "kaniko-builder"
	}
	saGVR := schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "serviceaccounts",
	}
	sa := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "ServiceAccount",
			"metadata": map[string]interface{}{
				"name":      kanikoSA,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"app.kubernetes.io/name":    "portal-backend",
					"app.kubernetes.io/part-of": "kube-vdi",
				},
			},
		},
	}
	// The RoleBinding created above is what authorizes this Create, but the
	// apiserver's RBAC authorizer refreshes its cache asynchronously: for a few
	// hundred milliseconds after the binding lands, this call still comes back
	// Forbidden. Retry on Forbidden only — every other error is terminal.
	err := retryOnForbidden(ctx, func() error {
		_, err := DynamicClient.Resource(saGVR).Namespace(namespace).Create(ctx, sa, metav1.CreateOptions{})
		if err != nil && !errors.IsAlreadyExists(err) {
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to ensure Kaniko ServiceAccount %s in namespace %s: %w", kanikoSA, namespace, err)
	}

	return nil
}

// rbacPropagationBackoff is the per-attempt wait before retrying a call that a
// freshly created RoleBinding should have authorized. Cumulative worst case is
// ~3.1s, well inside the 5s request timeouts the handlers use.
var rbacPropagationBackoff = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond, 1600 * time.Millisecond}

// retryOnForbidden runs fn, retrying only while it returns a Forbidden error,
// to absorb the apiserver's RBAC authorizer cache lag after a RoleBinding
// create. It returns the last error once the attempts are exhausted, so a
// genuinely missing grant still surfaces as Forbidden rather than as a timeout.
func retryOnForbidden(ctx context.Context, fn func() error) error {
	err := fn()
	for _, backoff := range rbacPropagationBackoff {
		if !errors.IsForbidden(err) || ctx.Err() != nil {
			return err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		err = fn()
	}
	return err
}

func getJuiceFSSecretNamespace() string {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		if data, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
			ns = strings.TrimSpace(string(data))
		}
	}
	if ns == "" {
		ns = "kube-vdi"
	}
	return ns
}

func getUserHomeStorageSize() string {
	size := os.Getenv("USER_HOME_STORAGE_SIZE")
	if size == "" {
		size = "10Ti"
	}
	return size
}

// ensureUserHomeVolume provisions the per-user JuiceFS-backed PersistentVolume and its
// fixed-name "user-home" PersistentVolumeClaim inside the given namespace, idempotently.
// The PV is scoped to the user's home subdirectory via mountOptions (subdir=users/<userId>);
// isolation lives entirely at mount time, never via a per-user JuiceFS filesystem.
// Must run unconditionally on every EnsureNamespace call (including the already-exists
// branch), not just on first namespace creation, so pre-existing namespaces get bootstrapped too.
func ensureUserHomeVolume(ctx context.Context, namespace, userId string) error {
	if DynamicClient == nil {
		return nil
	}

	pvGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}
	pvcGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}

	pvName := fmt.Sprintf("juicefs-pv-%s", namespace)
	secretNamespace := getJuiceFSSecretNamespace()
	storageSize := getUserHomeStorageSize()

	if existingPV, err := DynamicClient.Resource(pvGVR).Get(ctx, pvName, metav1.GetOptions{}); err == nil {
		// PV already exists; check if status phase is Released
		phase, _, _ := unstructured.NestedString(existingPV.Object, "status", "phase")
		if phase == "Released" {
			// Clear spec.claimRef to make the PV "Available" again
			unstructured.RemoveNestedField(existingPV.Object, "spec", "claimRef")
			_, err = DynamicClient.Resource(pvGVR).Update(ctx, existingPV, metav1.UpdateOptions{})
			if err != nil {
				return fmt.Errorf("failed to reclaim released PV: %w", err)
			}
		}
	} else if !errors.IsNotFound(err) {
		return err
	} else {
		pv := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "v1",
				"kind":       "PersistentVolume",
				"metadata": map[string]interface{}{
					"name": pvName,
					"labels": map[string]interface{}{
						"app.kubernetes.io/name":    "portal-backend",
						"app.kubernetes.io/part-of": "kube-vdi",
					},
				},
				"spec": map[string]interface{}{
					"capacity": map[string]interface{}{
						"storage": storageSize,
					},
					"volumeMode":                    "Filesystem",
					"accessModes":                   []interface{}{"ReadWriteMany"},
					"persistentVolumeReclaimPolicy": "Retain",
					"storageClassName":              "",
					"mountOptions":                  []interface{}{fmt.Sprintf("subdir=users/%s", userId), "prefix-internal"},
					"csi": map[string]interface{}{
						"driver":       "csi.juicefs.com",
						"volumeHandle": pvName,
						"fsType":       "juicefs",
						"nodePublishSecretRef": map[string]interface{}{
							"name":      "juicefs-secret",
							"namespace": secretNamespace,
						},
					},
				},
			},
		}
		if _, err := DynamicClient.Resource(pvGVR).Create(ctx, pv, metav1.CreateOptions{}); err != nil && !errors.IsAlreadyExists(err) {
			return err
		}
	}

	if _, err := DynamicClient.Resource(pvcGVR).Namespace(namespace).Get(ctx, userHomeClaimName, metav1.GetOptions{}); err == nil {
		return nil
	} else if !errors.IsNotFound(err) {
		return err
	}

	pvc := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "PersistentVolumeClaim",
			"metadata": map[string]interface{}{
				"name":      userHomeClaimName,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"app.kubernetes.io/name":    "portal-backend",
					"app.kubernetes.io/part-of": "kube-vdi",
				},
			},
			"spec": map[string]interface{}{
				"accessModes":      []interface{}{"ReadWriteMany"},
				"storageClassName": "",
				"volumeName":       pvName,
				"resources": map[string]interface{}{
					"requests": map[string]interface{}{
						"storage": storageSize,
					},
				},
			},
		},
	}

	_, err := DynamicClient.Resource(pvcGVR).Namespace(namespace).Create(ctx, pvc, metav1.CreateOptions{})
	if err != nil && !errors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// workloadClusterGVR mirrors controllers.WorkloadClusterGVR (kept local to
// avoid an internal/api -> internal/controllers import for one constant).
var workloadClusterGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdiworkloadclusters",
}

// crossClusterEgressRule returns the egress rule admitting guest VMI traffic
// to the portal backend's host in cross-cluster mode. The backend no longer
// runs as an in-cluster pod there (AD-2), so the podSelector-based "portal
// backend" egress rule below never matches it - the guest's heartbeat leg
// (internal/agent/heartbeat) would be silently dropped without this ipBlock,
// which is exactly what leaves the Selkies desktop never started (the config
// apply is only invoked from a successful heartbeat response). Resolution mirrors
// session_controller.go's resolveAPIBase: only a single, unambiguous
// VdiWorkloadCluster.spec.backendURL yields a rule; any other case (none,
// several) returns nil rather than guessing.
func crossClusterEgressRule(ctx context.Context) []interface{} {
	if !CrossClusterModeEnabled() || DynamicClient == nil {
		return nil
	}

	list, err := DynamicClient.Resource(workloadClusterGVR).List(ctx, metav1.ListOptions{})
	if err != nil || list == nil {
		return nil
	}

	found := ""
	for _, item := range list.Items {
		backendURL, ok, _ := unstructured.NestedString(item.Object, "spec", "backendURL")
		if !ok || backendURL == "" {
			continue
		}
		if found != "" {
			return nil
		}
		found = backendURL
	}
	if found == "" {
		return nil
	}

	parsed, err := url.Parse(found)
	if err != nil || parsed.Hostname() == "" {
		return nil
	}

	port := int64(443)
	if parsed.Port() != "" {
		if p, err := strconv.ParseInt(parsed.Port(), 10, 32); err == nil {
			port = p
		}
	} else if parsed.Scheme == "http" {
		port = 80
	}

	return []interface{}{
		map[string]interface{}{
			"ports": []interface{}{
				map[string]interface{}{
					"protocol": "TCP",
					"port":     port,
				},
			},
			"to": []interface{}{
				map[string]interface{}{
					"ipBlock": map[string]interface{}{
						"cidr": parsed.Hostname() + "/32",
					},
				},
			},
		},
	}
}

// nfsEgressRules returns the egress rule admitting guest VMI traffic to the
// NFS server, if configured and NfsServerAddr is a literal IP. Guest kernel
// NFS mounts go straight from the VMI pod to the NFS server over the pod
// network, bypassing the portal-backend pod entirely, so the zero-trust
// policy's existing "portal backend only" egress whitelist doesn't cover
// this path - it needs its own explicit rule.
//
// A vanilla NetworkPolicy's ipBlock.cidr only accepts a literal IP/CIDR,
// never a DNS name, so when NfsServerAddr is a hostname (e.g. a Kubernetes
// Service DNS name) this returns nil and the rule is instead provided by
// ensureNfsCiliumEgressPolicy's Cilium toFQDNs egress rule.
func nfsEgressRules() []interface{} {
	if NfsServerAddr == "" || net.ParseIP(NfsServerAddr) == nil {
		return nil
	}
	return []interface{}{
		map[string]interface{}{
			"ports": []interface{}{
				map[string]interface{}{
					"protocol": "TCP",
					"port":     int64(2049),
				},
			},
			"to": []interface{}{
				map[string]interface{}{
					"ipBlock": map[string]interface{}{
						"cidr": NfsServerAddr + "/32",
					},
				},
			},
		},
	}
}

// EnsureNetworkPolicies ensures that the zero-trust NetworkPolicies are applied in the user namespace.
func EnsureNetworkPolicies(ctx context.Context, namespace string) error {
	if DynamicClient == nil {
		return nil
	}

	npGVR := schema.GroupVersionResource{
		Group:    "networking.k8s.io",
		Version:  "v1",
		Resource: "networkpolicies",
	}

	// Ingress whitelist: in same-cluster deployments the portal-backend pod
	// dials the VM directly, so it must be admitted. In cross-cluster mode
	// (Task 2/3/4's CrossClusterModeEnabled flag — kept in sync with that
	// gate here) the portal backend never reaches this namespace directly;
	// only the kube-vdi-workload-agent pod (deploy/kube-vdi-workload-agent,
	// Task 6) dials in locally on the backend's behalf, so it replaces the
	// portal-backend pod in this whitelist instead of being added alongside
	// it.
	ingressNamespaceValues := []interface{}{"default", "kube-vdi"}
	ingressPodNameValues := []interface{}{"kube-vdi-portal", "portal-backend", "portal"}
	if CrossClusterModeEnabled() {
		ingressNamespaceValues = []interface{}{"kube-vdi-workload-agent"}
		ingressPodNameValues = []interface{}{"kube-vdi-workload-agent"}
	}

	// Define zero-trust NetworkPolicy with strict default-deny ingress/egress,
	// whitelisting only local DNS resolution and the portal proxy.
	np := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]interface{}{
				"name":      "zero-trust-isolation",
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"podSelector": map[string]interface{}{
					"matchExpressions": []interface{}{
						map[string]interface{}{
							"key":      "vdi.corp.internal/type",
							"operator": "NotIn",
							"values":   []interface{}{"kaniko-build"},
						},
					},
				},
				"policyTypes": []interface{}{"Ingress", "Egress"},
				"ingress": []interface{}{
					map[string]interface{}{
						"from": []interface{}{
							map[string]interface{}{
								"namespaceSelector": map[string]interface{}{
									"matchExpressions": []interface{}{
										map[string]interface{}{
											"key":      "kubernetes.io/metadata.name",
											"operator": "In",
											"values":   ingressNamespaceValues,
										},
									},
								},
								"podSelector": map[string]interface{}{
									"matchExpressions": []interface{}{
										map[string]interface{}{
											"key":      "app.kubernetes.io/name",
											"operator": "In",
											"values":   ingressPodNameValues,
										},
									},
								},
							},
						},
					},
				},
				"egress": append([]interface{}{
					// 1. Allow DNS queries only to kube-dns in kube-system (prevents DNS tunneling)
					map[string]interface{}{
						"ports": []interface{}{
							map[string]interface{}{
								"protocol": "UDP",
								"port":     int64(53),
							},
							map[string]interface{}{
								"protocol": "TCP",
								"port":     int64(53),
							},
						},
						"to": []interface{}{
							map[string]interface{}{
								"namespaceSelector": map[string]interface{}{
									"matchLabels": map[string]interface{}{
										"kubernetes.io/metadata.name": "kube-system",
									},
								},
								"podSelector": map[string]interface{}{
									"matchLabels": map[string]interface{}{
										"k8s-app": "kube-dns",
									},
								},
							},
						},
					},
					// 2. Allow communication to portal backend and mirroring registries in management namespaces
					// restricted to portal pods.
					map[string]interface{}{
						"to": []interface{}{
							map[string]interface{}{
								"namespaceSelector": map[string]interface{}{
									"matchExpressions": []interface{}{
										map[string]interface{}{
											"key":      "kubernetes.io/metadata.name",
											"operator": "In",
											"values":   []interface{}{"default", "kube-vdi"},
										},
									},
								},
								"podSelector": map[string]interface{}{
									"matchExpressions": []interface{}{
										map[string]interface{}{
											"key":      "app.kubernetes.io/name",
											"operator": "In",
											"values":   []interface{}{"kube-vdi-portal", "portal-backend", "portal"},
										},
									},
								},
							},
						},
					},
				}, append(nfsEgressRules(), crossClusterEgressRule(ctx)...)...),
			},
		},
	}

	existing, err := DynamicClient.Resource(npGVR).Namespace(namespace).Get(ctx, "zero-trust-isolation", metav1.GetOptions{})
	if err == nil {
		existing.Object["spec"] = np.Object["spec"]
		_, err = DynamicClient.Resource(npGVR).Namespace(namespace).Update(ctx, existing, metav1.UpdateOptions{})
	} else if errors.IsNotFound(err) {
		_, err = DynamicClient.Resource(npGVR).Namespace(namespace).Create(ctx, np, metav1.CreateOptions{})
	}
	if err != nil {
		return err
	}

	if NfsServerAddr != "" && net.ParseIP(NfsServerAddr) == nil {
		if err := ensureNfsCiliumEgressPolicy(ctx, namespace); err != nil {
			// Best-effort: clusters without Cilium (CiliumNetworkPolicy CRD
			// absent) can't express a DNS-based egress rule at all, and failing
			// namespace provisioning over this would be worse than the
			// (pre-existing) fail-open on this one path.
			log.Printf("Warning: could not apply Cilium NFS egress policy in namespace %s (Cilium not installed?): %v", namespace, err)
		}
	}

	return nil
}

var ciliumNpGVR = schema.GroupVersionResource{
	Group:    "cilium.io",
	Version:  "v2",
	Resource: "ciliumnetworkpolicies",
}

// parseK8sServiceFQDN extracts the Service name and namespace from a
// standard in-cluster Service DNS name (<name>.<namespace>.svc.cluster.local
// or the shorter <name>.<namespace>.svc form).
func parseK8sServiceFQDN(fqdn string) (svcName, svcNamespace string, ok bool) {
	parts := strings.Split(fqdn, ".")
	if len(parts) >= 3 && parts[2] == "svc" {
		return parts[0], parts[1], true
	}
	return "", "", false
}

// ensureNfsCiliumEgressPolicy applies a CiliumNetworkPolicy granting guest
// VMI pods egress to the NFS server pod, keyed off its stable Kubernetes
// Service name/namespace rather than a literal/resolved IP that would break
// if the NFS server's IP ever changed. This uses toEndpoints with the
// Service's conventional `app: <name>` pod label instead of toFQDNs or
// toServices: toFQDNs resolves the Service's DNS name to its ClusterIP and
// allowlists that virtual IP as if it were an external destination, which
// doesn't match Cilium's own pod identity for in-cluster ClusterIPs; and
// this cluster runs without Cilium's kube-proxy-replacement (NAT is done by
// iptables-mode kube-proxy), so Cilium never observes the Service-to-pod
// translation and toServices never matches either. toEndpoints selects the
// backing pod directly by label, independent of both mechanisms.
func ensureNfsCiliumEgressPolicy(ctx context.Context, namespace string) error {
	svcName, svcNamespace, ok := parseK8sServiceFQDN(NfsServerAddr)
	if !ok {
		return fmt.Errorf("NfsServerAddr %q is not a Kubernetes Service FQDN (expected <name>.<namespace>.svc.cluster.local)", NfsServerAddr)
	}

	cnp := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata": map[string]interface{}{
				"name":      "nfs-egress-dns",
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"endpointSelector": map[string]interface{}{
					"matchExpressions": []interface{}{
						map[string]interface{}{
							"key":      "vdi.corp.internal/type",
							"operator": "NotIn",
							"values":   []interface{}{"kaniko-build"},
						},
					},
				},
				"egress": []interface{}{
					map[string]interface{}{
						"toEndpoints": []interface{}{
							map[string]interface{}{
								"matchLabels": map[string]interface{}{
									"k8s:io.kubernetes.pod.namespace": "kube-system",
									"k8s-app":                         "kube-dns",
								},
							},
						},
						"toPorts": []interface{}{
							map[string]interface{}{
								"ports": []interface{}{
									map[string]interface{}{
										"port":     "53",
										"protocol": "ANY",
									},
								},
								"rules": map[string]interface{}{
									"dns": []interface{}{
										map[string]interface{}{
											"matchPattern": "*",
										},
									},
								},
							},
						},
					},
					map[string]interface{}{
						"toEndpoints": []interface{}{
							map[string]interface{}{
								"matchLabels": map[string]interface{}{
									"k8s:io.kubernetes.pod.namespace": svcNamespace,
									"app":                             svcName,
								},
							},
						},
						"toPorts": []interface{}{
							map[string]interface{}{
								"ports": []interface{}{
									map[string]interface{}{
										"port":     "2049",
										"protocol": "TCP",
									},
								},
							},
						},
					},
				},
			},
		},
	}

	existing, err := DynamicClient.Resource(ciliumNpGVR).Namespace(namespace).Get(ctx, "nfs-egress-dns", metav1.GetOptions{})
	if err == nil {
		existing.Object["spec"] = cnp.Object["spec"]
		_, err = DynamicClient.Resource(ciliumNpGVR).Namespace(namespace).Update(ctx, existing, metav1.UpdateOptions{})
		return err
	} else if errors.IsNotFound(err) {
		_, err = DynamicClient.Resource(ciliumNpGVR).Namespace(namespace).Create(ctx, cnp, metav1.CreateOptions{})
		return err
	}
	return err
}
