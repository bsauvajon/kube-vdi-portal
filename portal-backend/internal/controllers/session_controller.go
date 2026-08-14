package controllers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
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
	sigyaml "sigs.k8s.io/yaml"

	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// imagePullFailureGracePeriod debounces image-pull-failure detection (Story 1.8 AC2):
// ErrImagePull/ImagePullBackOff can appear transiently during a normal,
// eventually-successful pull/retry, so a VMI must have existed for at least this long
// before its Synchronized condition is trusted as a genuine, persistent failure.
const imagePullFailureGracePeriod = 60 * time.Second

// detectImagePullFailure reports whether a VMI's status.conditions expose a
// documented, stable image-pull failure signal. KubeVirt propagates the
// virt-launcher pod's ErrImagePull/ImagePullBackOff container-waiting reason up to
// the VMI as a "Synchronized" condition (status=False, reason=ErrImagePull|
// ImagePullBackOff) - see kubevirt/kubevirt#6078. This has been stable since
// KubeVirt v0.45 and is present in all current v1.x releases (documented in
// kubevirt.io's VirtualMachineStuckInUnhealthyState / KubeVirtVMStuckInErrorState
// monitoring runbooks), so no virt-launcher Pod-inspection fallback is needed
// (Task 1 spike, Story 1.8 AC2).
func detectImagePullFailure(vmi *unstructured.Unstructured) bool {
	if vmi == nil {
		return false
	}
	created := vmi.GetCreationTimestamp()
	if created.IsZero() {
		// Treat uninitialized creation timestamp as just created (Finding 11)
		created = metav1.Now()
	}
	if time.Since(created.Time) < imagePullFailureGracePeriod {
		return false
	}
	conditions, found, _ := unstructured.NestedSlice(vmi.Object, "status", "conditions")
	if !found {
		return false
	}
	for _, c := range conditions {
		condMap, ok := c.(map[string]interface{})
		if !ok {
			continue
		}
		if condMap["type"] != "Synchronized" {
			continue
		}
		status, _ := condMap["status"].(string)
		reason, _ := condMap["reason"].(string)
		if status == "False" && (reason == "ErrImagePull" || reason == "ImagePullBackOff") {
			return true
		}
	}
	return false
}

func generateRandomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to read random bytes: %w", err)
	}
	return hex.EncodeToString(b), nil
}

type SessionController struct {
	DynamicClient dynamic.Interface
	NfsMountPath  string
	NfsServerAddr string
	SkelPath      string
}

func NewSessionController(client dynamic.Interface, nfsMountPath, nfsServerAddr string) *SessionController {
	return &SessionController{
		DynamicClient: client,
		NfsMountPath:  nfsMountPath,
		NfsServerAddr: nfsServerAddr,
	}
}

var ProfileGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdiprofiles",
}

var WorkloadClusterGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdiworkloadclusters",
}

// defaultAPIBase mirrors cmd/kube-vdi-agent/main.go's own fallback constant -
// the same-cluster default per AD-2's cross-cluster amendment.
//
// It must be the Service FQDN, not the bare "portal-backend" name: the agent
// resolves it from inside the guest VM, which lives in a vdi-<hash> namespace
// and therefore never has kube-vdi in its search list. The namespace here is
// the same hard-coded backend namespace internal/api/k8s.go binds RBAC in.
const defaultAPIBase = "http://portal-backend.kube-vdi.svc.cluster.local:8080"

// resolveAPIBase implements AD-2's cross-cluster backend URL resolution: if
// exactly one VdiWorkloadCluster carries a non-empty spec.backendURL, that
// value is used; any other case (none, several, all empty) falls back
// silently to defaultAPIBase - no error surfaced on any CRD status. This is
// the single point of resolution, called once per VMI at cloud-init
// generation time; it is never re-run against an already-booted VMI.
func resolveAPIBase(ctx context.Context, client dynamic.Interface) string {
	list, err := client.Resource(WorkloadClusterGVR).List(ctx, metav1.ListOptions{})
	if err != nil || list == nil {
		return defaultAPIBase
	}
	found := ""
	for _, item := range list.Items {
		url, ok, _ := unstructured.NestedString(item.Object, "spec", "backendURL")
		if !ok || url == "" {
			continue
		}
		if found != "" {
			// More than one cluster declares a backendURL - ambiguous, fall
			// back rather than guess which one applies.
			return defaultAPIBase
		}
		found = url
	}
	if found == "" {
		return defaultAPIBase
	}
	return found
}

// cloudInitFile is a single write_files entry in the cloud-init userData delivered to
// the guest VMI (AC4).
type cloudInitFile struct {
	path    string
	content string
}

// CloudInitWriteFile is a helper struct for cloud-init userData serialization.
type CloudInitWriteFile struct {
	Path        string `json:"path"`
	Owner       string `json:"owner,omitempty"`
	Permissions string `json:"permissions,omitempty"`
	Content     string `json:"content"`
}

// CloudInitConfig represents the structure of the cloud-init YAML.
type CloudInitConfig struct {
	Mounts     [][]string           `json:"mounts,omitempty"`
	BootCmd    []string             `json:"bootcmd,omitempty"`
	WriteFiles []CloudInitWriteFile `json:"write_files,omitempty"`
	RunCmd     []string             `json:"runcmd,omitempty"`
}

// Story 9.1: where the kube-vdi-agent binary and its systemd unit land on
// the guest. agentBinaryPath is not yet pre-baked into the VM disk image
// (Epic 3 hasn't shipped that); see the AGENT_BINARY_URL fetch step in
// buildCloudInitUserData for how it gets there until then.
const (
	agentBinaryPath = "/opt/vdi/kube-vdi-agent"
	agentUnitPath   = "/etc/systemd/system/kube-vdi-agent.service"
)

// agentSystemdUnit is the kube-vdi-agent.service definition dropped by
// cloud-init. It reuses /etc/vdi-env verbatim (the same file the desktop's
// AGENT_SECRET/VDI_SESSION_NAMESPACE/VDI_SESSION_NAME are already projected
// into) - no new secret scheme, per AD-2 / Consistency Conventions.
//
// RequiresMountsFor pins the unit's start to the NFS home mount (implies
// After= on the generated .mount unit too). Without it the agent can start
// before the mount lands, apply KasmVNC's first config against the local
// overlay directory, and then never re-apply once the real NFS home mount
// shadows it - kasmconfig.Apply's hash marker sees no change and skips,
// leaving kasmvncserver stuck without a valid ~/.vnc/passwd.
func agentSystemdUnit(homeMountPath string) string {
	return fmt.Sprintf(`[Unit]
Description=kube-vdi-agent heartbeat/GPO daemon
After=network-online.target cloud-init.service
Wants=network-online.target
RequiresMountsFor=%s

[Service]
Type=simple
EnvironmentFile=-/etc/vdi-env
ExecStart=%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, homeMountPath, agentBinaryPath)
}

func parseCpuCores(cpuStr string) int {
	cpuStr = strings.TrimSpace(cpuStr)
	if cpuStr == "" {
		return 4
	}
	if strings.HasSuffix(cpuStr, "m") {
		milli, err := strconv.Atoi(strings.TrimSuffix(cpuStr, "m"))
		if err == nil && milli > 0 {
			cores := milli / 1000
			if milli%1000 != 0 || cores == 0 {
				cores++
			}
			return cores
		}
	}
	if strings.Contains(cpuStr, ".") {
		val, err := strconv.ParseFloat(cpuStr, 64)
		if err == nil && val > 0 {
			cores := int(val)
			if val > float64(cores) {
				cores++
			}
			return cores
		}
	}
	n, err := strconv.Atoi(cpuStr)
	if err == nil && n > 0 {
		return n
	}
	return 4
}

// sanitizeShellArg filters input strings to prevent shell injection (Finding 2).
func sanitizeShellArg(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '/' || r == '.' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// shellSingleQuote wraps s in single quotes for safe embedding in a runcmd
// shell line, escaping any embedded single quotes. Unlike sanitizeShellArg
// (which strips to a path-safe charset), this preserves the full value -
// needed for the agent binary fetch URL below, which is a URL, not a path.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (c *SessionController) ReconcileSession(ctx context.Context, namespace, name string) error {
	if c.DynamicClient == nil {
		return fmt.Errorf("Kubernetes dynamic client is not initialized")
	}

	// Fetch VdiSession custom resource
	session, err := c.DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return err
		}
		return fmt.Errorf("failed to get VdiSession %s/%s: %w", namespace, name, err)
	}

	// Extract user. userObj is the opaque OIDC "sub" claim - stable and unique,
	// but not guaranteed human-readable or filesystem-safe (e.g. Dex's local
	// connector emits a base64-encoded protobuf blob) - it must be used only
	// for namespace hashing (already done by the caller) and VDI_USER_ID
	// below, never as a filesystem path segment.
	userObj, found, err := unstructured.NestedString(session.Object, "spec", "user")
	if err != nil || !found || userObj == "" {
		return fmt.Errorf("user not specified in VdiSession spec")
	}

	// username is the human-readable, filesystem-safe name (derived from
	// preferred_username/name/email at auth time, see Claims.Username()) used
	// for the home directory and NFS export path. Sessions created before
	// this field existed fall back to a sanitized userObj.
	username, found, err := unstructured.NestedString(session.Object, "spec", "username")
	if err != nil || !found || username == "" {
		var ok bool
		username, ok = security.SanitizeUsername(userObj)
		if !ok {
			slog.Warn("VdiSession has no usable username and user is not filesystem-safe; falling back to default", "namespace", namespace, "name", name)
			username = "user"
		}
	}

	// Default UID/GID from session spec if present, fallback to 1000
	uid, foundUID, _ := unstructured.NestedInt64(session.Object, "spec", "posixUid")
	if !foundUID {
		uid = 1000
	}
	gid, foundGID, _ := unstructured.NestedInt64(session.Object, "spec", "posixGid")
	if !foundGID {
		gid = 1000
	}

	skelPath := c.SkelPath
	err = c.initUserHomeDir(username, int(uid), int(gid), skelPath)
	if err != nil {
		return fmt.Errorf("failed to initialize user home directory: %w", err)
	}

	// Resolve profile
	profileName, found, err := unstructured.NestedString(session.Object, "spec", "profileName")
	if err != nil || !found || profileName == "" {
		return fmt.Errorf("profileName not specified in VdiSession spec")
	}

	profile, err := c.DynamicClient.Resource(ProfileGVR).Get(ctx, profileName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get VdiProfile %s: %w", profileName, err)
	}

	// User-specific mount path as required by AC3 / Decision 2A
	homeMountPath := fmt.Sprintf("/home/%s", username)

	baseImage, found, err := unstructured.NestedString(profile.Object, "spec", "image")
	if err != nil || !found || baseImage == "" {
		return fmt.Errorf("base image not found in VdiProfile %s", profileName)
	}

	// Reconcile VirtualMachineInstance existence (fetched early to check re-arming / fallback state)
	existingVmi, vmiGetErr := c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})

	// Resolve target image
	fallbackActive, _, _ := unstructured.NestedBool(session.Object, "status", "imagePullFallbackActive")
	// Snapshot before any re-arm/trigger logic below mutates fallbackActive,
	// so the parity metric only fires on the false->true transition, not on
	// every reconcile of an already-fallen-back session.
	previousFallbackActive := fallbackActive
	targetImage := baseImage
	customImageBuilding := false
	customImageName, _, _ := unstructured.NestedString(session.Object, "spec", "customImageName")

	annotationsChanged := false
	if fallbackActive {
		lastFailedImage := ""
		anns := session.GetAnnotations()
		if anns != nil {
			lastFailedImage = anns["vdi.corp.internal/last-failed-custom-image"]
		}
		if customImageName == "" || customImageName != lastFailedImage {
			// Re-arm: user cleared the custom image reference or changed it (Finding 8 / Decision 1A)
			fallbackActive = false
			if anns != nil && anns["vdi.corp.internal/last-failed-custom-image"] != "" {
				delete(anns, "vdi.corp.internal/last-failed-custom-image")
				session.SetAnnotations(anns)
				annotationsChanged = true
			}
		}
	}

	if customImageName != "" && !fallbackActive {
		customImageGVR := schema.GroupVersionResource{
			Group:    "vdi.corp.internal",
			Version:  "v1alpha1",
			Resource: "vdicustomimages",
		}
		customImage, err := c.DynamicClient.Resource(customImageGVR).Namespace(namespace).Get(ctx, customImageName, metav1.GetOptions{})
		if err == nil {
			builtImage, found, _ := unstructured.NestedString(customImage.Object, "status", "builtImage")
			status, _, _ := unstructured.NestedString(customImage.Object, "status", "status")
			if found && builtImage != "" && status == "Built" {
				targetImage = builtImage
			}
			if status == "Building" || status == "Pending" {
				customImageBuilding = true
			}
		}
	}
	isCustomImage := targetImage != baseImage

	// Resolve resources
	resources, found, err := unstructured.NestedMap(session.Object, "spec", "resources")
	cpu := "4"
	ram := "16Gi"
	gpu := ""
	if err == nil && found {
		if cVal, ok := resources["cpu"].(string); ok && cVal != "" {
			cpu = cVal
		}
		if rVal, ok := resources["ram"].(string); ok && rVal != "" {
			ram = rVal
		}
		if gVal, ok := resources["gpu"].(string); ok && gVal != "" {
			gpu = gVal
		}
	}
	cpuCores := parseCpuCores(cpu)

	// Determine running state
	running := true
	if val, found, err := unstructured.NestedBool(session.Object, "spec", "running"); err == nil && found {
		running = val
	}

	vncToken, _, _ := unstructured.NestedString(session.Object, "status", "vncToken")
	if vncToken == "" && running {
		var genErr error
		vncToken, genErr = generateRandomToken()
		if genErr != nil {
			return fmt.Errorf("failed to generate VNC token: %w", genErr)
		}
	}
	ipAddress := ""

	// Build owner reference pointing to session
	ownerRef := metav1.OwnerReference{
		APIVersion:         session.GetAPIVersion(),
		Kind:               session.GetKind(),
		Name:               session.GetName(),
		UID:                session.GetUID(),
		Controller:         func(b bool) *bool { return &b }(true),
		BlockOwnerDeletion: func(b bool) *bool { return &b }(true),
	}

	// Collect user secrets to deliver via cloud-init (env-style -> /etc/vdi-env,
	// file-style -> their own write_files entry) per the existing
	// vdi.corp.internal/secret-key-type annotation convention.
	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	secretList, err := c.DynamicClient.Resource(secretGVR).Namespace(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: "vdi.corp.internal/secret-type=user-secret",
	})

	envLines := []string{}
	cloudInitFiles := []cloudInitFile{}

	if err == nil && secretList != nil {
		for _, item := range secretList.Items {
			secretName := item.GetName()
			annotations := item.GetAnnotations()
			secType := "env"
			if annotations != nil {
				if t, ok := annotations["vdi.corp.internal/secret-key-type"]; ok {
					secType = t
				}
			}
			value := SecretValue(item)
			if secType == "env" {
				// Use double quotes for shell safety of secret values (Finding 6)
				envLines = append(envLines, fmt.Sprintf("%s=%q", strings.ToUpper(strings.ReplaceAll(secretName, "-", "_")), value))
			} else {
				cloudInitFiles = append(cloudInitFiles, cloudInitFile{
					path:    fmt.Sprintf("/run/secrets/%s", secretName),
					content: value,
				})
			}
		}
	}

	// Story 2.6 AC3: a per-VM agent credential, generated once at boot and
	// projected via cloud-init only - deliberately never written to
	// VdiSession.status, which GetVdiSessions returns verbatim to the
	// frontend. A dedicated Secret (distinct secret-type label) keeps it out
	// of the user-secret loop above.
	agentSecretValue, err := c.ensureAgentCredentialSecret(ctx, namespace, name, ownerRef)
	if err != nil {
		return fmt.Errorf("failed to ensure agent credential secret: %w", err)
	}
	envLines = append(envLines,
		fmt.Sprintf("AGENT_SECRET=%q", agentSecretValue),
		// The same token status.vncToken carries and the backend's VNC
		// reverse-proxy always sends as Basic Auth. Bootstrapping
		// kube-vdi-agent's KasmVNC password with this (instead of
		// AGENT_SECRET) closes the 401 race window between VM boot and the
		// agent's first successful heartbeat.
		fmt.Sprintf("VDI_VNC_TOKEN=%q", vncToken),
		fmt.Sprintf("VDI_SESSION_NAMESPACE=%q", namespace),
		fmt.Sprintf("VDI_SESSION_NAME=%q", name),
		// AD-2 cross-cluster amendment: resolved once here, baked into this
		// VMI's cloud-init - never re-resolved after boot.
		fmt.Sprintf("VDI_API_BASE=%q", resolveAPIBase(ctx, c.DynamicClient)),
		// Story 6.1 AC4: raw userId for the activity leg's X-User-Id header;
		// VDI_SESSION_NAMESPACE is a one-way md5 hash and cannot be reversed.
		fmt.Sprintf("VDI_USER_ID=%q", userObj),
		// The sanitized, filesystem-safe name - kube-vdi-agent needs this
		// (not VDI_USER_ID/userObj, which can be a Dex base64 protobuf blob)
		// to build the same "/home/<username>" path homeMountPath already
		// uses above, or kasmvncserver tries to create ~/.vnc under a path
		// that was never mounted.
		fmt.Sprintf("VDI_USERNAME=%q", username),
		// Display settings projected for the visual idle detector (xprintidle).
		// The cookie lives under the *mounted* home, which is /home/<username>
		// (homeMountPath) - Xvnc is started with "-auth $HOME/.Xauthority" and
		// $HOME is the NFS mount, never kasm-user's local home. Pointing the
		// detector at /home/kasm-user makes every X connection fail auth, the
		// detector reports "unavailable", and a user reading a document with no
		// CPU load looks idle to the sweeper.
		fmt.Sprintf("DISPLAY=%q", ":1"),
		fmt.Sprintf("XAUTHORITY=%q", filepath.Join(homeMountPath, ".Xauthority")),
	)
	if os.Getenv("AGENT_INSECURE_TLS") == "true" {
		// Dev/sandbox opt-out for self-signed VDI_API_BASE certs (AGENT_
		// INSECURE_TLS must be set explicitly on the backend; real
		// deployments with a CA-signed cert never set it).
		envLines = append(envLines, fmt.Sprintf("VDI_INSECURE_TLS=%q", "true"))
	}

	// The NFS export root (deploy-demo-sandbox.sh:510) is published with
	// fsid=0, making c.NfsMountPath the NFSv4 client's pseudo-root - clients
	// must mount a path relative to that root, not the real host path, or
	// the mount fails with ENOENT even though the directory exists on disk.
	nfsClientExportPath := filepath.Join("/users", username)
	cloudInitUserData, err := buildCloudInitUserData(homeMountPath, c.NfsServerAddr, nfsClientExportPath, username, envLines, cloudInitFiles)
	if err != nil {
		return fmt.Errorf("failed to build cloud-init userData: %w", err) // Finding 5
	}

	// Story 1.8 AC1/AC2: a running custom-image VMI that's stuck on a persistent
	// image-pull failure gets deleted so the base-image fallback can take over.
	fallbackJustTriggered := false
	if running && !fallbackActive && isCustomImage && vmiGetErr == nil && detectImagePullFailure(existingVmi) {
		err := c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
		if err == nil {
			fallbackActive = true
			fallbackJustTriggered = true
			anns := session.GetAnnotations()
			if anns == nil {
				anns = make(map[string]string)
			}
			anns["vdi.corp.internal/last-failed-custom-image"] = customImageName
			session.SetAnnotations(anns)
			annotationsChanged = true
		} else {
			slog.Error("Failed to delete failing VMI for fallback", "namespace", namespace, "name", name, "error", err)
			return fmt.Errorf("failed to delete failing VMI for fallback: %w", err) // Finding 8
		}
	}

	if !running {
		// Stop: delete VMI if it exists (user-home data is untouched)
		if vmiGetErr == nil {
			err := c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
			if err != nil && !apierrors.IsNotFound(err) {
				return fmt.Errorf("failed to delete VirtualMachineInstance %s/%s: %w", namespace, name, err) // Finding 8
			}
		}
	} else if fallbackJustTriggered {
		// The failing VMI was just deleted above. Recreation happens on the next
		// reconcile tick.
	} else {
		// KubeVirt's VMI admission webhook hard-rejects any inline
		// cloudInitNoCloud.userData above 2048 bytes, and our bootstrap config
		// (env file + agent unit + runcmd) exceeds that as soon as a couple of
		// user secrets or AGENT_BINARY_URL are in play. Deliver it through a
		// Secret instead, as the webhook itself instructs.
		cloudInitSecretName, err := c.ensureCloudInitSecret(ctx, namespace, name, ownerRef, cloudInitUserData)
		if err != nil {
			return fmt.Errorf("failed to ensure cloud-init secret: %w", err)
		}

		// Start: create VMI if it doesn't exist
		if vmiGetErr != nil && apierrors.IsNotFound(vmiGetErr) {
			limits := map[string]interface{}{
				"cpu":    cpu,
				"memory": ram,
			}
			requests := map[string]interface{}{
				"cpu":    cpu,
				"memory": ram,
			}
			var gpus []interface{}
			if gpu != "" {
				limits["nvidia.com/gpu"] = gpu
				requests["nvidia.com/gpu"] = gpu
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
			if gpu != "" {
				devices["gpus"] = gpus
			}

			vmi := &unstructured.Unstructured{
				Object: map[string]interface{}{
					"apiVersion": "kubevirt.io/v1",
					"kind":       "VirtualMachineInstance",
					"metadata": map[string]interface{}{
						"name":      name,
						"namespace": namespace,
						"labels": map[string]interface{}{
							"vdi.corp.internal/session": name,
							// userObj (sub) is an opaque, provider-specific
							// identifier - a Keycloak UUID with dashes is fine,
							// but Dex's base64 blob can contain '+'/'/'/'='
							// and would fail Kubernetes label-value syntax.
							// username is already sanitized to a safe subset.
							"vdi.corp.internal/user": username,
						},
						"annotations": map[string]interface{}{
							"vdi.corp.internal/attempted-custom-image": customImageName,
						},
						"ownerReferences": []interface{}{
							map[string]interface{}{
								"apiVersion":         ownerRef.APIVersion,
								"kind":               ownerRef.Kind,
								"name":               ownerRef.Name,
								"uid":                string(ownerRef.UID),
								"controller":         *ownerRef.Controller,
								"blockOwnerDeletion": *ownerRef.BlockOwnerDeletion,
							},
						},
					},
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
									"image": targetImage,
								},
							},
							map[string]interface{}{
								"name": "cloudinitdisk",
								"cloudInitNoCloud": map[string]interface{}{
									// "secretRef" is the wire name of KubeVirt's
									// UserDataSecretRef field - the Go field name
									// is not the JSON key, and an unknown key here
									// is silently pruned, leaving the webhook to
									// reject the volume for having no userdata
									// source at all.
									"secretRef": map[string]interface{}{
										"name": cloudInitSecretName,
									},
								},
							},
						},
					},
				},
			}
			_, err = c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Create(ctx, vmi, metav1.CreateOptions{})
			if err != nil {
				return fmt.Errorf("failed to create VirtualMachineInstance %s/%s: %w", namespace, name, err)
			}
			// Re-fetch VMI to get its status
			existingVmi, _ = c.DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		} else if vmiGetErr != nil {
			return fmt.Errorf("failed to get VirtualMachineInstance %s/%s: %w", namespace, name, vmiGetErr)
		}

		// Extract IP from running VMI
		if existingVmi != nil {
			if interfaces, found, _ := unstructured.NestedSlice(existingVmi.Object, "status", "interfaces"); found && len(interfaces) > 0 {
				for _, iface := range interfaces {
					if ifaceMap, ok := iface.(map[string]interface{}); ok {
						if ip, ok := ifaceMap["ipAddress"].(string); ok && ip != "" && ip != "127.0.0.1" {
							ipAddress = ip
							break
						}
					}
				}
			}
		}
	}

	vncPort := 6901

	// Sync status back to VdiSession
	statusStr := v1alpha1.VdiSessionStatusStopped
	if running {
		if customImageBuilding {
			statusStr = v1alpha1.VdiSessionStatusBuilding
		} else if existingVmi != nil {
			phase, _, _ := unstructured.NestedString(existingVmi.Object, "status", "phase")
			switch phase {
			case "Running":
				statusStr = v1alpha1.VdiSessionStatusRunning
			case "Failed":
				statusStr = v1alpha1.VdiSessionStatusError
			default:
				statusStr = v1alpha1.VdiSessionStatusPending
			}
		} else {
			statusStr = v1alpha1.VdiSessionStatusPending
		}
	}

	err = unstructured.SetNestedField(session.Object, statusStr, "status", "status")
	if err != nil {
		return fmt.Errorf("failed to set VdiSession status: %w", err)
	}

	if !previousFallbackActive && fallbackActive {
		metrics.IncEnvParityMismatch("session_image_pull_fallback")
	}

	if err = unstructured.SetNestedField(session.Object, fallbackActive, "status", "imagePullFallbackActive"); err != nil {
		return fmt.Errorf("failed to set imagePullFallbackActive in VdiSession status: %w", err)
	}
	if fallbackActive {
		if err = unstructured.SetNestedField(session.Object, v1alpha1.ImagePullFallbackWarningMessage, "status", "warningMessage"); err != nil {
			return fmt.Errorf("failed to set warningMessage in VdiSession status: %w", err)
		}
	} else {
		unstructured.RemoveNestedField(session.Object, "status", "warningMessage")
	}

	if running {
		if err = unstructured.SetNestedField(session.Object, vncToken, "status", "vncToken"); err != nil {
			return fmt.Errorf("failed to set vncToken in VdiSession status: %w", err)
		}
		if err = unstructured.SetNestedField(session.Object, int64(vncPort), "status", "vncPort"); err != nil {
			return fmt.Errorf("failed to set vncPort in VdiSession status: %w", err)
		}
		if ipAddress != "" {
			if err = unstructured.SetNestedField(session.Object, ipAddress, "status", "ip"); err != nil {
				return fmt.Errorf("failed to set ip in VdiSession status: %w", err)
			}
		} else {
			unstructured.RemoveNestedField(session.Object, "status", "ip") // Finding 14
		}
		// Restart: drop the previous auto-stop reason so it doesn't linger
		// against a session that's running again.
		unstructured.RemoveNestedField(session.Object, "status", "stopReason")
	} else {
		// Conserve vncToken as per Option 1 to avoid mismatch on next start
		unstructured.RemoveNestedField(session.Object, "status", "vncPort")
		unstructured.RemoveNestedField(session.Object, "status", "ip")
		// Stop: drop the boot-latency marker and stop reason so the next
		// start is remeasured from a clean state (KPI boot latency).
		unstructured.RemoveNestedField(session.Object, "status", "firstAgentHeartbeatTime")
		unstructured.RemoveNestedField(session.Object, "status", "stopReason")
	}

	if annotationsChanged {
		_, err = c.DynamicClient.Resource(gvr.Session).Namespace(namespace).Update(ctx, session, metav1.UpdateOptions{})
		if err != nil {
			return fmt.Errorf("failed to update VdiSession metadata: %w", err)
		}
	}

	_, err = c.DynamicClient.Resource(gvr.Session).Namespace(namespace).UpdateStatus(ctx, session, metav1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("failed to update VdiSession status: %w", err)
	}

	return nil
}

// secretValue extracts the "value" key from a projected user secret, preferring
// stringData (used by fakes/tests) and falling back to the base64-encoded data field
// (what a real Kubernetes API server returns).
func SecretValue(item unstructured.Unstructured) string {
	if sd, found, _ := unstructured.NestedMap(item.Object, "stringData"); found {
		if v, ok := sd["value"].(string); ok {
			return v
		}
	}
	if d, found, _ := unstructured.NestedMap(item.Object, "data"); found {
		if v, ok := d["value"].(string); ok {
			if decoded, err := base64.StdEncoding.DecodeString(v); err == nil {
				return string(decoded)
			} else {
				slog.Error("Failed to base64 decode user secret", "secret", item.GetName(), "error", err)
			}
		}
	}
	return ""
}

// agentCredentialSecretSuffix names the per-VM Secret holding the dynamic
// cryptographic secret the future kube-vdi-agent (Story 2.6/Epic 9) uses to
// authenticate its heartbeat/token-recovery calls (AC3). Kept separate from
// user secrets (own secret-type label) so it is never swept into the
// user-secret projection loop above, and kept off VdiSession.status so it is
// never returned to the frontend by GetVdiSessions.
const AgentCredentialSecretSuffix = "-agent-credential"

// ensureAgentCredentialSecret fetches the session's per-VM agent credential
// Secret, creating it with a fresh random value the first time (mirrors the
// existing "generate once, when empty" vncToken pattern). The value is
// stable across reconciles once created.
func (c *SessionController) ensureAgentCredentialSecret(ctx context.Context, namespace, name string, ownerRef metav1.OwnerReference) (string, error) {
	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	secretName := name + AgentCredentialSecretSuffix

	existing, err := c.DynamicClient.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err == nil {
		val := SecretValue(*existing)
		if val != "" {
			return val, nil
		}
		// Empty existing secret: delete it to force recreation in the next block.
		_ = c.DynamicClient.Resource(secretGVR).Namespace(namespace).Delete(ctx, secretName, metav1.DeleteOptions{})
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

	if _, err := c.DynamicClient.Resource(secretGVR).Namespace(namespace).Create(ctx, secretObj, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			existing, getErr := c.DynamicClient.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
			if getErr != nil {
				return "", fmt.Errorf("failed to get agent credential secret after create race: %w", getErr)
			}
			return SecretValue(*existing), nil
		}
		return "", fmt.Errorf("failed to create agent credential secret %s/%s: %w", namespace, secretName, err)
	}

	return value, nil
}

// CloudInitSecretSuffix names the per-VM Secret carrying the cloud-init
// userData referenced by the VMI's cloudInitNoCloud.userDataSecretRef. KubeVirt
// caps *inline* userData at 2048 bytes ("userdata exceeds 2048 byte limit.
// Should use UserDataSecretRef for larger data") and our bootstrap payload runs
// past that; a Secret has no such limit. It also keeps AGENT_SECRET and
// VDI_VNC_TOKEN out of the VMI spec, which is readable by anyone who can get
// VMIs in the namespace.
//
// The suffix must differ from AgentCredentialSecretSuffix and the secret must
// not carry the "user-secret" secret-type label, or it would be swept into the
// user-secret projection loop and re-injected into its own userData.
const CloudInitSecretSuffix = "-cloudinit"

// cloudInitSecretKey is the data key KubeVirt reads from a userDataSecretRef
// Secret (it accepts "userdata" or "userData").
const cloudInitSecretKey = "userdata"

// ensureCloudInitSecret creates the session's cloud-init Secret, or updates it
// when the rendered userData changed (e.g. the user added a secret since the
// last boot). Updating a Secret behind an already-running VMI is a no-op for
// that VMI - KubeVirt materializes the NoCloud disk when the virt-launcher pod
// starts - so the new content takes effect on the next start, which matches the
// stop/start lifecycle the portal exposes.
func (c *SessionController) ensureCloudInitSecret(ctx context.Context, namespace, name string, ownerRef metav1.OwnerReference, userData string) (string, error) {
	secretGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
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

	existing, err := c.DynamicClient.Resource(secretGVR).Namespace(namespace).Get(ctx, secretName, metav1.GetOptions{})
	if err == nil {
		if cloudInitSecretUserData(*existing) == userData {
			return secretName, nil
		}
		secretObj.SetResourceVersion(existing.GetResourceVersion())
		if _, err := c.DynamicClient.Resource(secretGVR).Namespace(namespace).Update(ctx, secretObj, metav1.UpdateOptions{}); err != nil {
			return "", fmt.Errorf("failed to update cloud-init secret %s/%s: %w", namespace, secretName, err)
		}
		return secretName, nil
	}
	if !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("failed to get cloud-init secret %s/%s: %w", namespace, secretName, err)
	}

	if _, err := c.DynamicClient.Resource(secretGVR).Namespace(namespace).Create(ctx, secretObj, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Lost a create race with another reconcile - the winner wrote the
			// same rendered userData, so the existing object is already correct.
			return secretName, nil
		}
		return "", fmt.Errorf("failed to create cloud-init secret %s/%s: %w", namespace, secretName, err)
	}

	return secretName, nil
}

// cloudInitSecretUserData reads the userData back out of a cloud-init Secret.
// It mirrors SecretValue's stringData-then-data lookup (fakes write stringData,
// a real API server returns base64 data) but on the cloud-init key.
func cloudInitSecretUserData(item unstructured.Unstructured) string {
	if sd, found, _ := unstructured.NestedMap(item.Object, "stringData"); found {
		if v, ok := sd[cloudInitSecretKey].(string); ok {
			return v
		}
	}
	if d, found, _ := unstructured.NestedMap(item.Object, "data"); found {
		if v, ok := d[cloudInitSecretKey].(string); ok {
			if decoded, err := base64.StdEncoding.DecodeString(v); err == nil {
				return string(decoded)
			}
		}
	}
	return ""
}

// clusterLocalResolvedFix makes in-cluster DNS names resolvable on guests that
// use systemd-resolved (Debian/XFCE images pull it in). resolved treats ".local"
// as reserved for mDNS (RFC 6762) and refuses to route it to a unicast DNS
// server, so every *.svc.cluster.local lookup fails instantly — without emitting
// a single packet — while ordinary names resolve fine. That breaks the NFS home
// mount and the agent download alike, leaving the VM up but with no KasmVNC.
//
// Registering cluster.local as an explicit routing domain ("~") lifts that
// refusal. It has to be set globally *together with* DNS=, not as a bare
// Domains= drop-in: DHCP attaches the nameserver to the link, and a global
// routing domain only ever selects among global servers, so a global Domains=
// alone selects nothing and still fails. The link's server is copied up to the
// global scope here to keep the two consistent.
//
// This runs as bootcmd rather than runcmd because cloud-init's "mounts" module
// runs in the earlier network stage — a runcmd fix would land after the NFS
// mount had already failed. bootcmd also re-runs on every boot, so the file is
// refreshed if the cluster's DNS ClusterIP ever changes.
//
// clusterDNS is the resolver address the backend hands down (see
// clusterDNSAddr); it may be empty, in which case the guest discovers it from
// its own DHCP lease. That discovery is retried rather than attempted once:
// bootcmd runs at cloud-init's init-network stage, which only waits for a
// usable link, so the DHCP lease is routinely still in flight and both
// "ip route show default" and "resolvectl dns" come back empty. A single
// attempt there silently writes nothing and leaves every *.cluster.local name
// unresolvable for the rest of the boot.
//
// Every step degrades to a no-op on images without resolved.
func clusterLocalResolvedFix(clusterDNS string) string {
	return fmt.Sprintf(`command -v resolvectl >/dev/null 2>&1 || exit 0
DNS='%s'
i=0
while [ -z "$DNS" ] && [ "$i" -lt 30 ]; do
  IFACE=$(ip -o route show default | awk '{print $5; exit}')
  [ -n "$IFACE" ] && DNS=$(resolvectl dns "$IFACE" | sed 's/.*): //')
  [ -n "$DNS" ] || { i=$((i+1)); sleep 1; }
done
[ -n "$DNS" ] || exit 0
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=%%s\nDomains=~cluster.local\n' "$DNS" > /etc/systemd/resolved.conf.d/10-kube-cluster-local.conf
systemctl restart systemd-resolved || true`, clusterDNS)
}

// clusterDNSAddr returns the cluster resolver address as seen by the backend
// pod itself. The guest VMI sits on the same pod network and gets the same
// resolver, so the backend's own /etc/resolv.conf is an exact — and
// RBAC-free — source for it; reading the kube-dns Service would need
// permissions in kube-system that the backend deliberately does not hold.
//
// Handing the address down removes the guest's dependency on winning a race
// against its own DHCP lease at bootcmd time. Outside a pod (dev/mock mode)
// the host's resolver is not the cluster's, so this returns "" and the guest
// falls back to discovering it itself.
func clusterDNSAddr() string {
	if os.Getenv("KUBERNETES_SERVICE_HOST") == "" {
		return ""
	}
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		// Only a literal IP is safe to interpolate into the shell snippet
		// above, and only IPv4 is what kube-dns publishes by default.
		if ip := net.ParseIP(fields[1]); ip != nil && ip.To4() != nil {
			return fields[1]
		}
	}
	return ""
}

// buildCloudInitUserData builds the #cloud-config userData delivered to the guest VMI
// via the cloudInitNoCloud volume. It covers bootstrap only (AD-4): the home mount and
// any env-style secrets written as KEY=VALUE lines to /etc/vdi-env; file-style secrets
// get their own write_files entry. KasmVNC's own config (UID/GID, VNC password,
// resolution) is no longer delivered here — it's applied continuously by the guest
// agent from the heartbeat leg (internal/agent/kasmconfig).
func buildCloudInitUserData(homeMountPath, nfsServerAddr, nfsExportPath string, userObj string, envLines []string, files []cloudInitFile) (string, error) {
	// Sanitize variables to prevent shell injection (Finding 2)
	safeHome := sanitizeShellArg(homeMountPath)
	if strings.TrimSpace(nfsServerAddr) == "" {
		return "", fmt.Errorf("nfsServerAddr is required for guest NFS home mount")
	}
	// sanitizeShellArg strips ':' (not in its allowed charset), so the server
	// and export path must be sanitized separately and joined afterwards -
	// sanitizing the combined "server:path" string corrupts the NFS mount
	// source by dropping the separator.
	nfsSource := fmt.Sprintf("%s:%s", sanitizeShellArg(nfsServerAddr), sanitizeShellArg(nfsExportPath))

	config := CloudInitConfig{
		BootCmd: []string{clusterLocalResolvedFix(clusterDNSAddr())},
		Mounts: [][]string{
			// Guest mounts the home export directly over the pod network with its
			// own kernel NFS client, authenticating as its real uid/gid (AUTH_SYS) -
			// bypasses virtiofsd entirely, which cannot impersonate guest uid/gid
			// since KubeVirt v1.5.0 (kubevirt/kubevirt#11997) and always fails guest
			// writes with EPERM. See https://kubevirt.io/user-guide/storage/disks_and_volumes/#sharing-directories-with-vms
			{nfsSource, safeHome, "nfs4", "defaults,_netdev,nfsvers=4.2", "0", "0"},
		},
		WriteFiles: []CloudInitWriteFile{
			{
				Path:        "/etc/vdi-env",
				Owner:       "kasm-user:kasm-user",
				Permissions: "0600",
				Content: func() string {
					var sb strings.Builder
					sb.WriteString(fmt.Sprintf("HOME_MOUNT_PATH=%q\n", safeHome))
					for _, line := range envLines {
						sb.WriteString(line)
						sb.WriteByte('\n')
					}
					return sb.String()
				}(),
			},
		},
		RunCmd: []string{
			"chown kasm-user:$(id -gn kasm-user) /etc/vdi-env",
			"if [ -d /run/secrets ]; then chown -R kasm-user:$(id -gn kasm-user) /run/secrets; fi",
		},
	}

	for _, f := range files {
		config.WriteFiles = append(config.WriteFiles, CloudInitWriteFile{
			Path:        f.path,
			Owner:       "kasm-user:kasm-user",
			Permissions: "0400",
			Content:     f.content,
		})
	}

	// Story 9.1 AC1: drop the kube-vdi-agent systemd unit and enable it at boot.
	config.WriteFiles = append(config.WriteFiles, CloudInitWriteFile{
		Path:        agentUnitPath,
		Owner:       "root:root",
		Permissions: "0644",
		Content:     agentSystemdUnit(safeHome),
	})
	config.RunCmd = append(config.RunCmd, "mkdir -p /opt/vdi")
	if binaryURL := os.Getenv("AGENT_BINARY_URL"); binaryURL != "" {
		// Epic 3 has not yet shipped a VM disk image with the binary
		// pre-baked at agentBinaryPath, so fetch it at first boot if an
		// operator-configured source is available. Once Epic 3 bakes the
		// binary into the image, this line becomes a permanent no-op (the
		// file already exists and is executable) and can be deleted.
		curlFlags := "--retry 3 --retry-delay 2 --retry-connrefused -fsSL"
		if os.Getenv("AGENT_INSECURE_TLS") == "true" {
			// Mirrors VDI_INSECURE_TLS above: same self-signed-cert opt-out,
			// applied to the one-time binary fetch itself.
			curlFlags += " -k"
		}
		config.RunCmd = append(config.RunCmd, fmt.Sprintf(
			"if [ ! -x %s ]; then curl %s %s -o %s.tmp && chmod +x %s.tmp && mv %s.tmp %s; fi",
			agentBinaryPath, curlFlags, shellSingleQuote(binaryURL), agentBinaryPath, agentBinaryPath, agentBinaryPath, agentBinaryPath,
		))
	}
	config.RunCmd = append(config.RunCmd,
		"systemctl daemon-reload",
		"systemctl enable --now kube-vdi-agent",
	)

	yamlBytes, err := sigyaml.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("failed to marshal cloud-init config: %w", err) // Finding 5
	}

	return "#cloud-config\n" + string(yamlBytes), nil
}

func (c *SessionController) initUserHomeDir(userID string, uid, gid int, skelPath string) error {
	if _, ok := security.SanitizeUsername(userID); !ok {
		return fmt.Errorf("invalid userID: not a filesystem-safe username")
	}

	userHome := filepath.Join(c.NfsMountPath, "users", userID)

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

func (c *SessionController) Start(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	slog.Info("Starting VdiSession reconciliation loop")
	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping VdiSession reconciliation loop")
			return
		case <-ticker.C:
			list, err := c.DynamicClient.Resource(gvr.Session).List(ctx, metav1.ListOptions{})
			if err != nil {
				slog.Error("Failed to list VdiSessions for reconciliation", "error", err)
				continue
			}

			for _, item := range list.Items {
				err = c.ReconcileSession(ctx, item.GetNamespace(), item.GetName())
				if err != nil {
					slog.Error("Failed to reconcile VdiSession", "namespace", item.GetNamespace(), "name", item.GetName(), "error", err)
				}
			}
		}
	}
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
