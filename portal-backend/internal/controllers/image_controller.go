package controllers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/internal/metrics"
)

var CustomImageGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdicustomimages",
}
var VdiCustomImageGVR = CustomImageGVR

var BuildJobGVR = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdibuildjobs",
}
var VdiBuildJobGVR = BuildJobGVR

var ConfigMapGVR = schema.GroupVersionResource{
	Group:    "",
	Version:  "v1",
	Resource: "configmaps",
}

var SecretGVR = schema.GroupVersionResource{
	Group:    "",
	Version:  "v1",
	Resource: "secrets",
}

var PodGVR = schema.GroupVersionResource{
	Group:    "",
	Version:  "v1",
	Resource: "pods",
}

type ImageController struct {
	DynamicClient        dynamic.Interface
	KanikoServiceAccount string
}

func NewImageController(client dynamic.Interface, serviceAccount string) *ImageController {
	return &ImageController{
		DynamicClient:        client,
		KanikoServiceAccount: serviceAccount,
	}
}

func validatePackageName(pkg string) error {
	if strings.ContainsAny(pkg, "\n\r;&|`$ ") {
		return fmt.Errorf("invalid package name containing illegal characters: %s", pkg)
	}
	return nil
}

func validateEnvKey(key string) error {
	if strings.ContainsAny(key, "\n\r;&|`$ =") {
		return fmt.Errorf("invalid environment key: %s", key)
	}
	return nil
}

// containerDiskFilename is the name the customized disk is written under inside
// the shared build workspace, and what the generated containerDisk Dockerfile
// COPYs into /disk/ (the path KubeVirt's containerDisk mechanism expects).
const containerDiskFilename = "disk.img"

// diskCustomizerImage returns the image used to run virt-customize offline
// against the extracted base disk (Task 1: KVM-accelerated libguestfs, no
// runtime apt-get inside the pod — packages must already be baked in).
func diskCustomizerImage() string {
	if v := os.Getenv("DISK_CUSTOMIZER_IMAGE"); v != "" {
		return v
	}
	return "local-registry.registry.svc.cluster.local:5000/vdi-tools/packer-customizer:latest"
}

// toolsImage returns a small image used purely to shuttle a static busybox
// binary into the shared "tools" volume, so it can be executed inside the
// FROM-scratch base containerDisk image (which has no shell/coreutils of its
// own) to extract the disk file.
func toolsImage() string {
	if v := os.Getenv("VDI_TOOLS_IMAGE"); v != "" {
		return v
	}
	return "busybox:1.36-musl"
}

// generateContainerDiskDockerfile packages the customized disk as a minimal
// KubeVirt containerDisk image (AD-3): the guest OS lives entirely inside the
// qcow2/raw file, so the pushed OCI image only ever needs to carry that file.
func generateContainerDiskDockerfile() string {
	return fmt.Sprintf("FROM scratch\nCOPY %s /disk/\n", containerDiskFilename)
}

// isKvmEnabled returns true if KVM acceleration should be used.
// It checks the KVM_ENABLED environment variable, and falls back to checking
// if /dev/kvm exists on the local node.
func isKvmEnabled() bool {
	if v := os.Getenv("KVM_ENABLED"); v != "" {
		return v == "true"
	}
	_, err := os.Stat("/dev/kvm")
	return err == nil
}

// generateProvisionerScript builds the bash script fed to Packer's `shell`
// provisioner (over SSH, inside the booted customization guest) to apply a
// VdiCustomImage's recipe (apt/pip packages, env vars), replacing the old
// virt-customize argv generation. The env/package validation and
// python3-pip auto-dependency logic are unchanged from the previous
// implementation; only the target syntax (a shell script executed inside
// the guest, not a virt-customize argv) differs.
func generateProvisionerScript(envVariables map[string]string, aptPackages, pipPackages []string) (string, error) {
	// Make a copy of aptPackages to avoid mutating the original slice
	var finalAptPackages []string
	if len(aptPackages) > 0 {
		finalAptPackages = make([]string, len(aptPackages))
		copy(finalAptPackages, aptPackages)
	}

	// Pip packages: if non-empty, ensure python3-pip is installed
	if len(pipPackages) > 0 {
		hasPip := false
		for _, pkg := range finalAptPackages {
			if pkg == "python3-pip" {
				hasPip = true
				break
			}
		}
		if !hasPip {
			finalAptPackages = append(finalAptPackages, "python3-pip")
		}
	}

	var b strings.Builder
	b.WriteString("#!/bin/bash\nset -euxo pipefail\nexport DEBIAN_FRONTEND=noninteractive\n")

	if len(finalAptPackages) > 0 {
		for _, pkg := range finalAptPackages {
			if err := validatePackageName(pkg); err != nil {
				return "", err
			}
		}
		b.WriteString("apt-get update\n")
		fmt.Fprintf(&b, "apt-get install -y %s\n", strings.Join(finalAptPackages, " "))
	}

	if len(pipPackages) > 0 {
		for _, pkg := range pipPackages {
			if err := validatePackageName(pkg); err != nil {
				return "", err
			}
		}
		// The guest's /tmp is a tmpfs capped at half the VM's RAM (~1 GiB),
		// too small for pip to stage multi-hundred-MB wheels (torch's CUDA
		// stack alone is ~3.5 GiB): point TMPDIR at the resized root disk
		// instead and remove the staging directory once install completes.
		b.WriteString("export TMPDIR=/var/tmp/pip-tmp\n")
		b.WriteString("mkdir -p \"$TMPDIR\"\n")
		fmt.Fprintf(&b, "pip3 install --no-cache-dir --break-system-packages %s\n", strings.Join(pipPackages, " "))
		b.WriteString("rm -rf \"$TMPDIR\"\n")
	}

	// Environment variables: persisted into the guest's /etc/environment so
	// they're present for any session started from the built disk.
	if len(envVariables) > 0 {
		var keys []string
		for k := range envVariables {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			if err := validateEnvKey(k); err != nil {
				return "", err
			}
			val := envVariables[k]
			if strings.ContainsAny(val, "\r\n") {
				return "", fmt.Errorf("environment variable %s value cannot contain newlines", k)
			}
			escapedVal := strings.ReplaceAll(val, "\\", "\\\\")
			escapedVal = strings.ReplaceAll(escapedVal, "\"", "\\\"")
			escapedVal = strings.ReplaceAll(escapedVal, "'", "'\\''")
			fmt.Fprintf(&b, "echo '%s=\"%s\"' >> /etc/environment\n", k, escapedVal)
		}
	}

	return b.String(), nil
}

// generateMetaData builds a cloud-init NoCloud meta-data file with a unique
// instance-id for a single customization build. base-debian.qcow2 already
// booted once during the base-image build with packer/http/meta-data's fixed
// instance-id ("base-debian-packer") cached inside the disk, and
// packer/scripts/provision.sh never runs `cloud-init clean` — reusing that
// same instance-id here would make cloud-init silently skip user-data on the
// customization boot, so every build must generate a fresh, unique value.
func generateMetaData(instanceID string) string {
	return fmt.Sprintf("instance-id: %s\nlocal-hostname: customize-%s\n", instanceID, instanceID)
}

// generateUserData builds the cloud-init user-data for the customization
// boot, authorizing a per-build generated SSH public key for Packer's SSH
// provisioner connection instead of reusing packer/http/user-data's static
// debian/packer password across every derived customer image.
func generateUserData(sshPublicKey string) string {
	return fmt.Sprintf(`#cloud-config
users:
  - name: debian
    uid: 1500
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - %s

ssh_pwauth: false

growpart:
  mode: auto
  devices: ["/"]
resize_rootfs: true
`, sshPublicKey)
}

// customDiskSize is the virtual disk size given to the customization guest.
// The base image disk is 5 GiB, too small for realistic recipes (firefox-esr
// plus a pip package such as torch and its CUDA wheels already exceed 4 GiB
// installed). Packer resizes the extracted qcow2 to this size before boot,
// then cloud-init's growpart/resize_rootfs (generateUserData) expands the
// rootfs inside the guest before the provisioner runs.
const customDiskSize = "20480M"

// generateSSHKeyPair generates a fresh ed25519 keypair for a single
// customization build's Packer SSH provisioner connection. Returns the
// private key PEM-encoded (OpenSSH format) and the public key in
// authorized_keys line format.
func generateSSHKeyPair() (privateKeyPEM string, publicKeyLine string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate SSH keypair: %w", err)
	}

	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal SSH private key: %w", err)
	}
	privateKeyPEM = string(pem.EncodeToMemory(block))

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("failed to derive SSH public key: %w", err)
	}
	publicKeyLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	return privateKeyPEM, publicKeyLine, nil
}

// generatePackerTemplate builds the Packer HCL template used to apply a
// VdiCustomImage's recipe to the extracted base disk offline, replacing the
// virt-customize approach: it points the hashicorp/qemu builder at the
// already-extracted qcow2 (diskPath) instead of an ISO/cloud-image URL,
// reusing the same KVM/TCG accelerator fallback proven by
// packer/base-image.pkr.hcl.
func generatePackerTemplate(diskPath, outputDir string) (string, error) {
	if diskPath == "" {
		return "", fmt.Errorf("diskPath cannot be empty")
	}

	accelerator := "tcg"
	if isKvmEnabled() {
		accelerator = "kvm"
	}

	return fmt.Sprintf(`packer {
  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

source "qemu" "customize" {
  iso_url        = %q
  iso_checksum   = "none"
  disk_image       = true
  format           = "qcow2"
  disk_size        = %q
  disk_compression = true
  accelerator      = %q
  headless         = true
  memory           = 2048
  cpus             = 2

  cd_files = ["/packer-config/meta-data", "/packer-config/user-data"]
  cd_label = "cidata"

  net_device     = "virtio-net"
  disk_interface = "virtio"

  ssh_username         = "debian"
  ssh_private_key_file = "/packer-config/id_ed25519"
  ssh_timeout          = "10m"

  shutdown_command = "sudo shutdown -P now"

  output_directory = %q
  vm_name          = %q
}

build {
  sources = ["source.qemu.customize"]

  provisioner "shell" {
    script          = "/packer-config/provision-customize.sh"
    execute_command = "sudo -S -E sh -c '{{ .Vars }} bash {{ .Path }}'"
  }
}
`, diskPath, customDiskSize, accelerator, outputDir, containerDiskFilename), nil
}

func (c *ImageController) ReconcileBuildJob(ctx context.Context, namespace, name string) error {
	buildJob, err := c.DynamicClient.Resource(VdiBuildJobGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get VdiBuildJob: %w", err)
	}

	// Snapshot the status seen at the start of this reconcile, before any
	// of the writes below mutate it - lets the terminal-transition branches
	// below observe a build duration exactly once, on the tick where the
	// job actually becomes Completed/Failed, not on every subsequent
	// reconcile of an already-terminal job.
	previousStatus, _, _ := unstructured.NestedString(buildJob.Object, "status", "status")

	// Read spec parameters
	customImageName, _, _ := unstructured.NestedString(buildJob.Object, "spec", "customImageName")
	if customImageName == "" {
		return fmt.Errorf("spec.customImageName is required")
	}

	// Fetch custom image metadata
	customImage, err := c.DynamicClient.Resource(VdiCustomImageGVR).Namespace(namespace).Get(ctx, customImageName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get VdiCustomImage: %w", err)
	}

	baseImage, _, _ := unstructured.NestedString(customImage.Object, "spec", "baseImage")
	if baseImage == "" {
		baseImage = "local-registry.registry.svc.cluster.local:5000/vdi/base-debian:latest"
	}

	aptPackages, _, _ := unstructured.NestedStringSlice(customImage.Object, "spec", "aptPackages")
	pipPackages, _, _ := unstructured.NestedStringSlice(customImage.Object, "spec", "pipPackages")
	envMap, _, _ := unstructured.NestedMap(customImage.Object, "spec", "envVariables")

	envVariables := make(map[string]string)
	for k, v := range envMap {
		if strVal, ok := v.(string); ok {
			envVariables[k] = strVal
		}
	}

	ownerID, _, _ := unstructured.NestedString(customImage.Object, "spec", "ownerId")
	if ownerID == "" {
		ownerID = "system"
	}

	builtImage := fmt.Sprintf("local-registry.registry.svc.cluster.local:5000/vdi/%s/%s:latest", ownerID, customImageName)
	destination := builtImage

	dockerfileName := fmt.Sprintf("dockerfile-%s", name)
	timestamp := time.Now().Format("20060102150405")
	dockerfileConfigMap := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]interface{}{
				"name":      dockerfileName,
				"namespace": namespace,
				"ownerReferences": []interface{}{
					map[string]interface{}{
						"apiVersion":         buildJob.GetAPIVersion(),
						"kind":               buildJob.GetKind(),
						"name":               buildJob.GetName(),
						"uid":                string(buildJob.GetUID()),
						"controller":         true,
						"blockOwnerDeletion": true,
					},
				},
			},
			"data": map[string]interface{}{
				"Dockerfile": generateContainerDiskDockerfile(),
			},
		},
	}

	_, err = c.DynamicClient.Resource(ConfigMapGVR).Namespace(namespace).Create(ctx, dockerfileConfigMap, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("failed to create ConfigMap: %w", err)
	}

	diskPath := fmt.Sprintf("/workspace/%s", containerDiskFilename)
	packerOutputDir := "/workspace/packer-output"

	instanceID := string(buildJob.GetUID())
	if instanceID == "" {
		instanceID = fmt.Sprintf("%s-%s", name, timestamp)
	}

	provisionScript, err := generateProvisionerScript(envVariables, aptPackages, pipPackages)
	if err != nil {
		return fmt.Errorf("failed to generate disk customization provisioner script: %w", err)
	}
	metaData := generateMetaData(instanceID)
	sshPrivateKey, sshPublicKey, err := generateSSHKeyPair()
	if err != nil {
		return fmt.Errorf("failed to generate SSH keypair for customization build: %w", err)
	}
	userData := generateUserData(sshPublicKey)
	packerTemplate, err := generatePackerTemplate(diskPath, packerOutputDir)
	if err != nil {
		return fmt.Errorf("failed to generate Packer customization template: %w", err)
	}

	apiVersion := buildJob.GetAPIVersion()
	kind := buildJob.GetKind()

	packerConfigSecretName := fmt.Sprintf("packer-config-%s", name)
	packerConfigSecret := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]interface{}{
				"name":      packerConfigSecretName,
				"namespace": namespace,
				"ownerReferences": []interface{}{
					map[string]interface{}{
						"apiVersion":         apiVersion,
						"kind":               kind,
						"name":               buildJob.GetName(),
						"uid":                string(buildJob.GetUID()),
						"controller":         true,
						"blockOwnerDeletion": true,
					},
				},
			},
			"type": "Opaque",
			"stringData": map[string]interface{}{
				"customize.pkr.hcl":      packerTemplate,
				"meta-data":              metaData,
				"user-data":              userData,
				"provision-customize.sh": provisionScript,
				"id_ed25519":             sshPrivateKey,
			},
		},
	}

	_, err = c.DynamicClient.Resource(SecretGVR).Namespace(namespace).Create(ctx, packerConfigSecret, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		_, err = c.DynamicClient.Resource(SecretGVR).Namespace(namespace).Update(ctx, packerConfigSecret, metav1.UpdateOptions{})
		if err != nil {
			return fmt.Errorf("failed to update existing packer-config Secret: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("failed to create packer-config Secret: %w", err)
	}

	// Reconcile build Pod: an init-container chain performs the offline disk
	// customization (Task 2 — extraction then Packer build), then the
	// unchanged Kaniko container packages and pushes the resulting disk as a
	// containerDisk image, preserving the push/RBAC path from AC 3 as-is.
	podName := fmt.Sprintf("kaniko-%s", name)
	runAsUser := int64(0)
	allowPrivilegeEscalation := false

	customizeVolumeMounts := []interface{}{
		map[string]interface{}{"name": "workspace", "mountPath": "/workspace"},
		map[string]interface{}{"name": "packer-config", "mountPath": "/packer-config", "readOnly": true},
	}
	customizeSecurityContext := map[string]interface{}{
		"runAsUser":                runAsUser,
		"allowPrivilegeEscalation": allowPrivilegeEscalation,
	}
	if isKvmEnabled() {
		customizeVolumeMounts = append(customizeVolumeMounts, map[string]interface{}{"name": "kvm", "mountPath": "/dev/kvm"})
		// Kubernetes hostPath device mounts don't grant device-cgroup access on
		// their own (unlike Docker's --device flag), so /dev/kvm ioctls fail with
		// "Operation not permitted" unless the container is privileged.
		customizeSecurityContext["privileged"] = true
		customizeSecurityContext["allowPrivilegeEscalation"] = true
	}

	podVolumes := []interface{}{
		map[string]interface{}{
			"name":     "tools",
			"emptyDir": map[string]interface{}{},
		},
		map[string]interface{}{
			"name": "dockerfile-src",
			"configMap": map[string]interface{}{
				"name": dockerfileName,
			},
		},
		map[string]interface{}{
			"name": "packer-config",
			"secret": map[string]interface{}{
				"secretName":  packerConfigSecretName,
				"defaultMode": int64(0600),
			},
		},
		map[string]interface{}{
			"name":     "workspace",
			"emptyDir": map[string]interface{}{},
		},
		map[string]interface{}{
			"name":     "cache",
			"emptyDir": map[string]interface{}{},
		},
	}
	if isKvmEnabled() {
		podVolumes = append(podVolumes, map[string]interface{}{
			"name": "kvm",
			"hostPath": map[string]interface{}{
				"path": "/dev/kvm",
				"type": "CharDevice",
			},
		})
	}

	podSpec := map[string]interface{}{
		"restartPolicy": "Never",
		"initContainers": []interface{}{
			map[string]interface{}{
				// Shuttles a static busybox binary into the shared "tools" volume
				// and stages the Dockerfile into the writable workspace. This is
				// needed because the base containerDisk image below (FROM scratch)
				// has no shell or coreutils of its own.
				"name":  "prepare-tools",
				"image": toolsImage(),
				"command": []interface{}{
					"sh", "-c", "cp /bin/busybox /tools/busybox && cp /dockerfile-src/Dockerfile /workspace/Dockerfile",
				},
				"securityContext": map[string]interface{}{
					"runAsUser":                runAsUser,
					"allowPrivilegeEscalation": allowPrivilegeEscalation,
				},
				"volumeMounts": []interface{}{
					map[string]interface{}{"name": "tools", "mountPath": "/tools"},
					map[string]interface{}{"name": "dockerfile-src", "mountPath": "/dockerfile-src", "readOnly": true},
					map[string]interface{}{"name": "workspace", "mountPath": "/workspace"},
				},
			},
			map[string]interface{}{
				// Extracts the base disk (/disk/*) from the base containerDisk
				// image using the busybox binary bind-mounted from "tools". The
				// base image's own filesystem is never executed — only its
				// mounted /disk/ content is read — since it is FROM scratch.
				"name":  "extract-base-disk",
				"image": baseImage,
				"command": []interface{}{
					"/tools/busybox", "sh", "-c", fmt.Sprintf("for f in /disk/*; do if [ -f \"$f\" ]; then /tools/busybox cp \"$f\" /workspace/%s; break; fi; done", containerDiskFilename),
				},
				"securityContext": map[string]interface{}{
					"runAsUser":                runAsUser,
					"allowPrivilegeEscalation": allowPrivilegeEscalation,
				},
				"volumeMounts": []interface{}{
					map[string]interface{}{"name": "tools", "mountPath": "/tools", "readOnly": true},
					map[string]interface{}{"name": "workspace", "mountPath": "/workspace"},
				},
			},
			map[string]interface{}{
				// Applies the recipe (apt/pip/env) to the extracted disk offline by
				// booting it via Packer's hashicorp/qemu plugin (pointed at the
				// already-extracted qcow2 instead of an ISO/cloud-image source) and
				// running the generated provisioner script over SSH, KVM-accelerated
				// when /dev/kvm is present. Overrides the image's ENTRYPOINT (packer)
				// with an explicit shell so the packer build output — written to
				// packerOutputDir, not diskPath, since Packer's qemu builder always
				// writes to a fresh output_directory — can be copied back over the
				// extracted disk for the unchanged Kaniko packaging stage to consume.
				// Runs privileged only when KVM-accelerated (see customizeSecurityContext
				// above) — the TCG software-emulation fallback needs no elevated access.
				"name":  "customize-disk",
				"image": diskCustomizerImage(),
				"command": []interface{}{
					"sh", "-c",
					fmt.Sprintf(
						"packer build -force /packer-config/customize.pkr.hcl && cp %s/%s %s",
						packerOutputDir, containerDiskFilename, diskPath,
					),
				},
				"securityContext": customizeSecurityContext,
				"volumeMounts":    customizeVolumeMounts,
			},
		},
		"containers": []interface{}{
			map[string]interface{}{
				"name":  "kaniko-executor",
				"image": "gcr.io/kaniko-project/executor:v1.20.0", // Pin to stable tag
				"args": []interface{}{
					"--dockerfile=/workspace/Dockerfile",
					"--context=dir:///workspace",
					fmt.Sprintf("--destination=%s", destination),
					"--insecure",
					"--skip-tls-verify",
					"--cache=true",
					"--cache-dir=/cache",
				},
				"securityContext": map[string]interface{}{
					"runAsUser":                runAsUser,
					"allowPrivilegeEscalation": allowPrivilegeEscalation,
				},
				"volumeMounts": []interface{}{
					map[string]interface{}{
						"name":      "workspace",
						"mountPath": "/workspace",
						"readOnly":  true, // Fix to mount read-only
					},
					map[string]interface{}{
						"name":      "cache",
						"mountPath": "/cache",
					},
				},
			},
		},
		"volumes": podVolumes,
	}

	// Set configurable serviceAccountName if provided
	if c.KanikoServiceAccount != "" {
		podSpec["serviceAccountName"] = c.KanikoServiceAccount
	}

	pod := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]interface{}{
				"name":      podName,
				"namespace": namespace,
				"labels": map[string]interface{}{
					"vdi.corp.internal/type": "kaniko-build",
				},
				"ownerReferences": []interface{}{
					map[string]interface{}{
						"apiVersion":         apiVersion,
						"kind":               kind,
						"name":               buildJob.GetName(),
						"uid":                string(buildJob.GetUID()),
						"controller":         true,
						"blockOwnerDeletion": true,
					},
				},
			},
			"spec": podSpec,
		},
	}

	existingPod, err := c.DynamicClient.Resource(PodGVR).Namespace(namespace).Get(ctx, podName, metav1.GetOptions{})
	podExists := true
	if err != nil {
		if apierrors.IsNotFound(err) {
			podExists = false
		} else {
			return fmt.Errorf("failed to check Kaniko Pod: %w", err)
		}
	}

	if !podExists {
		slog.Info("Creating build Pod for build job", "namespace", namespace, "pod", podName)
		_, err = c.DynamicClient.Resource(PodGVR).Namespace(namespace).Create(ctx, pod, metav1.CreateOptions{})
		if err != nil {
			return fmt.Errorf("failed to create build Pod: %w", err)
		}

		err = c.updateStatus(ctx, namespace, name, "Running", 10, "Starting disk build pipeline...", "")
		if err != nil {
			return err
		}
		return c.updateCustomImageStatus(ctx, namespace, customImageName, customImage, "Building", "", "")
	}

	// Update status based on Pod phase. Pod phase stays "Pending" for the
	// entire initContainer chain (disk extraction + virt-customize, Task 2)
	// and only becomes "Running" once the Kaniko container itself starts, so
	// each phase below still maps to a single, accurately-named stage.
	phase, _, _ := unstructured.NestedString(existingPod.Object, "status", "phase")
	if phase == "" {
		phase = "Pending"
	}

	switch phase {
	case "Succeeded":
		slog.Info("Disk build pipeline succeeded", "namespace", namespace, "job", name)
		buildDuration := time.Since(buildJob.GetCreationTimestamp().Time)
		elapsed := buildDuration.Round(time.Second).String()
		err = c.updateStatus(ctx, namespace, name, "Completed", 100, "Build completed successfully", elapsed)
		if err != nil {
			return err
		}
		// Observe only after the terminal status write succeeded: a failed
		// write re-runs this branch next tick and would double-count. (The
		// two production replicas run this controller without leader
		// election, so both can observe the same transition in one tick -
		// see the note in batch_controller.go's ReconcileBatchJob.)
		if previousStatus != "Completed" {
			metrics.ObserveImageBuildDuration("Completed", buildDuration.Seconds())
		}
		// builtImage is now a containerDisk artifact ref (qcow2/raw packaged via
		// FROM scratch + COPY, AD-3), not an OCI app image; CustomImageStatus.
		// BuiltImage is still a plain string (types.go), so no schema change.
		return c.updateCustomImageStatus(ctx, namespace, customImageName, customImage, "Built", builtImage, timestamp)
	case "Failed":
		stage := failedBuildStage(existingPod)
		slog.Warn("Disk build pipeline failed", "namespace", namespace, "job", name, "stage", stage)
		err = c.updateStatus(ctx, namespace, name, "Failed", 100, fmt.Sprintf("Build failed during %s", stage), "")
		if err != nil {
			return err
		}
		if previousStatus != "Failed" {
			metrics.ObserveImageBuildDuration("Failed", time.Since(buildJob.GetCreationTimestamp().Time).Seconds())
		}
		return c.updateCustomImageStatus(ctx, namespace, customImageName, customImage, "Failed", "", "")
	case "Running":
		err = c.updateStatus(ctx, namespace, name, "Running", 80, "Packaging containerDisk image via Kaniko...", "")
		if err != nil {
			return err
		}
		return c.updateCustomImageStatus(ctx, namespace, customImageName, customImage, "Building", "", "")
	default: // Pending
		// Map Pending phase to Running status per AC4 requirements
		err = c.updateStatus(ctx, namespace, name, "Running", 40, "Customizing disk image (extracting base disk, installing packages)...", "")
		if err != nil {
			return err
		}
		return c.updateCustomImageStatus(ctx, namespace, customImageName, customImage, "Building", "", "")
	}
}

// failedBuildStage inspects the Pod's init/container statuses to report which
// stage of the multi-stage build (Task 2's disk extraction/customization vs
// the unchanged Kaniko packaging step) actually failed, instead of collapsing
// every failure into a generic "Kaniko" message.
func failedBuildStage(pod *unstructured.Unstructured) string {
	initStatuses, _, _ := unstructured.NestedSlice(pod.Object, "status", "initContainerStatuses")
	for _, raw := range initStatuses {
		st, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		name, _, _ := unstructured.NestedString(st, "name")
		exitCode, found, _ := unstructured.NestedInt64(st, "state", "terminated", "exitCode")
		if found && exitCode != 0 {
			return name
		}
	}
	return "kaniko-executor"
}

func (c *ImageController) updateStatus(ctx context.Context, namespace, name string, status string, progress int, logSummary, buildTime string) error {
	buildJob, err := c.DynamicClient.Resource(BuildJobGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to fetch latest build job status: %w", err)
	}

	statusMap := map[string]interface{}{
		"status":   status,
		"progress": int64(progress),
	}
	if logSummary != "" {
		statusMap["logSummary"] = logSummary
	}
	if buildTime != "" {
		statusMap["buildTime"] = buildTime
	}

	err = unstructured.SetNestedMap(buildJob.Object, statusMap, "status")
	if err != nil {
		return fmt.Errorf("failed to set status nested map: %w", err)
	}

	_, err = c.DynamicClient.Resource(BuildJobGVR).Namespace(namespace).UpdateStatus(ctx, buildJob, metav1.UpdateOptions{})
	if err != nil {
		_, err = c.DynamicClient.Resource(BuildJobGVR).Namespace(namespace).Update(ctx, buildJob, metav1.UpdateOptions{})
	}
	return err
}

func (c *ImageController) updateCustomImageStatus(ctx context.Context, namespace, name string, customImage *unstructured.Unstructured, status string, builtImage string, timestamp string) error {
	ci, err := c.DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}

	statusMap, found, _ := unstructured.NestedMap(ci.Object, "status")
	if !found || statusMap == nil {
		statusMap = make(map[string]interface{})
	}
	statusMap["status"] = status
	if builtImage != "" {
		statusMap["builtImage"] = builtImage
		statusMap["lastBuiltTime"] = time.Now().Format(time.RFC3339)
	}

	err = unstructured.SetNestedMap(ci.Object, statusMap, "status")
	if err != nil {
		return fmt.Errorf("failed to set custom image status map: %w", err)
	}

	_, err = c.DynamicClient.Resource(CustomImageGVR).Namespace(namespace).UpdateStatus(ctx, ci, metav1.UpdateOptions{})
	if err != nil {
		_, err = c.DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Update(ctx, ci, metav1.UpdateOptions{})
	}
	return err
}

func (c *ImageController) Start(ctx context.Context) {
	if c.DynamicClient == nil {
		slog.Error("DynamicClient is nil, skipping reconciliation loop")
		return
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	slog.Info("Starting VdiBuildJob reconciliation loop")
	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping VdiBuildJob reconciliation loop")
			return
		case <-ticker.C:
			list, err := c.DynamicClient.Resource(BuildJobGVR).List(ctx, metav1.ListOptions{})
			if err != nil {
				slog.Error("Failed to list VdiBuildJobs for reconciliation", "error", err)
				continue
			}

			inProgress := 0
			for _, item := range list.Items {
				status, _, _ := unstructured.NestedString(item.Object, "status", "status")
				if status != "Completed" && status != "Failed" {
					inProgress++
				}
			}
			metrics.SetBuildsInProgress(float64(inProgress))

			for _, item := range list.Items {
				err = c.ReconcileBuildJob(ctx, item.GetNamespace(), item.GetName())
				if err != nil {
					slog.Error("Failed to reconcile VdiBuildJob", "namespace", item.GetNamespace(), "name", item.GetName(), "error", err)
				}
			}
		}
	}
}

func StartMockImageController(ctx context.Context, client dynamic.Interface) {
	if client == nil {
		slog.Error("Dynamic client is nil, skipping mock reconciliation loop")
		return
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	slog.Info("Starting Mock Image Controller reconciliation loop")

	for {
		select {
		case <-ctx.Done():
			slog.Info("Stopping Mock Image Controller")
			return
		case <-ticker.C:
			list, err := client.Resource(BuildJobGVR).List(ctx, metav1.ListOptions{})
			if err != nil {
				continue
			}

			for _, item := range list.Items {
				err = reconcileMockBuildJob(ctx, client, &item)
				if err != nil {
					slog.Error("Mock Image Controller failed to reconcile BuildJob",
						"namespace", item.GetNamespace(),
						"name", item.GetName(),
						"error", err)
				}
			}
		}
	}
}

func reconcileMockBuildJob(ctx context.Context, client dynamic.Interface, job *unstructured.Unstructured) error {
	namespace := job.GetNamespace()
	name := job.GetName()

	status, _, _ := unstructured.NestedString(job.Object, "status", "status")
	progress, _, _ := unstructured.NestedInt64(job.Object, "status", "progress")

	customImageName, found, err := unstructured.NestedString(job.Object, "spec", "customImageName")
	if err != nil || !found || customImageName == "" {
		return fmt.Errorf("customImageName spec not found")
	}
	user, _, _ := unstructured.NestedString(job.Object, "spec", "user")

	customImage, err := client.Resource(CustomImageGVR).Namespace(namespace).Get(ctx, customImageName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get VdiCustomImage %s: %w", customImageName, err)
	}
	profileName, _, _ := unstructured.NestedString(customImage.Object, "spec", "profileName")

	if status == "" || status == "Pending" {
		status = "Running"
		progress = 10
		slog.Info("Mock Image Controller: starting build job", "namespace", namespace, "name", name)
	} else if status == "Running" {
		progress += 20
		if progress >= 100 {
			progress = 100
			status = "Completed"
			slog.Info("Mock Image Controller: completed build job", "namespace", namespace, "name", name)
		}
	} else {
		return nil
	}

	statusMap := map[string]interface{}{
		"status":   status,
		"progress": progress,
	}
	if status == "Completed" {
		statusMap["logSummary"] = "Build completed successfully (mock)"
		statusMap["buildTime"] = "10s"
	} else {
		statusMap["logSummary"] = fmt.Sprintf("Customizing disk image... %d%%", progress)
	}

	err = unstructured.SetNestedMap(job.Object, statusMap, "status")
	if err != nil {
		return err
	}
	_, err = client.Resource(BuildJobGVR).Namespace(namespace).UpdateStatus(ctx, job, metav1.UpdateOptions{})
	if err != nil {
		_, err = client.Resource(BuildJobGVR).Namespace(namespace).Update(ctx, job, metav1.UpdateOptions{})
		if err != nil {
			return err
		}
	}

	imageStatus := "Building"
	builtImage := ""
	if status == "Completed" {
		imageStatus = "Built"
		registry := os.Getenv("KANIKO_REGISTRY")
		if registry == "" {
			registry = "local-registry.registry.svc.cluster.local:5000"
		}
		// Same tag scheme as the live reconciler (Subtask 3.2): the naming
		// stays app-image-shaped since it's still just an OCI tag, but it now
		// resolves to a containerDisk image, not a runnable app image.
		builtImage = fmt.Sprintf("%s/vdi/%s:%s-%s", registry, user, profileName, time.Now().Format("20060102-150405"))
	}

	ci, err := client.Resource(CustomImageGVR).Namespace(namespace).Get(ctx, customImageName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	h, _, _ := unstructured.NestedString(ci.Object, "status", "configHash")
	ciStatus := map[string]interface{}{
		"status":     imageStatus,
		"configHash": h,
	}
	if builtImage != "" {
		ciStatus["builtImage"] = builtImage
		ciStatus["lastBuiltTime"] = time.Now().Format(time.RFC3339)
	}

	err = unstructured.SetNestedMap(ci.Object, ciStatus, "status")
	if err != nil {
		return err
	}
	_, err = client.Resource(CustomImageGVR).Namespace(namespace).UpdateStatus(ctx, ci, metav1.UpdateOptions{})
	if err != nil {
		_, err = client.Resource(CustomImageGVR).Namespace(namespace).Update(ctx, ci, metav1.UpdateOptions{})
	}
	return err
}
