#!/bin/bash
# Entrypoint of the base-image-builder tool image (packer/base-image-builder.Dockerfile).
# Runs inside a Kubernetes Job: builds packer/base-image.pkr.hcl, then wraps the
# resulting qcow2 as a KubeVirt containerDisk and pushes it straight to the
# in-cluster registry Service — no host-level /etc/hosts, registries.yaml or
# k3s restart involved (unlike scripts/import-local.sh, which runs on the host).
set -euo pipefail

: "${REGISTRY:=local-registry.registry.svc.cluster.local:5000}"
: "${IMAGE_REPO:=vdi/base-debian}"
: "${IMAGE_TAG:=latest}"
: "${OUTPUT_DIR:=/build/output}"
: "${PODMAN_ROOT:=/build/containers-storage}"

IMAGE_REF="${REGISTRY}/${IMAGE_REPO}:${IMAGE_TAG}"

echo "==> Building base image with Packer..."
cd /packer
packer init .
packer build -var "output_directory=${OUTPUT_DIR}" .

QCOW2_PATH="${OUTPUT_DIR}/base-debian.qcow2"
if [ ! -f "${QCOW2_PATH}" ]; then
    echo "ERROR: Packer build did not produce ${QCOW2_PATH}." >&2
    exit 1
fi

echo "==> Wrapping ${QCOW2_PATH} into a KubeVirt containerDisk OCI image..."
# vfs storage driver: no overlayfs/fuse device required, works in an
# unprivileged container with no extra capabilities.
tar -c --transform="s|$(basename "${QCOW2_PATH}")|disk/disk.img|" -C "$(dirname "${QCOW2_PATH}")" "$(basename "${QCOW2_PATH}")" \
    | podman --storage-driver=vfs --root "${PODMAN_ROOT}" import - "${IMAGE_REF}"

echo "==> Pushing containerDisk to ${IMAGE_REF}..."
podman --storage-driver=vfs --root "${PODMAN_ROOT}" push --tls-verify=false "${IMAGE_REF}"

echo "==> Base image build completed and pushed successfully (${IMAGE_REF})."
