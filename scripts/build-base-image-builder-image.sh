#!/bin/bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_TAG="registry.local:5000/vdi-tools/base-image-builder:latest"

echo "==> Retrieving local registry IP and configuring hosts mapping on the host..."
REGISTRY_IP=$(kubectl get svc -n registry local-registry -o jsonpath='{.spec.clusterIP}')
if [ -z "${REGISTRY_IP}" ]; then
    echo "ERROR: Failed to retrieve local-registry ClusterIP." >&2
    exit 1
fi

echo "==> Mapping registry.local to ${REGISTRY_IP} in /etc/hosts..."
if [ -w /etc/hosts ]; then
    sed -i '/registry.local/d' /etc/hosts
    echo "${REGISTRY_IP} registry.local" >> /etc/hosts
elif command -v sudo >/dev/null 2>&1; then
    sudo sed -i '/registry.local/d' /etc/hosts
    echo "${REGISTRY_IP} registry.local" | sudo tee -a /etc/hosts >/dev/null
else
    echo "WARNING: Cannot write to /etc/hosts and sudo is unavailable. Ensure registry.local resolves to ${REGISTRY_IP}." >&2
fi

echo "==> Building base-image-builder tool image with Podman..."
podman build \
    --file "${PROJECT_ROOT}/packer/base-image-builder.Dockerfile" \
    --tag "${IMAGE_TAG}" \
    "${PROJECT_ROOT}/packer"

echo "==> Pushing base-image-builder tool image to local registry..."
TLS_VERIFY="${TLS_VERIFY:-false}"
podman push --tls-verify="${TLS_VERIFY}" "${IMAGE_TAG}"

echo "==> Clean up build workspace..."
podman image prune -f || true

echo "==> base-image-builder tool image build completed and pushed successfully (${IMAGE_TAG})."
