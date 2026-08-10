#!/bin/bash
# scripts/build-base-image.sh
# Builds the KasmVNC-enabled base image via Packer, then pushes it to the
# local k3d registry. The Packer template (packer/base-image.pkr.hcl) is
# environment-agnostic and reusable as-is in CI/prod pipelines; only the
# local-registry push below is dev-specific.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> Installing host dependencies (qemu-utils, podman, unzip)..."
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y qemu-utils qemu-system-x86 podman unzip xorriso

PACKER_VERSION="1.11.2"
if ! command -v packer >/dev/null 2>&1; then
    echo "==> Installing Packer ${PACKER_VERSION}..."
    ARCH=$(dpkg --print-architecture)
    TMP_DIR="$(mktemp -d)"
    curl -fL "https://releases.hashicorp.com/packer/${PACKER_VERSION}/packer_${PACKER_VERSION}_linux_${ARCH}.zip" -o "${TMP_DIR}/packer_${PACKER_VERSION}_linux_${ARCH}.zip"
    curl -fL "https://releases.hashicorp.com/packer/${PACKER_VERSION}/packer_${PACKER_VERSION}_SHA256SUMS" -o "${TMP_DIR}/packer.sha256sums"
    (cd "${TMP_DIR}" && grep "linux_${ARCH}.zip" packer.sha256sums | sha256sum -c -)
    unzip -o "${TMP_DIR}/packer_${PACKER_VERSION}_linux_${ARCH}.zip" -d /usr/local/bin
    rm -rf "${TMP_DIR}"
fi

# Clean up Podman and K3s caches before building to free up space
podman system prune -f || true
k3s crictl rmi --prune || true
rm -rf /var/tmp/packer-base-image/output || true

echo "==> Building base image with Packer..."
cd "${PROJECT_ROOT}/packer"
packer init .
packer build .

QCOW2_PATH="/var/tmp/packer-base-image/output/base-debian/base-debian.qcow2"
if [ ! -f "${QCOW2_PATH}" ]; then
    echo "ERROR: Packer build did not produce ${QCOW2_PATH}." >&2
    exit 1
fi

"${PROJECT_ROOT}/scripts/import-local.sh" "${QCOW2_PATH}"
