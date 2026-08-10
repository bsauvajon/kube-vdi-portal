#!/bin/bash
# scripts/import-local.sh <path-to-qcow2>
# Local-dev-only: packages a qcow2 disk built by Packer into a KubeVirt
# containerDisk OCI image and pushes it to the k3d local registry.
# NOT part of the reusable Packer pipeline — CI/prod pushes through its
# own registry/pipeline instead of this local-registry/k3s dance.
set -euo pipefail

QCOW2_PATH="${1:?Usage: import-local.sh <path-to-qcow2>}"
if [ ! -f "${QCOW2_PATH}" ]; then
    echo "ERROR: ${QCOW2_PATH} does not exist." >&2
    exit 1
fi

echo "==> Retrieving local registry IP and configuring hosts mapping on the host..."
REGISTRY_IP=$(kubectl get svc -n registry local-registry -o jsonpath='{.spec.clusterIP}')
if [ -z "${REGISTRY_IP}" ]; then
    echo "ERROR: Failed to retrieve local-registry ClusterIP." >&2
    exit 1
fi

echo "==> Mapping registry.local to ${REGISTRY_IP} in /etc/hosts..."
sed -i '/registry.local/d' /etc/hosts
echo "${REGISTRY_IP} registry.local" >> /etc/hosts

echo "==> Configuring containerd registries in K3s..."
cat <<REGISTRIES > /etc/rancher/k3s/registries.yaml
mirrors:
  "local-registry.registry.svc.cluster.local:5000":
    endpoint:
      - "http://${REGISTRY_IP}:5000"
  "registry.local":
    endpoint:
      - "http://${REGISTRY_IP}:5000"
configs:
  "local-registry.registry.svc.cluster.local:5000":
    tls:
      insecure_skip_verify: true
  "registry.local":
    tls:
      insecure_skip_verify: true
REGISTRIES

echo "==> Restarting k3s service..."
systemctl restart k3s

echo "==> Waiting for k3s node to be Ready..."
kubectl wait node --all --for=condition=Ready --timeout=1m

echo "==> Waiting for Local Container Registry rollout to finish..."
kubectl rollout status deployment/local-registry -n registry --timeout=2m

echo "==> Waiting for Local Container Registry to accept connections..."
for i in {1..30}; do
    if curl -s -f "http://registry.local:5000/v2/" &>/dev/null; then
        echo "==> Local Container Registry is ready!"
        break
    fi
    echo "==> Registry not ready yet, retrying in 2s..."
    sleep 2
done

if ! curl -s -f "http://registry.local:5000/v2/" &>/dev/null; then
    echo "ERROR: Local Container Registry did not become ready in time." >&2
    exit 1
fi

echo "==> Importing ${QCOW2_PATH} into Podman as containerDisk..."
tar -c --transform="s|$(basename "${QCOW2_PATH}")|disk/disk.img|" -C "$(dirname "${QCOW2_PATH}")" "$(basename "${QCOW2_PATH}")" \
    | podman import - registry.local:5000/vdi/base-debian:latest

echo "==> Pushing containerDisk to local registry..."
podman push --tls-verify=false registry.local:5000/vdi/base-debian:latest

echo "==> Clean up build workspace..."
podman image prune -f || true

echo "==> Base image build completed and pushed successfully."
