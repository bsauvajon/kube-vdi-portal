#!/bin/bash
# Renders deploy/production/ via kustomize and schema-validates the output with
# kubeconform. Same command path is used locally and in CI (packaging-validation
# job in .github/workflows/ci.yml) so results are deterministic in both places.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_DIR="${PROJECT_ROOT}/deploy/production"
KUBERNETES_VERSION="${KUBERNETES_VERSION:-1.30.0}"

for bin in kustomize kubeconform; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: '${bin}' not found on PATH." >&2
    case "${bin}" in
      kustomize)
        echo "Install: go install sigs.k8s.io/kustomize/kustomize/v5@v5.4.3" >&2
        ;;
      kubeconform)
        echo "Install: go install github.com/yannh/kubeconform/cmd/kubeconform@v0.6.7" >&2
        ;;
    esac
    exit 1
  fi
done

echo "==> Rendering ${MANIFEST_DIR} with kustomize..."
rendered="$(kustomize build "${MANIFEST_DIR}")"

# CI validates the base with its intentional __PLACEHOLDER__ tokens still in place
# (schema shape only). Before actually applying to a cluster, re-run this script with
# STRICT_NO_PLACEHOLDERS=1 against your substituted overlay to catch leftover tokens.
if [ "${STRICT_NO_PLACEHOLDERS:-0}" = "1" ]; then
  echo "==> Checking for unreplaced __PLACEHOLDER__ tokens..."
  if placeholders="$(echo "${rendered}" | grep -oE '__[A-Z_]+__' | sort -u)" && [ -n "${placeholders}" ]; then
    echo "ERROR: rendered manifests still contain unreplaced placeholders:" >&2
    echo "${placeholders}" >&2
    echo "Run 'kustomize edit set image ...' / substitute env-specific values before applying." >&2
    exit 1
  fi
fi

echo "==> Validating rendered manifests against Kubernetes ${KUBERNETES_VERSION} schemas..."
# -skip CiliumNetworkPolicy: kubeconform ships no schema for this Cilium CRD kind
# (requires Cilium as CNI, see ciliumnetworkpolicy.yaml). Every other kind still
# fails on missing/invalid schema — this does not blanket-ignore unknown kinds.
echo "${rendered}" | kubeconform \
  -strict \
  -summary \
  -skip CiliumNetworkPolicy \
  -kubernetes-version "${KUBERNETES_VERSION}"

echo "==> Packaging validation passed."
