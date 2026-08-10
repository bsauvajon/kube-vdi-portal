#!/bin/bash
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${PROJECT_ROOT}/bin"

if command -v k3d &> /dev/null; then
    K3D_CMD="k3d"
else
    K3D_CMD="${BIN_DIR}/k3d"
fi

CLUSTER_NAME="kube-vdi"

if [ -f "${K3D_CMD}" ] || command -v k3d &> /dev/null; then
    echo "==> Suppression du cluster k3d '${CLUSTER_NAME}'..."
    if ${K3D_CMD} cluster get ${CLUSTER_NAME} &> /dev/null; then
        ${K3D_CMD} cluster delete ${CLUSTER_NAME}
        echo "  [OK] Cluster '${CLUSTER_NAME}' supprimé."
    else
        echo "  [OK] Aucun cluster k3d '${CLUSTER_NAME}' actif trouvé."
    fi
else
    echo "k3d n'est pas installé, aucun cluster à supprimer."
fi

# Arrêt du port-forward Keycloak s'il tourne
if [ -f "${PROJECT_ROOT}/.keycloak-portforward.pid" ]; then
    PID=$(cat "${PROJECT_ROOT}/.keycloak-portforward.pid")
    kill "${PID}" 2>/dev/null || true
    rm -f "${PROJECT_ROOT}/.keycloak-portforward.pid"
    echo "  [OK] Port-forward Keycloak arrêté."
fi

# Nettoyage des fichiers générés
rm -f "${PROJECT_ROOT}/.k3d-kubeconfig"
rm -f "${PROJECT_ROOT}/.env.local"
rm -f "${PROJECT_ROOT}/portal-frontend/.env.local"
echo "  [OK] Fichiers temporaires supprimés."
