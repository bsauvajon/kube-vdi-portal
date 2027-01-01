#!/bin/bash
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${PROJECT_ROOT}/bin"
mkdir -p "${BIN_DIR}"

echo "==> Vérification des dépendances locales..."

# 1. Détection/Téléchargement de k3d
if command -v k3d &> /dev/null; then
    K3D_CMD="k3d"
    echo "  [OK] k3d est déjà installé globalement."
else
    if [ -f "${BIN_DIR}/k3d" ]; then
        K3D_CMD="${BIN_DIR}/k3d"
        echo "  [OK] k3d trouvé localement dans ${BIN_DIR}/k3d."
    else
        echo "  [..] Téléchargement de k3d localement..."
        ARCH=$(uname -m)
        if [ "$ARCH" = "x86_64" ]; then
            K3D_ARCH="amd64"
        elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
            K3D_ARCH="arm64"
        else
            echo "Architecture non supportée pour le téléchargement automatique : $ARCH"
            exit 1
        fi
        curl -sSfL "https://github.com/k3d-io/k3d/releases/download/v5.6.0/k3d-linux-${K3D_ARCH}" -o "${BIN_DIR}/k3d"
        chmod +x "${BIN_DIR}/k3d"
        K3D_CMD="${BIN_DIR}/k3d"
        echo "  [OK] k3d installé localement dans ${BIN_DIR}/k3d."
    fi
fi

# 2. Détection/Téléchargement de kubectl
if command -v kubectl &> /dev/null; then
    KUBECTL_CMD="kubectl"
    echo "  [OK] kubectl est déjà installé globalement."
else
    if [ -f "${BIN_DIR}/kubectl" ]; then
        KUBECTL_CMD="${BIN_DIR}/kubectl"
        echo "  [OK] kubectl trouvé localement dans ${BIN_DIR}/kubectl."
    else
        echo "  [..] Téléchargement de kubectl localement..."
        ARCH=$(uname -m)
        if [ "$ARCH" = "x86_64" ]; then
            K8S_ARCH="amd64"
        elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
            K8S_ARCH="arm64"
        else
            echo "Architecture non supportée pour le téléchargement automatique : $ARCH"
            exit 1
        fi
        K8S_VERSION=$(curl -L -s https://dl.k8s.io/release/stable.txt)
        curl -sSfL "https://dl.k8s.io/release/${K8S_VERSION}/bin/linux/${K8S_ARCH}/kubectl" -o "${BIN_DIR}/kubectl"
        chmod +x "${BIN_DIR}/kubectl"
        KUBECTL_CMD="${BIN_DIR}/kubectl"
        echo "  [OK] kubectl installé localement dans ${BIN_DIR}/kubectl."
    fi
fi

# 3. Création du cluster k3d
CLUSTER_NAME="kube-vdi"
echo "==> Vérification du cluster k3d '${CLUSTER_NAME}'..."

VDI_HTTP_PORT="${VDI_HTTP_PORT:-8880}"
VDI_HTTPS_PORT="${VDI_HTTPS_PORT:-8843}"

if ${K3D_CMD} cluster get ${CLUSTER_NAME} &> /dev/null; then
    echo "  [OK] Le cluster k3d '${CLUSTER_NAME}' existe déjà."
    # Vérifie si le port HTTP requis est bien configuré sur le cluster existant
    if ! ${K3D_CMD} cluster get ${CLUSTER_NAME} -o json | grep -q "\"HostPort\":\"${VDI_HTTP_PORT}\""; then
        echo "  [WARNING] Le cluster existant '${CLUSTER_NAME}' ne semble pas exposer le port ${VDI_HTTP_PORT}."
        echo "            Si vous rencontrez des problèmes d'accès, veuillez recréer le cluster :"
        echo "            k3d cluster delete ${CLUSTER_NAME} && make local-up"
    fi
else
    # Vérification des conflits de ports locaux
    if (echo > /dev/tcp/127.0.0.1/${VDI_HTTP_PORT}) >/dev/null 2>&1; then
        echo "Erreur : Le port hôte ${VDI_HTTP_PORT} est déjà utilisé. Veuillez libérer ce port ou configurer VDI_HTTP_PORT." >&2
        exit 1
    fi
    if (echo > /dev/tcp/127.0.0.1/${VDI_HTTPS_PORT}) >/dev/null 2>&1; then
        echo "Erreur : Le port hôte ${VDI_HTTPS_PORT} est déjà utilisé. Veuillez libérer ce port ou configurer VDI_HTTPS_PORT." >&2
        exit 1
    fi

    echo "  [..] Création du cluster k3d '${CLUSTER_NAME}' avec registre docker local..."
    # Traefik reste actif (requis par l'AC "core services (DNS, Traefik) running") ; expose les ports configurés sur le loadbalancer k3d
    ${K3D_CMD} cluster create ${CLUSTER_NAME} \
        --registry-create registry.localhost:5001 \
        --port "${VDI_HTTP_PORT}:80@loadbalancer" \
        --port "${VDI_HTTPS_PORT}:443@loadbalancer" \
        --no-rollback
    echo "  [OK] Cluster '${CLUSTER_NAME}' créé avec succès."
fi

# 4. Écriture du fichier Kubeconfig local
echo "==> Extraction du Kubeconfig..."
export KUBECONFIG="${PROJECT_ROOT}/.k3d-kubeconfig"
${K3D_CMD} kubeconfig write ${CLUSTER_NAME} --output "${KUBECONFIG}"
chmod 600 "${KUBECONFIG}"
echo "  [OK] Fichier Kubeconfig écrit dans .k3d-kubeconfig."

# 5. Déploiement des CRD
echo "==> Déploiement des CustomResourceDefinitions (CRDs)..."
${KUBECTL_CMD} apply -f "${PROJECT_ROOT}/deploy/crds/"
echo "  [OK] CRDs appliquées."

# 6. Préparation du répertoire NFS simulé
echo "==> Préparation du répertoire NFS simulé..."
NFS_DIR="${PROJECT_ROOT}/.local-nfs"
mkdir -p "${NFS_DIR}/users"
echo "  [OK] Dossier NFS simulé créé dans ${NFS_DIR}."

# 7. Déploiement des ressources Mock initiales (profils VDI)
echo "==> Déploiement du profil VDI par défaut..."
mkdir -p "${PROJECT_ROOT}/deploy/mocks"
cat <<EOF > "${PROJECT_ROOT}/deploy/mocks/default-profiles.yaml"
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiProfile
metadata:
  name: default
spec:
  displayName: "Debian Desktop (Selkies)"
  description: "Environnement de bureau Debian XFCE standard pour le calcul scientifique."
  image: "localhost:30500/vdi/base-debian:latest"
  defaultResources:
    cpu: "2"
    ram: "8Gi"
---
# VdiSizeProfile seeding (Story 7.4, AC1). Exact T-shirt values previously
# hard-coded across the codebase. Lowercase metadata.name (K8s object names).
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSizeProfile
metadata:
  name: light
spec:
  displayName: "Light"
  description: "1 CPU, 2 Go de RAM"
  cpu: "1"
  ram: "2Gi"
  order: 1
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSizeProfile
metadata:
  name: standard
spec:
  displayName: "Standard"
  description: "2 CPU, 4 Go de RAM"
  cpu: "2"
  ram: "4Gi"
  order: 2
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSizeProfile
metadata:
  name: gpu
spec:
  displayName: "GPU"
  description: "4 CPU, 8 Go de RAM, 1 GPU"
  cpu: "4"
  ram: "8Gi"
  gpu: "1"
  order: 3
EOF

${KUBECTL_CMD} apply -f "${PROJECT_ROOT}/deploy/mocks/default-profiles.yaml"
echo "  [OK] Profil par défaut déployé."

# 8. Génération du fichier d'environnement local
echo "==> Génération de .env.local..."
cat <<EOF > "${PROJECT_ROOT}/.env.local"
# Variables d'environnement pour l'exécution locale de Kube-VDI
export KUBECONFIG="${KUBECONFIG}"
export NFS_MOUNT_PATH="${NFS_DIR}"
export DEV_MODE=true
# Console d'exploitation (story 7.1). Sans allowlist, /api/v1/operator/* est
# fail-closed et 'make run-operator' n'affiche que l'écran de refus. En mode
# local le portail envoie 'mock-token-<sujet>', et 'demo' est le sujet par
# défaut (cf. jwt_verifier.go et lib/api.ts) — d'où cette valeur.
# OPERATOR_EMAILS/OIDC_OPERATOR_GROUP restent vides : sans IdP réel, aucune
# claim email/groups n'est vérifiable ici.
export OPERATOR_SUBJECTS="demo"
# Proxy de port applicatif (CAP-14, issue #13). localtest.me et tous ses
# sous-domaines résolvent vers 127.0.0.1 : aucune entrée /etc/hosts n'est
# nécessaire. Le backend écoute en clair sur :8080, d'où l'URL
# http://<port>-<slug>.vdi.localtest.me:8080/ (cookie Secure désactivé en
# HTTP pur, cf. internal/proxy/port_proxy.go secureCookie).
export PORT_PROXY_DOMAIN="vdi.localtest.me"
export PORT_PROXY_ALLOWED_PORTS="3000,8000,8080,8888"
EOF
echo "  [OK] .env.local généré."
echo ""
echo "=========================================================================="
echo " Environnement local prêt ! Lisez .env.local ou lancez :"
echo "   source .env.local"
echo "=========================================================================="
