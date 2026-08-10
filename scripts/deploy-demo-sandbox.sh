#!/bin/bash
# deploy-demo-sandbox.sh
# Automates the setup of a complete demo sandbox environment.
# Target OS: Ubuntu Server 22.04 LTS

set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Detect the primary IP of this server (used for OIDC issuer and redirect URIs)
SERVER_IP=$(hostname -I | awk '{print $1}')
if [ -z "${SERVER_IP}" ]; then
    echo "  [ERREUR] Impossible de détecter l'IP du serveur via 'hostname -I'." >&2
    echo "  Vérifiez la configuration réseau, ou définissez SERVER_IP manuellement." >&2
    exit 1
fi
echo "  Server IP detected: ${SERVER_IP}"

echo "==> [1/9] Checking system hardware virtualization..."
if [ -c /dev/kvm ]; then
    echo "  [OK] Hardware virtualization support (/dev/kvm) detected."
    USE_EMULATION="false"
else
    echo "  [WARNING] /dev/kvm not found. Falling back to QEMU software emulation."
    USE_EMULATION="true"
fi

echo "==> [2/9] Installing k3s (Kubernetes light) without Traefik..."
curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable=traefik --disable=servicelb --write-kubeconfig-mode 644" sh -

# Export Kubeconfig
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
echo "  [OK] k3s installed successfully."

echo "==> [3/9] Deploying Gateway API CRDs..."
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.1.0/standard-install.yaml
echo "  [OK] Gateway API CRDs deployed."

echo "==> [4/9] Installing KubeVirt Operator & CRs..."
# Pinned to the production-tested version (see "KubeVirt Prerequisites" in
# docs/deployment/production.md) rather than tracking latest, so the sandbox
# stays in lockstep with production.
KV_VERSION="v1.8.4"
echo "  Deploying KubeVirt version ${KV_VERSION}..."

kubectl apply -f "https://github.com/kubevirt/kubevirt/releases/download/${KV_VERSION}/kubevirt-operator.yaml"
kubectl apply -f "https://github.com/kubevirt/kubevirt/releases/download/${KV_VERSION}/kubevirt-cr.yaml"

echo "  Waiting for KubeVirt operator to be Ready..."
kubectl wait -n kubevirt deployment/virt-operator --for=condition=Available --timeout=5m

# Always enable the virtiofs storage-volumes feature gate (required for the
# JuiceFS home-dir mount, see session_controller.go); additionally configure
# software emulation if requested. Merged into a single patch call.
if [ "$USE_EMULATION" = "true" ]; then
    echo "  Configuring KubeVirt to use software emulation and enabling virtiofs storage volumes feature gate..."
    kubectl patch kubevirt kubevirt -n kubevirt --type merge -p '{"spec":{"configuration":{"developerConfiguration":{"useEmulation":true,"featureGates":["EnableVirtioFsStorageVolumes"]}}}}'
else
    echo "  Enabling virtiofs storage volumes feature gate..."
    kubectl patch kubevirt kubevirt -n kubevirt --type merge -p '{"spec":{"configuration":{"developerConfiguration":{"useEmulation":false,"featureGates":["EnableVirtioFsStorageVolumes"]}}}}'
fi

echo "  Waiting for KubeVirt initialization to complete (Available phase)..."
kubectl wait -n kubevirt kubevirt/kubevirt --for=condition=Available --timeout=5m

echo "  [OK] KubeVirt deployed successfully."

echo "==> [5/9] Cleaning up and deploying VDI CRDs and reference data..."
# 1. Clean up old user namespaces (matching vdi-*)
USER_NAMESPACES=$(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}' | tr ' ' '\n' | grep '^vdi-' || true)
if [ -n "${USER_NAMESPACES}" ]; then
    echo "  Deleting old user namespaces: ${USER_NAMESPACES}..."
    kubectl delete namespaces ${USER_NAMESPACES} --timeout=30s || true
fi

# 2. Clean up old cluster-scoped VDI resources to avoid stale entries
echo "  Deleting old VDI profiles and snippets..."
kubectl delete vdiprofiles --all --timeout=15s || true
kubectl delete vdisnippets --all --timeout=15s || true

# 3. Deploy fresh CRDs
# Exclude kubevirt_vms.yaml: it's a dev-only permissive stub (see its header
# comment) for environments with no real KubeVirt operator. Step 4/9 already
# installed the real KubeVirt operator's authoritative CRDs above, so applying
# the stub here would risk a client-side 3-way merge clobbering the operator's
# structural schema back toward preserve-unknown-fields.
find "${PROJECT_ROOT}/deploy/crds/" -maxdepth 1 -name '*.yaml' ! -name kubevirt_vms.yaml -exec kubectl apply -f {} \;


cat <<'EOF' | kubectl apply -f -
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiProfile
metadata:
  name: ubuntu-desktop-standard
spec:
  displayName: "Ubuntu Desktop Standard"
  description: "Environnement de bureau Ubuntu standard pour le développement."
  image: "registry.local/vdi/base-debian:latest"
  defaultResources:
    cpu: "2"
    ram: "2Gi"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiProfile
metadata:
  name: deep-learning-gpu
spec:
  displayName: "Deep Learning GPU"
  description: "Ubuntu VDI avec runtime CUDA, Python et PyTorch."
  image: "registry.local/vdi/base-debian:latest"
  defaultResources:
    cpu: "2"
    ram: "2Gi"
    gpu: "1"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiProfile
metadata:
  name: ubuntu-desktop-light
spec:
  displayName: "Ubuntu Desktop Léger"
  description: "Bureau Ubuntu compact — 1 CPU, 2 Go RAM. Point de départ recommandé."
  image: "registry.local/vdi/base-debian:latest"
  defaultResources:
    cpu: "1"
    ram: "2Gi"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiProfile
metadata:
  name: python-dev-light
spec:
  displayName: "Python Dev Léger"
  description: "VM de base légère avec Python 3.10."
  image: "registry.local/vdi/base-debian:latest"
  defaultResources:
    cpu: "1"
    ram: "1Gi"
---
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
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSnippet
metadata:
  name: git-cli
spec:
  displayName: "Git CLI"
  type: "apt"
  description: "Installe Git, le système de contrôle de version."
  script: "git"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSnippet
metadata:
  name: htop-utility
spec:
  displayName: "htop"
  type: "apt"
  description: "Moniteur de processus interactif."
  script: "htop"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSnippet
metadata:
  name: vim-editor
spec:
  displayName: "Vim"
  type: "apt"
  description: "Éditeur de texte avancé."
  script: "vim"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSnippet
metadata:
  name: numpy-scientific
spec:
  displayName: "NumPy"
  type: "pip"
  description: "Bibliothèque de calcul scientifique pour Python."
  script: "numpy"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSnippet
metadata:
  name: pandas-analysis
spec:
  displayName: "Pandas"
  type: "pip"
  description: "Boîte à outils d'analyse de données."
  script: "pandas"
---
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiSnippet
metadata:
  name: pytorch-ml
spec:
  displayName: "PyTorch"
  type: "pip"
  description: "Framework de machine learning."
  script: "torch"
EOF
echo "  [OK] CRDs VDI, profils et snippets déployés."

# AD-2 cross-cluster amendment: portal-backend runs as a host systemd service
# (step 9/9 below), not as an in-cluster Service, so guest VMIs can't reach it
# at the same-cluster default (http://portal-backend:8080). This
# VdiWorkloadCluster CR points the guest agent's heartbeat leg at the
# Nginx-fronted, host-reachable address instead. Unquoted heredoc (needs
# ${SERVER_IP} expansion), unlike the profiles/snippets block above.
cat <<EOF | kubectl apply -f -
apiVersion: vdi.corp.internal/v1alpha1
kind: VdiWorkloadCluster
metadata:
  name: sandbox
spec:
  # kubeconfigSecret is not yet read by any controller (Story 2.9's
  # workload-agent path is unimplemented); required by the CRD schema, so a
  # placeholder name is used here.
  kubeconfigSecret: "sandbox-local"
  backendURL: "https://${SERVER_IP}"
EOF
echo "  [OK] VdiWorkloadCluster (sandbox, backendURL=https://${SERVER_IP}) déployé."

echo "==> [6/9] Deploying Dex (OIDC provider)..."

# Generate bcrypt hash for dev password "password"
# shellcheck disable=SC1091
source "${PROJECT_ROOT}/scripts/lib/gen-dev-password-hash.sh"

kubectl apply -f "${PROJECT_ROOT}/deploy/dex/deployment.yaml"

kubectl apply -f - <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: dex-config
  namespace: dex
data:
  config.yaml: |
    issuer: https://${SERVER_IP}/dex
    storage:
      type: memory
    web:
      http: 0.0.0.0:5556
      allowedOrigins:
      - http://${SERVER_IP}
      - https://${SERVER_IP}
    oauth2:
      skipApprovalScreen: true
      responseTypes:
      - code
    staticClients:
    - id: vdi-portal
      name: VDI Portal
      public: true
      redirectURIs:
      - http://${SERVER_IP}/callback
      - https://${SERVER_IP}/callback
    enablePasswordDB: true
    staticPasswords:
    - email: dev@vdi.local
      hash: "${DEV_HASH}"
      username: dev
      userID: dev001
EOF

# Patch the Dex deployment to expose port 5556 on the host
kubectl patch deployment dex -n dex --type=json -p='[
  {"op":"add","path":"/spec/template/spec/containers/0/ports/0/hostPort","value":5556}
]'

kubectl rollout restart deployment/dex -n dex
kubectl rollout status deployment/dex -n dex --timeout=5m

echo "  [OK] Dex déployé et accessible sur http://${SERVER_IP}:5556"

echo "==> [7/9] Deploying Local Container Registry..."
kubectl create namespace registry || true
cat <<EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: local-registry
  namespace: registry
spec:
  replicas: 1
  selector:
    matchLabels:
      app: local-registry
  template:
    metadata:
      labels:
        app: local-registry
    spec:
      containers:
      - name: registry
        image: registry:2
        ports:
        - containerPort: 5000
        volumeMounts:
        - name: registry-vol
          mountPath: /var/lib/registry
      volumes:
      - name: registry-vol
        emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: local-registry
  namespace: registry
spec:
  ports:
  - port: 5000
    targetPort: 5000
  selector:
    app: local-registry
EOF
echo "  Waiting for Local Container Registry rollout to finish..."
kubectl rollout status deployment/local-registry -n registry --timeout=5m
echo "  [OK] Registry deployed."

echo "==> [7.5/9] Building and pushing base VDI image (registry.local/vdi/base-debian:latest)..."
bash "${PROJECT_ROOT}/scripts/build-base-image.sh"


echo "==> [8/9] Creating VDI Storage PVC..."
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: vdi-shared-nfs
  namespace: default
spec:
  accessModes:
    - ReadWriteMany
  resources:
    requests:
      storage: 10Gi
  storageClassName: local-path
EOF
echo "  [OK] Shared NFS simulation PVC configured."

echo "==> [8.5/9] Setting up JuiceFS CSI Driver, Backends and Host Mount..."

# 1. Install JuiceFS CLI on Host
if ! command -v juicefs &> /dev/null; then
    echo "  Installing JuiceFS CLI on host..."
    curl -L -s https://github.com/juicedata/juicefs/releases/download/v1.1.2/juicefs-1.1.2-linux-amd64.tar.gz | tar -xz -C /usr/local/bin juicefs
fi

# 2. Apply JuiceFS CSI Driver
echo "  Deploying JuiceFS CSI Driver to Kubernetes..."
kubectl apply -f https://raw.githubusercontent.com/juicedata/juicefs-csi-driver/master/deploy/k8s.yaml
kubectl rollout status daemonset/juicefs-csi-node -n kube-system --timeout=5m

# 3. Create namespace
kubectl create namespace kube-vdi 2>/dev/null || true

# 4. Deploy Redis and MinIO
echo "  Deploying in-cluster Redis and MinIO backends..."
cat <<EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: redis
  namespace: kube-vdi
spec:
  replicas: 1
  selector:
    matchLabels:
      app: redis
  template:
    metadata:
      labels:
        app: redis
    spec:
      containers:
      - name: redis
        image: redis:alpine
        ports:
        - containerPort: 6379
---
apiVersion: v1
kind: Service
metadata:
  name: redis
  namespace: kube-vdi
spec:
  ports:
  - port: 6379
  selector:
    app: redis
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: minio
  namespace: kube-vdi
spec:
  replicas: 1
  selector:
    matchLabels:
      app: minio
  template:
    metadata:
      labels:
        app: minio
    spec:
      containers:
      - name: minio
        image: minio/minio:latest
        args:
        - server
        - /data
        ports:
        - containerPort: 9000
        env:
        - name: MINIO_ROOT_USER
          value: minioadmin
        - name: MINIO_ROOT_PASSWORD
          value: minioadmin
---
apiVersion: v1
kind: Service
metadata:
  name: minio
  namespace: kube-vdi
spec:
  ports:
  - port: 9000
  selector:
    app: minio
---
apiVersion: v1
kind: Secret
metadata:
  name: juicefs-secret
  namespace: kube-vdi
type: Opaque
stringData:
  name: "kube-vdi"
  metaurl: "redis://redis.kube-vdi.svc.cluster.local:6379/1"
  storage: "minio"
  bucket: "http://minio.kube-vdi.svc.cluster.local:9000/kube-vdi"
  access-key: "minioadmin"
  secret-key: "minioadmin"
EOF

# Wait for deployments
kubectl rollout status deployment/redis -n kube-vdi --timeout=5m
kubectl rollout status deployment/minio -n kube-vdi --timeout=5m

# Get Redis IP dynamically
REDIS_IP=$(kubectl get svc -n kube-vdi redis -o jsonpath='{.spec.clusterIP}')

# 5. Format JuiceFS if not already formatted
if ! juicefs status "redis://${REDIS_IP}:6379/1" &>/dev/null; then
    echo "  Formatting new JuiceFS filesystem..."
    kubectl delete job juicefs-format -n kube-vdi 2>/dev/null || true
    cat <<EOF | kubectl apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: juicefs-format
  namespace: kube-vdi
spec:
  template:
    spec:
      containers:
      - name: formatter
        image: juicedata/juicefs-csi-driver:v0.32.0
        command:
        - juicefs
        - format
        - --storage
        - minio
        - --bucket
        - http://minio.kube-vdi.svc.cluster.local:9000/kube-vdi
        - --access-key
        - minioadmin
        - --secret-key
        - minioadmin
        - redis://redis.kube-vdi.svc.cluster.local:6379/1
        - kube-vdi
      restartPolicy: OnFailure
EOF
    kubectl wait --for=condition=complete job/juicefs-format -n kube-vdi --timeout=60s
    kubectl delete job juicefs-format -n kube-vdi
else
    echo "  JuiceFS filesystem already formatted."
fi

# 5.5. Configure local resolution for MinIO service Cluster IP on the host
echo "  Configuring local resolution for minio.kube-vdi.svc.cluster.local on the host..."
MINIO_IP=$(kubectl get svc -n kube-vdi minio -o jsonpath='{.spec.clusterIP}')
if [ -n "${MINIO_IP}" ]; then
    sed -i '/minio.kube-vdi.svc.cluster.local/d' /etc/hosts
    echo "${MINIO_IP} minio.kube-vdi.svc.cluster.local" >> /etc/hosts
fi

# 6. Mount JuiceFS on host
echo "  Mounting JuiceFS on host at /var/lib/kube-vdi/nfs..."
umount -f /var/lib/kube-vdi/nfs || true
mkdir -p /var/lib/kube-vdi/nfs
juicefs mount --background -o allow_other "redis://${REDIS_IP}:6379/1" /var/lib/kube-vdi/nfs

# 6.5. Export JuiceFS mount over NFS so guest VMIs can mount their home directories
echo "  Configuring NFS export for /var/lib/kube-vdi/nfs..."
apt-get install -y nfs-kernel-server
sed -i '/\/var\/lib\/kube-vdi\/nfs/d' /etc/exports
echo "/var/lib/kube-vdi/nfs 10.42.0.0/16(rw,sync,no_subtree_check,no_root_squash,insecure,fsid=0)" >> /etc/exports
exportfs -ra
systemctl enable --now nfs-kernel-server

echo "==> [9/9] Compiling and Deploying Portal Backend..."
# Create local build directory to avoid permission/performance issues on shared mounts (e.g. virtiofs)
BUILD_DIR="/tmp/kube-vdi-build"
echo "  Preparing local build directory: ${BUILD_DIR}..."
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
cp -r "${PROJECT_ROOT}/portal-backend" "${BUILD_DIR}/portal-backend"
cp -r "${PROJECT_ROOT}/portal-frontend" "${BUILD_DIR}/portal-frontend"

# Build Go server
cd "${BUILD_DIR}/portal-backend"
go build -o bin/server cmd/server/main.go

# Setup backend directory
mkdir -p /var/lib/kube-vdi/backend
mkdir -p /var/lib/kube-vdi/nfs/users
# Stop service if running to avoid "text file busy" on binary replacement
systemctl stop kube-vdi-backend.service 2>/dev/null || true
cp bin/server /var/lib/kube-vdi/backend/server

# Create systemd service for Backend
cat <<EOF > /etc/systemd/system/kube-vdi-backend.service
[Unit]
Description=Kube-VDI Portal Backend
After=network.target k3s.service

[Service]
Type=simple
User=root
WorkingDirectory=/var/lib/kube-vdi/backend
ExecStart=/var/lib/kube-vdi/backend/server
Restart=always
Environment=KUBECONFIG=/etc/rancher/k3s/k3s.yaml
Environment=NFS_MOUNT_PATH=/var/lib/kube-vdi/nfs
Environment=NFS_SERVER_ADDR=${SERVER_IP}
Environment=DEV_MODE=false
Environment=OIDC_JWKS_URL=http://127.0.0.1:5556/dex/keys
Environment=OIDC_ISSUER=https://${SERVER_IP}/dex
Environment=OIDC_AUDIENCE=vdi-portal

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now kube-vdi-backend.service
echo "  [OK] Backend deployed and running as a systemd service."

echo "==> [9/9] (continued) Compiling and Deploying Portal Frontend via Nginx..."
# Install Nginx
apt-get update && apt-get install -y nginx

# Generate self-signed SSL certificate if it doesn't exist
if [ ! -f /etc/ssl/certs/nginx-selfsigned.crt ]; then
    echo "  Generating self-signed SSL certificate..."
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout /etc/ssl/private/nginx-selfsigned.key \
        -out /etc/ssl/certs/nginx-selfsigned.crt \
        -subj "/CN=${SERVER_IP}"
fi

# Build React frontend (inject OIDC config at build time via Vite env vars)
cd "${BUILD_DIR}/portal-frontend"
npm ci
# Write Vite env file — inline env vars are not reliably inherited through npm subprocesses
cat > .env.production <<ENVEOF
VITE_OIDC_AUTHORITY=https://${SERVER_IP}/dex
VITE_OIDC_CLIENT_ID=vdi-portal
VITE_OIDC_REDIRECT_URI=https://${SERVER_IP}/callback
ENVEOF
npm run build
rm -f .env.production

# Copy build assets
mkdir -p /var/www/kube-vdi/frontend
cp -r dist/* /var/www/kube-vdi/frontend/

# Configure Nginx reverse proxy
cat <<EOF > /etc/nginx/sites-available/kube-vdi
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;

    ssl_certificate /etc/ssl/certs/nginx-selfsigned.crt;
    ssl_certificate_key /etc/ssl/private/nginx-selfsigned.key;

    root /var/www/kube-vdi/frontend;
    index index.html;

    location / {
        try_files \$uri \$uri/ /index.html;
    }

    location /dex/ {
        proxy_pass http://127.0.0.1:5556;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "Upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF

# Enable Nginx config and restart
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/kube-vdi /etc/nginx/sites-enabled/
systemctl restart nginx
echo "  [OK] Frontend and reverse proxy deployed via Nginx."

echo "=========================================================================="
echo " Sandbox Demo deployed successfully!"
echo ""
echo " UI portal    : https://${SERVER_IP}/"
echo " Backend API  : https://${SERVER_IP}/api/v1/"
echo " Dex (OIDC)   : https://${SERVER_IP}/dex"
echo ""
echo " OIDC test credentials : dev@vdi.local / password"
echo ""
echo " Check pod status : kubectl get pods -A"
echo "=========================================================================="
