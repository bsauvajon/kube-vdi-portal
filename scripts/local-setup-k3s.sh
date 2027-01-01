#!/bin/bash
# scripts/local-setup-k3s.sh
# Déploie la stack Kube-VDI complète (KubeVirt réel, Keycloak, JuiceFS, backend,
# frontend, registre local) 100% à l'intérieur d'un k3s installé localement.
# Aucun service hôte n'est ajouté en dehors de k3s lui-même : pas de nginx,
# pas de nfs-kernel-server, pas de mount JuiceFS hôte, pas de systemd unit
# portal-backend. Cf. scripts/deploy-demo-sandbox.sh pour la version sandbox
# distante équivalente (qui reprend la logique KubeVirt/VDI CRDs à l'identique
# mais est restée sur Dex, en gardant Traefik/servicelb actifs et en déplaçant
# backend/frontend/NFS/registry en ressources in-cluster).
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> [1/11] Vérification de la virtualisation matérielle..."
if [ -c /dev/kvm ]; then
    echo "  [OK] /dev/kvm détecté."
    USE_EMULATION="false"
else
    echo "  [WARNING] /dev/kvm absent. Repli sur l'émulation logicielle QEMU."
    USE_EMULATION="true"
fi

# IP de la route par défaut (pour référence / diagnostic).
EXTERNAL_IP=$(ip route get 1.1.1.1 | awk '{print $7; exit}' 2>/dev/null || true)
# L'hôte peut déjà servir 80/443 (nginx reverse-proxy d'autres services) :
# Traefik du cluster local est donc exposé sur 8080/8443 (ports surchargeables).
# L'accès public se fait via le vhost wildcard nginx de l'hôte
# *.k3s.hermes.local.sauvajon.net -> https://127.0.0.1:8443 (certificat
# Let's Encrypt wildcard) : LOCAL_ORIGIN ne porte donc pas de port.
# LOCAL_HOST reste le nom seul pour les règles Host()/HostRegexp Traefik.
TRAEFIK_HTTP_PORT="${TRAEFIK_HTTP_PORT:-8080}"
TRAEFIK_HTTPS_PORT="${TRAEFIK_HTTPS_PORT:-8443}"
LOCAL_HOST="${LOCAL_HOST:-vdi.k3s.hermes.local.sauvajon.net}"
LOCAL_ORIGIN="https://${LOCAL_HOST}"
# Domaine des proxys de port applicatif (<port>-<slug>.<domaine>). Choisi hors
# du suffixe du portail (vdi.k3s…) : PortProxyMiddleware répond 404 à tout host
# sous ce domaine qui n'est pas <port>-<32hex>. Les hôtes apps sont sous
# *.apps.k3s… (wildcard DNS/cert dédié requis ; non couvert par le certificat
# *.k3s… à un label près).
PORT_PROXY_DOMAIN="${PORT_PROXY_DOMAIN:-apps.k3s.hermes.local.sauvajon.net}"
echo "  [OK] Hostname local : ${LOCAL_HOST} (URL publique ${LOCAL_ORIGIN}, apps *.${PORT_PROXY_DOMAIN})"

echo "==> [2/11] Installation de k3s (Traefik + servicelb actifs, CNI désactivé)..."
if command -v k3s &>/dev/null; then
    echo "  [OK] k3s déjà installé."
else
    # --flannel-backend=none + --disable-network-policy : Cilium remplace flannel
    # comme CNI, et son propre network-policy-controller remplace celui de
    # kube-router, pour que les CiliumNetworkPolicy (egress apiserver/DNS, cf.
    # deploy/production/ciliumnetworkpolicy.yaml) soient réellement enforced —
    # sous flannel/kube-router le CRD cilium.io/v2 n'existe pas et ces policies
    # sont silencieusement ignorées.
    curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--write-kubeconfig-mode 644 --flannel-backend=none --disable-network-policy" sh -
    echo "  [OK] k3s installé."
fi
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
# Pas de --for=condition=Ready ici : sans CNI le nœud reste NotReady tant que
# Cilium n'est pas installé (étape suivante) — on attend juste l'API server.
until kubectl get --raw='/readyz' &>/dev/null; do sleep 2; done

# Appliquer la config Traefik AVANT Cilium : sans CNI le job helm de Traefik ne
# peut pas démarrer, donc le chart sera installé avec nos valeurs dès son
# premier déploiement — jamais avec les ports par défaut 80/443 qui
# percuteraient un nginx déjà présent sur l'hôte (svclb hostPort).
cat <<EOF | kubectl apply -f -
apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata:
  name: traefik
  namespace: kube-system
spec:
  valuesContent: |-
    providers:
      kubernetesCRD:
        allowCrossNamespace: true
    # nginx hôte déjà sur 80/443 : le Service Traefik (svclb) expose 8080/8443
    # pour ne pas entrer en conflit avec lui.
    ports:
      web:
        exposedPort: ${TRAEFIK_HTTP_PORT}
      websecure:
        exposedPort: ${TRAEFIK_HTTPS_PORT}
EOF

echo "==> [3/11] Installation de Cilium (CNI)..."
# helm exécuté via un conteneur jetable (--network host pour atteindre l'API
# server sur 127.0.0.1:6443) : aucun binaire helm/cilium installé sur l'hôte.
# clusterPoolIPv4PodCIDRList fixé explicitement à 10.42.0.0/16 (== podCIDR
# k3s par défaut) : le défaut du chart Cilium (10.0.0.0/8) chevauche le LAN
# 10.0.x.0/24 typique d'un poste de dev, ce qui casse silencieusement le
# routage pod -> résolveur DNS du LAN (paquets absorbés par l'overlay Cilium
# au lieu de sortir vers l'interface physique).
docker run --rm --network host \
    -v /etc/rancher/k3s/k3s.yaml:/root/.kube/config:ro \
    alpine/helm:3.16.2 upgrade --install cilium cilium \
    --repo https://helm.cilium.io/ \
    --version 1.16.5 \
    --namespace kube-system \
    --set operator.replicas=1 \
    --set kubeProxyReplacement=false \
    --set ipam.operator.clusterPoolIPv4PodCIDRList="{10.42.0.0/16}" \
    --set ipam.operator.clusterPoolIPv4MaskSize=24
kubectl -n kube-system rollout status daemonset/cilium --timeout=5m
kubectl -n kube-system rollout status deployment/cilium-operator --timeout=5m
kubectl wait --for=condition=Ready node --all --timeout=3m
echo "  [OK] Cilium installé, CNI opérationnel."

echo "==> [4/11] Attente de Traefik (ports ${TRAEFIK_HTTP_PORT}/${TRAEFIK_HTTPS_PORT})..."
# Sur un cluster neuf, le déploiement Traefik est créé par le helm-controller
# après l'application du HelmChartConfig et l'arrivée du CNI : attendre qu'il
# existe avant rollout.
until kubectl -n kube-system get deployment traefik >/dev/null 2>&1; do sleep 2; done
kubectl rollout status deployment/traefik -n kube-system --timeout=5m
echo "  [OK] Traefik configuré (HTTP :${TRAEFIK_HTTP_PORT}, HTTPS :${TRAEFIK_HTTPS_PORT})."

echo "==> [5/11] Déploiement des CRDs Gateway API..."
# k3s récent (≥ v1.37) installe déjà le bundle Gateway API (chart gateway-api-crd
# ≥ v1.7.1) et bloque par ValidatingAdmissionPolicy l'installation d'un bundle
# antérieur comme le v1.1.0 historique. On ne pose donc le bundle v1.1.0 que si
# les CRDs Gateway API sont absentes (k3s plus ancien).
if kubectl get crd httproutes.gateway.networking.k8s.io >/dev/null 2>&1; then
    echo "  [OK] CRDs Gateway API déjà fournies par k3s (bundle ≥ v1.7.1), installation v1.1.0 ignorée."
else
    kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.1.0/standard-install.yaml
    echo "  [OK] Gateway API CRDs déployées."
fi

echo "==> [6/11] Installation de l'opérateur KubeVirt..."
KV_VERSION="v1.8.4"
kubectl apply -f "https://github.com/kubevirt/kubevirt/releases/download/${KV_VERSION}/kubevirt-operator.yaml"
kubectl apply -f "https://github.com/kubevirt/kubevirt/releases/download/${KV_VERSION}/kubevirt-cr.yaml"
echo "  Attente de virt-operator..."
kubectl wait -n kubevirt deployment/virt-operator --for=condition=Available --timeout=5m

if [ "$USE_EMULATION" = "true" ]; then
    kubectl patch kubevirt kubevirt -n kubevirt --type merge -p '{"spec":{"configuration":{"developerConfiguration":{"useEmulation":true,"featureGates":["EnableVirtioFsStorageVolumes"]}}}}'
else
    kubectl patch kubevirt kubevirt -n kubevirt --type merge -p '{"spec":{"configuration":{"developerConfiguration":{"useEmulation":false,"featureGates":["EnableVirtioFsStorageVolumes"]}}}}'
fi
kubectl wait -n kubevirt kubevirt/kubevirt --for=condition=Available --timeout=5m
echo "  [OK] KubeVirt déployé."

echo "==> [7/11] Déploiement des CRDs et données de référence VDI..."
USER_NAMESPACES=$(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}' | tr ' ' '\n' | grep '^vdi-' || true)
if [ -n "${USER_NAMESPACES}" ]; then
    kubectl delete namespaces ${USER_NAMESPACES} --timeout=30s || true
fi
kubectl delete vdiprofiles --all --timeout=15s || true
kubectl delete vdisnippets --all --timeout=15s || true

# Exclut kubevirt_vms.yaml : stub dev-only, l'opérateur KubeVirt réel installé
# ci-dessus fournit déjà les CRDs authoritatives.
find "${PROJECT_ROOT}/deploy/crds/" -maxdepth 1 -name '*.yaml' ! -name kubevirt_vms.yaml -exec kubectl apply -f {} \;

kubectl create namespace kube-vdi 2>/dev/null || true
echo "  [OK] CRDs VDI déployées."

echo "==> [8/11] Déploiement de Keycloak (OIDC)..."
# Servi derrière Traefik sous /keycloak (cf. deploy/local-k3s/ingressroute.yaml) :
# KC_HTTP_RELATIVE_PATH doit matcher ce préfixe, sinon le pod répond en 404 sur
# les chemins que Traefik lui transmet inchangés (pas de strip-prefix).
sed \
    -e "s#__KC_HOSTNAME__#${LOCAL_ORIGIN}/keycloak#g" \
    -e "s#__KC_HTTP_RELATIVE_PATH__#/keycloak#g" \
    "${PROJECT_ROOT}/deploy/keycloak/deployment.yaml" | kubectl apply -f -

# La console d'exploitation (story 7.1) est un bundle séparé servi sous
# /operator/ : ses URIs de callback portent ce préfixe et doivent être
# déclarées ici, sinon Keycloak refuse la redirection (invalid_redirect_uri).
kubectl create configmap keycloak-realm -n keycloak \
    --from-file=vdi-realm.json=<(sed \
        "s#__REDIRECT_URIS_JSON__#[\"${LOCAL_ORIGIN}/callback\",\"${LOCAL_ORIGIN}/operator/callback\",\"${LOCAL_ORIGIN}/operator/silent-renew\"]#" \
        "${PROJECT_ROOT}/deploy/keycloak/realm-export.template.json") \
    --dry-run=client -o yaml | kubectl apply -f -

kubectl rollout restart deployment/keycloak -n keycloak
# Keycloak (JVM + import de realm) démarre nettement plus lentement que Dex
# (binaire Go) : 5 min de marge, pas 120s.
kubectl rollout status deployment/keycloak -n keycloak --timeout=5m
echo "  [OK] Keycloak déployé."

echo "==> [9/11] Déploiement du registre local et câblage k3s..."
kubectl create namespace registry 2>/dev/null || true
kubectl apply -f "${PROJECT_ROOT}/deploy/local-k3s/registry.yaml"
kubectl rollout status deployment/local-registry -n registry --timeout=5m

mkdir -p /etc/rancher/k3s
sudo tee /etc/rancher/k3s/registries.yaml > /dev/null <<EOF
# containerd (kubelet's image puller) resolves DNS from the node's own host
# network namespace, not the pod network - it never sees CoreDNS, so it can't
# resolve local-registry.registry.svc.cluster.local on its own even though
# that name works fine from inside any pod. The mirror below redirects that
# in-cluster name (the one image_controller.go hardcodes for the packer-
# customizer tool image, matching real multi-node production deployments) to
# the already-working localhost:30500 NodePort, sidestepping the lookup
# entirely instead of relying on host-level DNS wiring.
mirrors:
  "local-registry.registry.svc.cluster.local:5000":
    endpoint:
      - "http://localhost:30500"
configs:
  "localhost:30500":
    tls:
      insecure_skip_verify: true
  "local-registry.registry.svc.cluster.local:5000":
    tls:
      insecure_skip_verify: true
EOF
systemctl restart k3s
echo "  Attente du redémarrage de k3s..."
kubectl wait --for=condition=Ready node --all --timeout=2m
echo "  [OK] Registre local prêt sur localhost:30500 (et local-registry.registry.svc.cluster.local:5000 via mirror)."

echo "==> [10/11] Déploiement du CSI JuiceFS et des backends..."
kubectl apply -f https://raw.githubusercontent.com/juicedata/juicefs-csi-driver/master/deploy/k8s.yaml
kubectl rollout status daemonset/juicefs-csi-node -n kube-system --timeout=5m

echo "  Construction des images backend/frontend/operator..."
docker build -t kube-vdi-backend:local "${PROJECT_ROOT}/portal-backend"
docker build \
    --build-arg VITE_OIDC_AUTHORITY=${LOCAL_ORIGIN}/keycloak/realms/vdi \
    -t kube-vdi-frontend:local "${PROJECT_ROOT}/portal-frontend"
# Console d'exploitation : bundle distinct (ADR-05). Ses URIs de redirection
# doivent être explicites — le défaut du bundle est bien /operator/callback,
# mais on les passe pour rester cohérent avec les redirectURIs Keycloak ci-dessus.
docker build \
    --build-arg VITE_OIDC_AUTHORITY=${LOCAL_ORIGIN}/keycloak/realms/vdi \
    --build-arg VITE_OIDC_REDIRECT_URI=${LOCAL_ORIGIN}/operator/callback \
    --build-arg VITE_OIDC_SILENT_REDIRECT_URI=${LOCAL_ORIGIN}/operator/silent-renew \
    -t kube-vdi-operator:local "${PROJECT_ROOT}/portal-operator"

echo "  Import des images dans le containerd de k3s..."
docker save kube-vdi-backend:local | sudo k3s ctr images import -
docker save kube-vdi-frontend:local | sudo k3s ctr images import -
docker save kube-vdi-operator:local | sudo k3s ctr images import -

echo "  Application de la stack (deploy/local-k3s)..."
# --load-restrictor LoadRestrictionsNone : l'overlay référence des bases dans
# ../production, hors de son propre répertoire — refusé par défaut par
# kustomize (sécurité anti-traversal). kubectl apply -k n'expose pas ce flag,
# d'où le passage par kubectl kustomize | kubectl apply -f -.
kubectl kustomize --load-restrictor LoadRestrictionsNone "${PROJECT_ROOT}/deploy/local-k3s" \
    | sed -e "s|__LOCAL_ORIGIN__|${LOCAL_ORIGIN}|g" -e "s|__LOCAL_HOST__|${LOCAL_HOST}|g" \
          -e "s|__PORT_PROXY_DOMAIN__|${PORT_PROXY_DOMAIN}|g" \
    | kubectl apply -f -

# Le tag `:local` est identique à chaque run : k3s ne re-pull jamais l'image,
# donc sans ce restart forcé un pod déjà existant garde l'ancien bundle même
# après un `docker build`/`k3s ctr images import` réussi (ex. LOCAL_HOST/authority
# OIDC périmé dans le JS déjà servi).
kubectl rollout restart deployment/portal-backend -n kube-vdi
kubectl rollout restart deployment/portal-frontend -n kube-vdi
kubectl rollout restart deployment/portal-operator -n kube-vdi

kubectl rollout status deployment/redis -n kube-vdi --timeout=5m
kubectl rollout status deployment/minio -n kube-vdi --timeout=5m
# Bucket `recordings` (chantier 3) créé par le Job idempotent de l'overlay.
kubectl wait --for=condition=complete job/minio-recordings-bucket -n kube-vdi --timeout=2m

echo "  Formatage du volume JuiceFS..."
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
echo "  [OK] JuiceFS CSI, backends et volume prêts."

echo "==> [11/11] Attente du démarrage de backend/frontend..."
kubectl rollout status deployment/portal-backend -n kube-vdi --timeout=5m
kubectl rollout status deployment/portal-frontend -n kube-vdi --timeout=5m
kubectl rollout status deployment/portal-operator -n kube-vdi --timeout=5m
kubectl rollout status deployment/nfs-server -n kube-vdi --timeout=5m

echo ""
echo "=========================================================================="
echo " Stack complète Kube-VDI prête (k3s local) !"
echo "   Portail  : ${LOCAL_ORIGIN}/"
echo "   Console  : ${LOCAL_ORIGIN}/operator/  (operator@vdi.local est opérateur)"
echo "   Keycloak : ${LOCAL_ORIGIN}/keycloak"
echo "   Utilisateur : dev@vdi.local / password       (groupe vdi-users)"
echo "   Opérateur   : operator@vdi.local / password  (groupe vdi-operators)"
echo "   Sans groupe : noaccess@vdi.local / password  (accès refusé partout)"
echo ""
echo " Pensez à construire l'image VDI de base séparément (scripts/build-base-image.sh)."
echo " Ce script pousse vers registry.local:5000/vdi/base-debian:latest et RÉÉCRIT"
echo " /etc/rancher/k3s/registries.yaml (perdant l'entrée localhost:30500 ci-dessus)."
echo " Après l'avoir exécuté, relancez 'make local-up-k3s' pour restaurer la config"
echo " registries.yaml — les VdiProfiles pointent vers localhost:30500/vdi/base-debian:latest,"
echo " qui sert le même repo 'vdi/base-debian' que registry.local:5000 (même registre)."
echo "=========================================================================="
