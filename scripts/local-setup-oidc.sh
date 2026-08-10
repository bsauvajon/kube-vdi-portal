#!/bin/bash
# Démarre la stack kube-vdi avec Keycloak (OIDC provider) en plus.
# Crée le cluster k3d de base si nécessaire, puis déploie Keycloak et configure OIDC.
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${PROJECT_ROOT}/bin"

# ── 1. Stack de base ──────────────────────────────────────────────────────────
echo "==> Démarrage de la stack de base..."
bash "${PROJECT_ROOT}/scripts/local-setup.sh"

# Charge KUBECONFIG depuis .env.local généré à l'étape précédente
# shellcheck disable=SC1090
source "${PROJECT_ROOT}/.env.local"

if command -v kubectl &>/dev/null; then
    KUBECTL_CMD="kubectl"
elif [ -f "${BIN_DIR}/kubectl" ]; then
    KUBECTL_CMD="${BIN_DIR}/kubectl"
else
    echo "kubectl introuvable — lancez d'abord make local-up" && exit 1
fi

# ── 2. Déploiement des manifests statiques Keycloak (Namespace, Service, Deployment) ──
# Port-forward direct vers 8090 (pas 8080, déjà pris par `make run-backend` sur
# l'hôte) : pas de reverse proxy devant, donc pas de préfixe de chemin — le
# realm est servi à la racine.
echo "==> Déploiement de Keycloak dans le cluster..."
sed \
    -e "s#__KC_HOSTNAME__#http://localhost:8090#g" \
    -e "s#__KC_HTTP_RELATIVE_PATH__#/#g" \
    "${PROJECT_ROOT}/deploy/keycloak/deployment.yaml" | ${KUBECTL_CMD} apply -f -

# ── 3. Realm (comptes + groupes + mappers de claims), généré dynamiquement ────
${KUBECTL_CMD} create configmap keycloak-realm -n keycloak \
    --from-file=vdi-realm.json=<(sed \
        "s#__REDIRECT_URIS_JSON__#[\"http://localhost:5173/callback\"]#" \
        "${PROJECT_ROOT}/deploy/keycloak/realm-export.template.json") \
    --dry-run=client -o yaml | ${KUBECTL_CMD} apply -f -
echo "  [OK] Realm Keycloak appliqué."

# Redémarre le pod Keycloak pour prendre en compte le nouveau realm
${KUBECTL_CMD} rollout restart deployment/keycloak -n keycloak

# ── 4. Attente que Keycloak soit prêt ─────────────────────────────────────────
# Keycloak (JVM + import de realm) démarre nettement plus lentement que Dex
# (binaire Go) : 5 min de marge, pas 120s.
echo "==> Attente du démarrage de Keycloak (peut prendre quelques minutes)..."
${KUBECTL_CMD} rollout status deployment/keycloak -n keycloak --timeout=5m
echo "  [OK] Pod Keycloak prêt."

# ── 5. Port-forward Keycloak → localhost:8090 ─────────────────────────────────
echo "==> Démarrage du port-forward Keycloak (localhost:8090)..."
pkill -f "kubectl port-forward.*svc/keycloak" 2>/dev/null || true
pkill -f "kubectl port-forward.*keycloak.*8090" 2>/dev/null || true
sleep 1

${KUBECTL_CMD} port-forward -n keycloak svc/keycloak 8090:8080 >/dev/null 2>&1 &
echo $! > "${PROJECT_ROOT}/.keycloak-portforward.pid"

echo -n "  [..] Attente de http://localhost:8090 "
keycloak_ready=false
for i in $(seq 1 60); do
    if curl -sf http://localhost:8090/realms/vdi/.well-known/openid-configuration >/dev/null 2>&1; then
        echo " OK"
        keycloak_ready=true
        break
    fi
    echo -n "."
    sleep 2
done

if [ "${keycloak_ready}" != "true" ]; then
    echo ""
    echo "  [ERREUR] Keycloak inaccessible sur http://localhost:8090 après 120s." >&2
    exit 1
fi
echo "  [OK] Keycloak accessible sur http://localhost:8090"

# ── 6. Mise à jour de .env.local backend avec les paramètres OIDC ────────────
echo "==> Mise à jour de .env.local (OIDC backend)..."
# Supprime les lignes OIDC existantes pour éviter les doublons
sed -i '/^export OIDC_/d' "${PROJECT_ROOT}/.env.local"
cat <<'EOF' >> "${PROJECT_ROOT}/.env.local"
export OIDC_JWKS_URL="http://localhost:8090/realms/vdi/protocol/openid-connect/certs"
export OIDC_ISSUER="http://localhost:8090/realms/vdi"
export OIDC_AUDIENCE="vdi-portal"
export OIDC_OPERATOR_GROUP="vdi-operators"
EOF
echo "  [OK] .env.local mis à jour."

# ── 7. Génération de portal-frontend/.env.local ───────────────────────────────
echo "==> Génération de portal-frontend/.env.local..."
cat > "${PROJECT_ROOT}/portal-frontend/.env.local" <<'EOF'
VITE_OIDC_AUTHORITY=http://localhost:8090/realms/vdi
VITE_OIDC_CLIENT_ID=vdi-portal
VITE_OIDC_REDIRECT_URI=http://localhost:5173/callback
EOF
echo "  [OK] portal-frontend/.env.local généré."

echo ""
echo "=========================================================================="
echo " Stack OIDC prête !"
echo ""
echo " Utilisateur de test    : dev@vdi.local / password       (groupe vdi-users)"
echo " Opérateur de test      : operator@vdi.local / password  (groupe vdi-operators)"
echo " Sans groupe (refus)    : noaccess@vdi.local / password"
echo " Keycloak (OIDC) : http://localhost:8090"
echo ""
echo " Lancez :"
echo "   make run-backend    (dans un terminal)"
echo "   make run-frontend   (dans un autre)"
echo ""
echo " Pour arrêter le port-forward Keycloak :"
echo "   kill \$(cat .keycloak-portforward.pid)"
echo "=========================================================================="
