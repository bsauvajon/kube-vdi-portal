#!/usr/bin/env bash
# e2e-port-proxy.sh — critères de succès v1 de l'issue #13 (CAP-14) :
#   https://<port>-<user-id>.<domaine>/ → HTTP/WebSocket proxifié vers la VM,
#   accès restreint au propriétaire authentifié, trafic inter-utilisateurs
#   toujours bloqué, port hors whitelist / 22 refusé.
#
# Fonctionne EN MODE MOCK, sans cluster (rien à provisionner) : le mock place
# ip=127.0.0.1 sur les sessions démarrées (session_handler.go), donc un stub
# local sur :8888 joue le service applicatif de la VM. La variante « vrai
# k3d » (make local-up-k3d) consiste seulement à pointer PORT_PROXY_DOMAIN
# sur le host du cluster et à remplacer le stub par le service réel.
#
# Prérequis : go, curl, et un shell POSIX. Les hôtes *.vdi.localtest.me sont
# mappés sur 127.0.0.1 via --resolve / dial explicite (pas de dépendance DNS).
#
# Usage : bash scripts/e2e-port-proxy.sh   (ou : make e2e-port-proxy)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="${ROOT}/portal-backend"
DOMAIN="vdi.localtest.me"
API_ADDR="127.0.0.1:8080"
STUB_ADDR="127.0.0.1:8888"
BACKEND_PID=""
STUB_PID=""
JAR="$(mktemp)"
STUB_BIN="$(mktemp)"
SERVER_BIN="$(mktemp)"

CLEANUP() {
  # Négatif = groupe de processus (voir setsid au démarrage) : tue tout
  # l'arbre backend/stub, pas seulement le sous-shell.
  [ -n "${BACKEND_PID}" ] && kill -- -"${BACKEND_PID}" 2>/dev/null || true
  [ -n "${STUB_PID}" ] && kill -- -"${STUB_PID}" 2>/dev/null || true
  rm -f "${JAR}" "${STUB_BIN}" "${SERVER_BIN}"
}
trap CLEANUP EXIT

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
fail() { printf '\033[1;31mFAIL: %s\033[0m\n' "$*"; exit 1; }

# --- 1. Compilation ---------------------------------------------------------
say "Compilation du backend et du stub e2e"
(
  cd "${BACKEND_DIR}"
  # -buildvcs=false : le script peut tourner dans un conteneur où le .git
  # parent n'est pas considéré comme fiable (dubious ownership), ce qui
  # ferait échouer l'empreinte VCS de `go build` - sans impact sur CI.
  go build -buildvcs=false -o "${SERVER_BIN}" ./cmd/server
  go build -buildvcs=false -o "${STUB_BIN}" ./cmd/e2e-port-proxy-stub
)

# --- 2. Démarrage stub « VM » + backend mock -------------------------------
say "Démarrage du stub applicatif sur ${STUB_ADDR} (HTTP + WS echo)"
"${STUB_BIN}" serve --addr "${STUB_ADDR}" &
STUB_PID=$!
sleep 0.5

say "Démarrage du backend en mode mock (PORT_PROXY_DOMAIN=${DOMAIN})"
# setsid + kill -- -PGID (review fix) : BACKEND_PID pointe sinon sur le PID du
# sous-shell, pas nécessairement celui du binaire (bash optimise en exec, mais
# rien ne le garantit) ; en cas de kill raté, un serveur survivrait sur :8080
# en CI. Le groupe de processus garantit la terminaison de tout l'arbre.
setsid bash -c '
  cd "'${BACKEND_DIR}'" &&
  PORT_PROXY_DOMAIN="'${DOMAIN}'" \
  PORT_PROXY_ALLOWED_PORTS="3000,8000,8080,8888" \
  VDI_LOCAL_MODE=true \
  DEV_MODE=true \
  "'${SERVER_BIN}'"
' &
BACKEND_PID=$!

# Attente du healthcheck
for _ in $(seq 1 50); do
  if curl -fsS "http://${API_ADDR}/api/v1/health" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
curl -fsS "http://${API_ADDR}/api/v1/health" >/dev/null || fail "backend non démarré"

# --- 3. Session mock pour alice --------------------------------------------
say "Création + démarrage de la session mock d'alice"
ALICE="alice"
curl -fsS -X POST "http://${API_ADDR}/api/v1/vdi-sessions" \
  -H "X-User-Id: ${ALICE}" -H "Content-Type: application/json" \
  -d '{"name":"main","profileName":"golang-dev-standard","resourceTier":"Standard"}' >/dev/null
curl -fsS -X POST "http://${API_ADDR}/api/v1/vdi-sessions/main/start" \
  -H "X-User-Id: ${ALICE}" >/dev/null

# --- 4. Minting du jeton de port -------------------------------------------
say "POST /port-token {port:8888} → URL d'accès"
TOKEN_RESP="$(curl -fsS -X POST "http://${API_ADDR}/api/v1/vdi-sessions/main/port-token" \
  -H "X-User-Id: ${ALICE}" -H "Content-Type: application/json" \
  -d '{"port":8888}')"
TOKEN="$(printf '%s' "${TOKEN_RESP}" | sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p')"
ACCESS_HOST="$(printf '%s' "${TOKEN_RESP}" | sed -n 's/.*"host":"\([^"]*\)".*/\1/p')"
[ -n "${TOKEN}" ] && [ -n "${ACCESS_HOST}" ] || fail "réponse port-token inattendue : ${TOKEN_RESP}"

say "Host applicatif d'alice : ${ACCESS_HOST}"

# --- 5. HTTP autorisé : auth → cookie → hello-from-vm ----------------------
say "HTTP autorisé (jeton → cookie → GET /)"
BODY="$(curl -fsSL --resolve "${ACCESS_HOST}:8080:127.0.0.1" -c "${JAR}" \
  "http://${ACCESS_HOST}:8080/__vdi/auth?token=${TOKEN}&r=%2F")"
[ "${BODY}" = "hello-from-vm" ] || fail "corps inattendu : ${BODY}"
say "OK : réponse HTTP du « service VM » reçue"

# --- 6. WebSocket autorisé : echo à travers le proxy -----------------------
say "WebSocket autorisé (echo via le proxy)"
PORT_COOKIE="$(awk '$6 == "vdi_port_session" {print $7}' "${JAR}" | head -1)"
[ -n "${PORT_COOKIE}" ] || fail "cookie vdi_port_session absent du jar"
WS_OUT="$("${STUB_BIN}" wscheck \
  --url "ws://${ACCESS_HOST}:8080/ws" \
  --cookie "vdi_port_session=${PORT_COOKIE}" \
  --dial "127.0.0.1:8080")"
[[ "${WS_OUT}" == *"OK"* ]] || fail "wscheck : ${WS_OUT}"
say "OK : echo WebSocket reçu"

# --- 7. Refus 401 sans cookie ----------------------------------------------
say "Refus 401 sans cookie"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  --resolve "${ACCESS_HOST}:8080:127.0.0.1" "http://${ACCESS_HOST}:8080/")"
[ "${HTTP_CODE}" = "401" ] || fail "attendu 401, obtenu ${HTTP_CODE}"
say "OK : 401 sans cookie"

# --- 8. Refus 403 inter-utilisateurs ---------------------------------------
say "Refus 403 : cookie d'alice sur le host de bob (aucun dial vers le stub)"
BOB_SLUG="$(printf '%s' bob | md5sum | awk '{print $1}')"
BOB_HOST="8888-${BOB_SLUG}.${DOMAIN}"
# Le compteur du stub se lit via le proxy lui-même (host d'alice + cookie
# valide) : /hits est un chemin applicatif ordinaire servi par le stub.
HITS_BEFORE="$(curl -fsS --resolve "${ACCESS_HOST}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://${ACCESS_HOST}:8080/hits")"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  --resolve "${BOB_HOST}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://${BOB_HOST}:8080/")"
[ "${HTTP_CODE}" = "403" ] || fail "attendu 403, obtenu ${HTTP_CODE}"
HITS_AFTER="$(curl -fsS --resolve "${ACCESS_HOST}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://${ACCESS_HOST}:8080/hits")"
[ "${HITS_BEFORE}" = "${HITS_AFTER}" ] || fail "le stub a reçu du trafic inter-utilisateurs"
say "OK : 403 inter-utilisateurs, stub non contacté"

# --- 9. Refus port 22 (denylist dure) et port hors whitelist ---------------
say "Refus 403 : port 22 (denylist), port 9999 (hors whitelist) et host 22-<slug>"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  "http://${API_ADDR}/api/v1/vdi-sessions/main/port-token" \
  -H "X-User-Id: ${ALICE}" -H "Content-Type: application/json" \
  -d '{"port":22}')"
[ "${HTTP_CODE}" = "403" ] || fail "port-token 22 : attendu 403, obtenu ${HTTP_CODE}"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  "http://${API_ADDR}/api/v1/vdi-sessions/main/port-token" \
  -H "X-User-Id: ${ALICE}" -H "Content-Type: application/json" \
  -d '{"port":9999}')"
[ "${HTTP_CODE}" = "403" ] || fail "port-token 9999 : attendu 403, obtenu ${HTTP_CODE}"
ALICE_SLUG="$(printf '%s' alice | md5sum | awk '{print $1}')"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  --resolve "22-${ALICE_SLUG}.${DOMAIN}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://22-${ALICE_SLUG}.${DOMAIN}:8080/")"
[ "${HTTP_CODE}" = "403" ] || fail "host 22-<slug> : attendu 403, obtenu ${HTTP_CODE}"
say "OK : 403 port 22 / 9999 / host 22-<slug>"

# --- 10. Logout POST-only ----------------------------------------------------
say "Logout : GET refusé (405), POST accepté (204) et session révoquée"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  --resolve "${ACCESS_HOST}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://${ACCESS_HOST}:8080/__vdi/logout")"
[ "${HTTP_CODE}" = "405" ] || fail "logout GET : attendu 405, obtenu ${HTTP_CODE}"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  --resolve "${ACCESS_HOST}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://${ACCESS_HOST}:8080/__vdi/logout")"
[ "${HTTP_CODE}" = "204" ] || fail "logout POST : attendu 204, obtenu ${HTTP_CODE}"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  --resolve "${ACCESS_HOST}:8080:127.0.0.1" \
  -H "Cookie: vdi_port_session=${PORT_COOKIE}" \
  "http://${ACCESS_HOST}:8080/")"
[ "${HTTP_CODE}" = "401" ] || fail "après logout : attendu 401 (session révoquée), obtenu ${HTTP_CODE}"
say "OK : logout POST-only et révocation effective"

# --- 11. Verrou anti-régression (revue second tour) --------------------------
say "Host inconnu sous le domaine → 404 (le routeur du portail ne fuite pas)"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' \
  --resolve "foo.${DOMAIN}:8080:127.0.0.1" \
  "http://foo.${DOMAIN}:8080/metrics")"
[ "${HTTP_CODE}" = "404" ] || fail "host inconnu : attendu 404, obtenu ${HTTP_CODE}"
say "OK : 404 sur host inconnu"

say "Nouveau minting puis r=//evil.com → redirection sanitisée vers /"
TOKEN2_RESP="$(curl -fsS -X POST "http://${API_ADDR}/api/v1/vdi-sessions/main/port-token" \
  -H "X-User-Id: ${ALICE}" -H "Content-Type: application/json" \
  -d '{"port":8888}')"
TOKEN2="$(printf '%s' "${TOKEN2_RESP}" | sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p')"
[ -n "${TOKEN2}" ] || fail "second minting : réponse inattendue"
JAR2="$(mktemp)"
REDIRECT="$(curl -s -o /dev/null -w '%{redirect_url}' --resolve "${ACCESS_HOST}:8080:127.0.0.1" -c "${JAR2}" \
  "http://${ACCESS_HOST}:8080/__vdi/auth?token=${TOKEN2}&r=%2F%2Fevil.com")"
case "${REDIRECT}" in
  *evil.com*) fail "open-redirect : Location=${REDIRECT} pointe hors de l'hôte applicatif" ;;
  *":8080/"|*":8080") : ;;
  *) fail "open-redirect : Location inattendue ${REDIRECT}" ;;
esac
rm -f "${JAR2}"
say "OK : r=//evil.com neutralisé"

say "Rejeu du même jeton → 401 (usage unique)"
HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' --resolve "${ACCESS_HOST}:8080:127.0.0.1" \
  "http://${ACCESS_HOST}:8080/__vdi/auth?token=${TOKEN2}&r=%2F")"
[ "${HTTP_CODE}" = "401" ] || fail "rejeu : attendu 401, obtenu ${HTTP_CODE}"
say "OK : rejeu de jeton refusé"

say "E2E proxy de port (CAP-14) : TOUS LES CRITÈRES PASSENT"