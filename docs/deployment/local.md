# Déploiement local

Deux modes de développement local sont supportés : **mock pur** (aucun cluster)
et **cluster local** (k3d ou k3s complet).

## Prérequis

- Go 1.26+, Node.js (pour Vite 8), `make`, `docker`
- `k3d` (mode mock) ou `k3s` (stack complète) — selon le mode choisi

## Mode mock pur (aucun Kubernetes)

```bash
make run-backend    # pas de .env.local → DynamicClient == nil → store en mémoire
make run-frontend   # Vite dev server (proxy /api vers :8080)
make run-operator   # console opérateur sur :5174 (même proxy /api)
```

Sans allowlist d'opérateur, `/api/v1/operator/*` est fail-closed et la console
n'affiche que l'écran de refus (voir `internal/security/operator.go`).

## Cluster local k3d (mock)

```bash
make local-up-k3d    # cluster k3d, CRD, store en mémoire, génère .env.local
make local-down-k3d  # détruit le cluster k3d
```

## Stack complète k3s

```bash
make local-up-k3s    # k3s réel : KubeVirt, Keycloak OIDC, JuiceFS,
                     # backend/frontend/registry in-cluster (deploy/local-k3s/)
make local-down-k3s  # désinstalle k3s et tout ce qu'il héberge
make local-status    # nœuds, CRD, VdiProfiles, VdiSessions (détecte k3d/k3s)
```

`deploy/local-k3s/` ne déploie aucun service/paquet hôte au-delà de k3s.
Traefik est exposé sur **8080/8443** (et non 80/443, réservés au nginx de
l'hôte) ; l'accès navigateur se fait par le vhost wildcard nginx de l'hôte
`*.k3s.hermes.local.sauvajon.net` (certificat Let's Encrypt wildcard, proxy
HTTPS vers `127.0.0.1:8443` avec conservation du `Host` et WebSocket), d'où
l'URL locale **`https://vdi.k3s.hermes.local.sauvajon.net/`** (port 443,
sans avertissement de certificat). Surchargez l'hôte via `LOCAL_HOST`,
le domaine des proxys d'app via `PORT_PROXY_DOMAIN`, et les ports internes
via `TRAEFIK_HTTP_PORT` / `TRAEFIK_HTTPS_PORT`.
DNS requis : wildcard `*.k3s.hermes.local.sauvajon.net` → IP de l'hôte.

## Lancer la stack

```bash
make local-up        # écrit .env.local (KUBECONFIG, NFS_MOUNT_PATH, DEV_MODE,
                     # OPERATOR_SUBJECTS=<sujet mock>, PORT_PROXY_DOMAIN=...)
make run-backend     # source .env.local, écoute sur :8080
make run-frontend    # Vite (proxy /api → :8080)
make run-operator    # console opérateur :5174
```

## Proxy de port applicatif en local (CAP-14)

- **Mock / k3d** : `make local-up-k3d` écrit `PORT_PROXY_DOMAIN=vdi.localtest.me`
  dans `.env.local`. `*.vdi.localtest.me` résout vers `127.0.0.1` (DNS sauvage),
  aucune entrée `/etc/hosts` ni DNS à créer. Le backend écoute en clair sur
  `:8080`, donc l'URL d'accès est `http://<port>-<slug>.vdi.localtest.me:8080/`
  (le cookie perd son flag `Secure`, comportement du chemin VNC en dev).
- **k3s complet** : la règle Traefik de `deploy/local-k3s/ingressroute.yaml`
  route `<port>-<slug>.<domaine>` vers `portal-backend` ; `PORT_PROXY_DOMAIN`
  vaut `apps.k3s.hermes.local.sauvajon.net`, distinct du host du portail
  `vdi.k3s…` (PortProxyMiddleware refuse en 404 tout host sous ce domaine qui
  n'est pas `<port>-<32hex>`). Les hôtes apps étant sur deux labels sous
  `*.k3s…`, ils nécessitent un wildcard DNS/certificat `*.apps.k3s…` dédié —
  non couverts par le certificat `*.k3s…` (un seul label).
- Calculer son slug : `printf '%s' "<user-id>" | md5sum` (les 32 hex).
- E2E sans cluster : `make e2e-port-proxy` (stub local en guise de VM, voir
  `scripts/e2e-port-proxy.sh`).

## Synchronisation de types (Go → TypeScript)

```bash
make generate-types
# Lit portal-backend/pkg/apis/vdi/v1alpha1/types.go
# Écrit portal-frontend/src/types/shared.ts et portal-operator/src/types/shared.ts
# (fichiers générés — ne pas éditer à la main)
```

## Vérification locale

```bash
make validate-production-packaging   # kustomize render + kubeconform
                                     # (STRICT_NO_PLACEHOLDERS=1 pour échouer
                                     #  sur tout placeholder non substitué)
```

## Enregistrements de session (chantier 3)

En stack `k3s` complète, le stockage objet utilise le **MinIO local** déjà
déployé pour JuiceFS (`deploy/local-k3s/juicefs-backends.yaml`) :

- `deploy/local-k3s/recordings-bucket-job.yaml` crée le bucket `recordings`
  (idempotent) au déploiement ;
- `deploy/local-k3s/recordings-secret.yaml` fournit le Secret
  `portal-backend-secrets` (credentials MinIO `minioadmin` et clé HMAC de
  développement pour les URL opérateur) ;
- `deploy/local-k3s/kustomization.yaml` patche la ConfigMap backend
  (`VDI_RECORDINGS_S3_ENDPOINT=http://minio.kube-vdi.svc.cluster.local:9000`,
  bucket `recordings`, `us-east-1`, path-style) et
  `networkpolicy-juicefs.yaml` autorise l'egress backend/job vers MinIO:9000.

La rétention 180 jours est appliquée par le backend (au démarrage puis toutes
les 24 h) — aucune lifecycle policy de bucket. En mode mock pur (sans
cluster), `VDI_RECORDINGS_S3_*` est absent : les uploads répondent `503` mais le
backend démarre normalement et la console opérateur affiche l'onglet
Enregistrements avec une erreur de stockage indisponible.
