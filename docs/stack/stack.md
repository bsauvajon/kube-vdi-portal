# Stack technique

## Vue d'ensemble

| Composant | Technologie |
|---|---|
| Backend | Go 1.26, Gin v1.12, client-go v0.36.2, gorilla/websocket, golang-jwt v5 |
| Frontend (portail) | React 19.2, TypeScript 6.0, Vite 8, Tailwind CSS v4 |
| Console opérateur | React 19.2, TypeScript 6.0, Vite 8, Tailwind CSS v4 (bundle séparé) |
| Virtualisation | KubeVirt v1.8.x (VM / VMI) ; bureau XFCE 4 diffusé par Selkies 2.1.0 (pile unique) |
| Kubernetes | API 1.36 (client-go v0.36.2), CRD dynamiques groupe `vdi.corp.internal/v1alpha1` |
| Build d'images | Kaniko (jobs `VdiBuildJob`), images de base via Packer + cloud-init |
| Stockage | NFS ReadWriteMany (homes utilisateur), virtiofs (montage `/home`) |
| Authentification | OIDC (JWKS), tokens mock en mode local |
| Déploiement | Docker, Kustomize ≥ 5.4, Helm values (workload-agent) |

## Backend (`portal-backend/`)

- **Module Go :** `kube-vdi/backend` (go 1.26.2)
- **API REST :** Gin (`github.com/gin-gonic/gin v1.12.0`)
- **Client Kubernetes :** `k8s.io/client-go v0.36.2` — client *dynamique* pour
  les CRD (pas de code généré), `k8s.io/api` / `k8s.io/apimachinery v0.36.2`
- **WebSocket :** `github.com/gorilla/websocket` (proxy bureau Selkies, logs SSE, tunnel)
- **JWT/OIDC :** `github.com/golang-jwt/jwt/v5`
- **Identifiants :** `github.com/google/uuid`

Binaires :

- `cmd/server` — serveur d'API REST (port 8080)
- `cmd/typescriptify` — générateur AST Go → TypeScript
- `cmd/workload-agent` — relais tunnel réseau par cluster de workload
- `cmd/kube-vdi-agent` — agent invité (heartbeat, GPO, config Selkies)

## Bureau Selkies

Le bureau graphique est **Selkies 2.1.0** (pile unique, aucun rollback ni
variable de sélection) :

- **Image de base** : Debian + XFCE 4 + Xvfb + Selkies installé dans
  `/opt/selkies/venv` (`packer/scripts/provision.sh`, build
  `make build-base-image-k3s`). Le compte technique `vdi-selkies`
  (uid/gid 1500, sans shell) exécute Xvfb et Selkies ; le compte de bureau
  `<username>` est créé dynamiquement au boot par cloud-init à partir de
  l'identité IdP (uid/gid de session).
- **Configuration** : l'agent invité (`internal/agent/selkiesconfig`) est seul
  propriétaire de la configuration (AD-4) : il écrit `/etc/vdi/selkies.env`
  (0600 root), les unités systemd et un marqueur de hash, et applique les
  changements (résolution, politique clipboard/session) reçus par heartbeat.
  Le jeton maître Selkies ne vit que dans `selkies.env` — jamais dans une
  ligne de commande, un log ou `status.*`.
- **Console** : Selkies écoute en HTTPS sur le port 6901 de la VM, sous
  `/api/v1/vdi-sessions/<name>/vnc`. Le backend provisionne un jeton de
  session par console via l'API de contrôle Selkies et l'expose dans le
  fragment d'URL (`#token=…`), jamais envoyé au serveur ni journalisé ; une
  deuxième console révoque la première.
- **Enregistrements** : `/var/lib/vdi/recordings` (0700 `vdi-selkies`), hors
  home NFS ; les segments finalisés sont téléversés vers le stockage objet
  configuré et consultables par l'opérateur via URL signée.
- **Audit in-VM** : webhook Selkies en loopback (`127.0.0.1:19001`, bearer
  dérivé du jeton maître) pour `clipboard` et `recording`, plus auditd/historique
  shell de l'agent ; voir `docs/audit-in-vm.md`.

### Migration depuis KasmVNC (Phase B)

Après le rollout du backend Phase B, **aucune session créée sur l'ancienne image
KasmVNC ne peut plus ouvrir de console** : le backend ne sert plus que Selkies
et ces sessions n'ont pas de Secret `<session>-selkies-master`, donc
`POST /api/v1/vdi-sessions/<name>/vnc-token` répond `503 DESKTOP_NOT_READY`.
Les VMs restent allumées et les homes NFS intacts, mais la console est perdue
jusqu'à la recréation de la session.

Ordre de migration obligatoire :

1. Construire et pousser la nouvelle image de base sans KasmVNC
   (`make build-base-image-k3s`) — elle ne contient plus de paquet KasmVNC ni de
   compte `kasm-user`.
2. Mettre à jour `VdiProfile.spec.image` de chaque profil vers la nouvelle
   image.
3. Recréer les sessions existantes (stop/suppression puis nouvelle session) pour
   qu'elles démarrent sur la nouvelle image et obtiennent leur Secret Selkies.

> [!WARNING]
> Après Phase B, **aucun rollback KasmVNC n'est possible** : le paquet n'est
> plus dans l'image et le code backend/agent/proxy KasmVNC a été supprimé. Un
> rollback des Deployments applicatifs ne restaure pas KasmVNC. La procédure
> production détaillée est dans `docs/deployment/production.md`.

## Frontend (`portal-frontend/`)

- React 19.2, TypeScript ~6.0, Vite 8, Tailwind CSS v4
- Vues principales : `Dashboard.tsx` (sessions, batch, build, config),
  `CustomizationForm.tsx` (recette d'image), `Console.tsx` (console Selkies
  embarquée), `SnippetGrid.tsx` (snippets approuvés)
- Types partagés : `src/types/shared.ts` — **généré automatiquement**, ne pas
  éditer à la main (voir `make generate-types`)

## Console opérateur (`portal-operator/`)

- Application Vite indépendante (base path `/operator/`, port dev 5174)
- Volontairement **séparée** de `portal-frontend` : ADR-05 exige zéro code
  administratif dans le bundle utilisateur ; le CI vérifie cela par un grep sur
  `portal-frontend/dist/`. Ne jamais importer entre les deux projets.
- Les deux projets consomment le même `src/types/shared.ts` généré.

## CRD (groupe `vdi.corp.internal/v1alpha1`)

| CRD | Portée | Rôle |
|---|---|---|
| `VdiProfile` | cluster | Image VM + ressources par défaut |
| `VdiSession` | namespace | Une VM par utilisateur |
| `VdiSnippet` | cluster | Paquets apt/pip/env approuvés |
| `VdiCustomImage` / `VdiBuildJob` | namespace | Pipeline de build d'images custom |
| `VdiBatchJob` | namespace | Workloads batch GPU (UI uniquement, pas encore de contrôleur) |
| `VdiSizeProfile` | cluster | Profils de taille (T-shirt) pour CAP-20 |
| `VdiTransferCase` | namespace | Transferts de fichiers impersonnifiés (CAP-22) |
| `VdiWorkloadCluster` | cluster | Clusters de workload distants (tunnel, backendURL) |
| `VdiSession` (GPO) | namespace | Application GPO (clipboard, etc.) |

Définitions : `deploy/crds/` ; structs Go : `portal-backend/pkg/apis/vdi/v1alpha1/types.go`.

## Variables d'environnement backend

| Variable | Rôle |
|---|---|
| `KUBECONFIG` | Chemin du kubeconfig ; absent → mode mock |
| `NFS_MOUNT_PATH` | Racine des répertoires home NFS simulés |
| `OIDC_JWKS_URL` | Endpoint JWKS ; absent → pas de vérification JWT |
| `OIDC_ISSUER` / `OIDC_AUDIENCE` | Issuer et audience attendus du token |
| `VDI_LOCAL_MODE` / `OIDC_LOCAL_MODE` | Force le mode JWT local/mock |
| `VDI_RECORDINGS_S3_ENDPOINT` | Endpoint S3-compatible des enregistrements de session, avec schéma (ex. `http://minio.kube-vdi.svc.cluster.local:9000`) ; absent/incomplet → uploads désactivés (503) |
| `VDI_RECORDINGS_S3_BUCKET` | Bucket des enregistrements (ex. `recordings`) |
| `VDI_RECORDINGS_S3_ACCESS_KEY` / `VDI_RECORDINGS_S3_SECRET_KEY` | Credentials S3 (Secret Kubernetes, jamais en ConfigMap) |
| `VDI_RECORDINGS_S3_REGION` | Région S3 (défaut `us-east-1`) |
| `VDI_RECORDINGS_S3_PATH_STYLE` | `true` pour MinIO / Ceph RGW (adressage path-style) |
| `RECORDINGS_URL_SIGNING_KEY` | Clé HMAC-SHA256 des URL signées opérateur (TTL 300 s), partagée entre tous les réplicas backend |

`make local-up` écrit `.env.local`, sourcé automatiquement par
`make run-backend`.
