# Stack technique

## Vue d'ensemble

| Composant | Technologie |
|---|---|
| Backend | Go 1.26, Gin v1.12, client-go v0.36.2, gorilla/websocket, golang-jwt v5 |
| Frontend (portail) | React 19.2, TypeScript 6.0, Vite 8, Tailwind CSS v4 |
| Console opérateur | React 19.2, TypeScript 6.0, Vite 8, Tailwind CSS v4 (bundle séparé) |
| Virtualisation | KubeVirt v1.8.x (VM / VMI) ; bureau Selkies 2.1.0 par défaut depuis le 28/12/2026, rollback KasmVNC via `VDI_DESKTOP_STACK=kasmvnc` (voir [docs/poc/selkies.md](../poc/selkies.md)) |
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
- **WebSocket :** `github.com/gorilla/websocket` (proxy VNC, logs SSE, tunnel)
- **JWT/OIDC :** `github.com/golang-jwt/jwt/v5`
- **Identifiants :** `github.com/google/uuid`

Binaires :

- `cmd/server` — serveur d'API REST (port 8080)
- `cmd/typescriptify` — générateur AST Go → TypeScript
- `cmd/workload-agent` — relais tunnel réseau par cluster de workload
- `cmd/kube-vdi-agent` — agent invité (heartbeat, GPO, config KasmVNC)

## Frontend (`portal-frontend/`)

- React 19.2, TypeScript ~6.0, Vite 8, Tailwind CSS v4
- Vues principales : `Dashboard.tsx` (sessions, batch, build, config),
  `CustomizationForm.tsx` (recette d'image), `Console.tsx` (VNC embarqué),
  `SnippetGrid.tsx` (snippets approuvés)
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
| `VDI_DESKTOP_STACK` | Pile de bureau invitée : absent, vide ou toute valeur autre que `kasmvnc` → Selkies (défaut) ; seule la valeur exacte `kasmvnc` → rollback KasmVNC (voir [docs/poc/selkies.md](../poc/selkies.md)) |
| `VDI_RECORDINGS_S3_ENDPOINT` | Endpoint S3-compatible des enregistrements de session, avec schéma (ex. `http://minio.kube-vdi.svc.cluster.local:9000`) ; absent/incomplet → uploads désactivés (503) |
| `VDI_RECORDINGS_S3_BUCKET` | Bucket des enregistrements (ex. `recordings`) |
| `VDI_RECORDINGS_S3_ACCESS_KEY` / `VDI_RECORDINGS_S3_SECRET_KEY` | Credentials S3 (Secret Kubernetes, jamais en ConfigMap) |
| `VDI_RECORDINGS_S3_REGION` | Région S3 (défaut `us-east-1`) |
| `VDI_RECORDINGS_S3_PATH_STYLE` | `true` pour MinIO / Ceph RGW (adressage path-style) |
| `RECORDINGS_URL_SIGNING_KEY` | Clé HMAC-SHA256 des URL signées opérateur (TTL 300 s), partagée entre tous les réplicas backend |

`make local-up` écrit `.env.local`, sourcé automatiquement par
`make run-backend`.
