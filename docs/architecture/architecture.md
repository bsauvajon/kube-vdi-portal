# Architecture Kube-VDI

## Vue d'ensemble

Kube-VDI est un portail self-service de provisionnement d'environnements de
bureau virtuels (VDI) dans un cluster Kubernetes. Il s'appuie sur **KubeVirt**
pour l'exécution des machines virtuelles et sur **KasmVNC** pour le bureau
graphique accessible depuis le navigateur.

```
┌─────────────────┐      ┌──────────────────┐      ┌──────────────────────┐
│  Navigateur     │ ───► │ portal-frontend  │ ───► │ portal-backend (Go)  │
│  (React SPA)    │      │  Vite / :5173    │      │  Gin / :8080         │
└─────────────────┘      └──────────────────┘      └──────────┬───────────┘
                                                              │ client-go
                                                              ▼
                                                     ┌──────────────────────┐
                                                     │  Cluster Kubernetes  │
                                                     │  • CRDs vdi.*         │
                                                     │  • KubeVirt (VM)      │
                                                     │  • Kaniko (build)     │
                                                     │  • NFS (/home)        │
                                                     └──────────────────────┘
```

Le système est un **monorepo hybride** :

- `portal-backend/` — API REST en Go (Gin + client-go dynamique) et contrôleurs
  Kubernetes (pattern operator/reconciler).
- `portal-frontend/` — interface utilisateur React + TypeScript + Tailwind CSS v4.
- `portal-operator/` — console d'administration, bundle frontend séparé
  (exigence ADR-05 : zéro code administratif dans le bundle utilisateur).
- `deploy/` — manifests Kubernetes (CRD, production, local-k3s, keycloak, dex…).
- `packer/` — build des images de base (Packer + cloud-init).

## Mode dual backend

Chaque handler vérifie `DynamicClient != nil` :

- **Mode live** : toutes les lectures/écritures passent par les CRD Kubernetes
  via le client dynamique de `client-go`.
- **Mode mock** : les données vivent dans un store en mémoire au niveau du
  package (`internal/api/session_handler.go:mockStorage`), utilisé par les
  tests et le développement sans cluster. `ClearMockStore()` réinitialise
  l'état entre les tests.

## Composants backend

| Package | Responsabilité |
|---|---|
| `internal/api` | Handlers Gin, routage, initialisation du client Kubernetes, store mock |
| `internal/controllers` | `ImageController` — boucle de réconciliation des `VdiBuildJob` (pods Kaniko, sync `VdiCustomImage.status`) ; contrôleurs session / batch / scheduling |
| `internal/proxy` | Hijack WebSocket pour VNC ; proxy navigateur → port VNC du VMI KubeVirt ; **proxy de port applicatif (CAP-14)** : reverse proxy HTTP/WS par Host pour exposer un port whitelisté d'un VMI derrière `<port>-<slug>.<domaine>` |
| `internal/security` | Vérification JWT OIDC (JWKS), tokens visuels à usage unique pour VNC, hachage MD5 des namespaces, whitelist de ports + grants/sessions du proxy de port (`PortPolicy`, `PortGrant`) |
| `pkg/apis/vdi/v1alpha1` | Définitions Go de toutes les CRD (VdiSession, VdiProfile, VdiSnippet, VdiCustomImage, VdiBuildJob, VdiBatchJob, VdiWorkloadCluster) |
| `cmd/typescriptify` | Générateur AST Go → TypeScript (parité de types frontend/backend) |
| `cmd/workload-agent` | Relais réseau (tunnel) déployé par cluster de workload |
| `cmd/kube-vdi-agent` | Agent invité exécuté dans la VM (heartbeat, GPO, config KasmVNC) |

## Isolation utilisateur

`HashUserNamespace(userId)` → `vdi-<md5(userId)>` : les ressources de chaque
utilisateur vivent dans un namespace Kubernetes dédié, protégé par des
`NetworkPolicy` zero-trust (blocage du trafic inter-namespaces, egress limité
aux dépôts et API autorisés).

## Flux d'authentification

1. La plupart des endpoints lisent l'en-tête `X-User-Id` (pas d'auth en mode dev/mock).
2. Les endpoints sensibles (`/vnc-token`, `/approved-snippets`, `/custom-images`,
   proxy VNC) exigent OIDC via `OIDCAuthMiddleware`.
3. L'accès VNC utilise un échange token visuel à usage unique → cookie de
   session, qui authentifie ensuite les sous-requêtes WebSocket et assets.
4. Quand `OIDC_JWKS_URL` est vide ou `VDI_LOCAL_MODE=true`, la vérification de
   signature est contournée ; les tokens `mock-token-<utilisateur>` sont acceptés.
5. `GET /api/v1/whoami` (portail) et `GET /api/v1/operator/whoami` (console
   opérateur) servent l'identité **autorisée par le serveur** (login, nom,
   email, uid/gid, avatar) au menu de profil du bandeau. Les champs
   proviennent des claims d'un token accepté par `OIDCAuthMiddleware` ; en
   mode local sans token, l'identité *d'affichage* est synthétisée depuis
   l'en-tête `X-User-Id` (jamais privilégiante — voir `AuthSourceLocalFallback`
   dans `jwt_verifier.go`) — et `email`/`picture` ne sont publiés que depuis un
   token vérifié (JWKS).
6. **Proxy de port applicatif (CAP-14)** : `POST /vdi-sessions/:id/port-token`
   (OIDC) émet un jeton à usage unique (60 s) lié à l'utilisateur, à la session
   et au port (whitelist backend). Le lien `https://<port>-<slug>.<domaine>/`
   l'échange (`/__vdi/auth`) contre un cookie de session host-only (8 h, TTL
   glissant 30 min) qui authentifie ensuite toutes les sous-requêtes HTTP et
   WebSocket. Le middleware du proxy n'intercepte que les Hosts
   `<port>-<32 hex>.<domaine>` ; le namespace cible est toujours dérivé de
   l'identité authentifiée (le slug du Host n'est qu'un contrôle de cohérence),
   ce qui rend un Host forgé incapable d'atteindre le VMI d'un tiers.

## Pipeline de build d'images

1. `POST /api/v1/custom-images` crée une CRD `VdiCustomImage` (hachage SHA-256
   de la config pour déduplication) et optionnellement une `VdiBuildJob`.
2. `ImageController.Start()` scrute les `VdiBuildJob` toutes les 5 s, génère un
   Dockerfile dans une `ConfigMap` et lance un pod Kaniko.
3. `GET /api/v1/custom-images/:id/logs` diffuse les logs du pod Kaniko via SSE.

## Invariants d'architecture (ADR)

Les décisions d'architecture contraignantes sont consignées dans les
ARCHITECTURE-SPINE du projet et se résument à :

- **AD-1 — Unité d'exécution VMI** : la session interactive et le job batch
  sont tous deux des `VirtualMachineInstance` KubeVirt (ou une `VirtualMachine`
  qui les enveloppe) — jamais un `v1/Pod`. Le job batch est un VMI *headless* :
  même disque/image que la session interactive, sans service VNC, avec un
  entrypoint invité distinct.
- **AD-2 — Agent invité unique** : un seul processus dans la VM parle au
  backend, sur deux transports distincts : (a) heartbeat sortant (POST
  `/api/v1/agent/heartbeat`, aucune écoute entrante), (b) streaming
  stdout/stderr initié par le backend via `DIAL_REQ` à travers le tunnel
  workload-agent (port log du VMI).
- **AD-3 — Artefact disque unique** : la pipeline d'image (Kaniko) produit un
  seul artefact de disque VM bootable (+ métadonnées cloud-init), consommé à
  l'identique par desktop et batch. La distinction desktop/headless est portée
  par le userData cloud-init au moment de la création du VMI.
- **AD-4 — L'agent invité est seul propriétaire de la config KasmVNC** : le
  build d'image n'installe que les logiciels ; cloud-init ne fait que le
  bootstrap (montage `/home`, dépôt de l'agent + unité systemd + `/etc/vdi-env`) ;
  l'agent applique la config KasmVNC désirée (UID/GID, mot de passe VNC,
  résolution) à chaque poll heartbeat, uniquement en cas de dérive détectée par
  comparaison de hachage. En cas d'échec de poll, la dernière config connue
  reste appliquée (fail-safe).
- **Cross-cluster** : quand le backend et le cluster de workload ne partagent
  pas de réseau routable, le chemin VNC/log passe par un tunnel inversé initié
  par l'agent du cluster de workload (`VdiWorkloadCluster.spec.backendURL`
  résout l'URL du backend pour le heartbeat, résolue au moment de la génération
  du cloud-init).
