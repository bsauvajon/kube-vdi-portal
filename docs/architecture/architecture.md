# Architecture Kube-VDI

## Vue d'ensemble

Kube-VDI est un portail self-service de provisionnement d'environnements de
bureau virtuels (VDI) dans un cluster Kubernetes. Il s'appuie sur **KubeVirt**
pour l'exécution des machines virtuelles et sur **Selkies** pour le bureau
graphique accessible depuis le navigateur (XFCE 4 sur Xvfb, pile unique).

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
| `internal/proxy` | Proxy bureau Selkies (HTTP + WebSocket) navigateur → port du VMI KubeVirt ; **proxy de port applicatif (CAP-14)** : reverse proxy HTTP/WS par Host pour exposer un port whitelisté d'un VMI derrière `<port>-<slug>.<domaine>` |
| `internal/security` | Vérification JWT OIDC (JWKS), tokens visuels à usage unique pour VNC, hachage MD5 des namespaces, whitelist de ports + grants/sessions du proxy de port (`PortPolicy`, `PortGrant`) |
| `pkg/apis/vdi/v1alpha1` | Définitions Go de toutes les CRD (VdiSession, VdiProfile, VdiSnippet, VdiCustomImage, VdiBuildJob, VdiBatchJob, VdiWorkloadCluster) |
| `cmd/typescriptify` | Générateur AST Go → TypeScript (parité de types frontend/backend) |
| `cmd/workload-agent` | Relais réseau (tunnel) déployé par cluster de workload |
| `cmd/kube-vdi-agent` | Agent invité exécuté dans la VM (heartbeat, GPO, config Selkies) |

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

## Injection sécurisée d'identifiants Git (CAP-25, Chantier 1)

Un identifiant Git **transitoire** (remotes HTTPS uniquement en v1) peut être
accordé à une session à la demande, sans jamais transiter par le navigateur
ni être persisté sur le NFS partagé.

```
navigateur ──POST /vdi-sessions/:id/git-token──▶ backend
                                                   │ grant en mémoire (TTL 15 min,
                                                   │ un seul grant vivant par session,
                                                   │ rotation = invalidation)
                                                   │
   agent VM ──POST /internal/agent/heartbeat (30s)─▶│  (auth : credential agent per-VM)
            ◀── data.gitAccess{active,username,token} ┘
            └─▶ /run/vdi/git-credential.json (tmpfs, 0600, jamais le NFS)
git clone https://forge/… ─▶ git-credential-vdi get ─▶ lit le fichier ─▶ username=/password=
```

- **Le grant vit uniquement dans `internal/security.GitCredentialStore`**
  (RAM du process backend) : jamais une CRD, jamais un `Secret` Kubernetes,
  jamais écrit dans le home NFS. `POST`/`GET`/`DELETE
  /api/v1/vdi-sessions/:id/git-token` (OIDC) émettent/consultent/révoquent le
  grant mais **ne renvoient jamais le token** — c'est le cœur du design :
  le navigateur déclenche l'émission, il ne voit jamais le secret.
- **Le seul canal qui transporte le token est la réponse du heartbeat**
  (`HandleAgentHeartbeat`), déjà authentifié par le credential agent
  per-VM existant (AD-2/Story 2.6) et déjà porteur d'un secret
  (`selkiesMasterToken`) — pas de nouvelle classe d'exposition, mais c'est le
  point exact qu'une revue sécurité doit examiner.
- **Côté invité**, `internal/agent/gitcred` écrit le credential sous
  `/run/vdi` (tmpfs, jamais le home NFS monté) ; le binaire agent expose une
  sous-commande `git-credential`, déclarée à git via `/etc/gitconfig`
  (`credential.helper = vdi`, sur l'overlay éphémère du `containerDisk`,
  jamais `~/.gitconfig`).
- **« Single-use » est réinterprété** : git HTTPS authentifie au moins deux
  fois par opération (`GET info/refs` puis `POST git-upload-pack`/
  `git-receive-pack`), donc un token consommé au premier usage casserait
  `git clone`/`git push` eux-mêmes. La garantie retenue est : un seul grant
  vivant par session, TTL 15 min imposé côté serveur (jamais fourni par le
  client), rotation = invalidation immédiate de l'ancien token, révocation
  immédiate côté backend et propagée côté invité en ≤ 30 s (un cycle
  heartbeat).
- **Point d'extension `GitCredentialIssuer`** (interne à
  `internal/security`) : la seule implémentation v1 est `portalIssuer`, un
  token opaque aléatoire validé uniquement par ce backend via
  `POST /api/v1/internal/git-credential/introspect` (désactivé par défaut,
  `GIT_CREDENTIAL_INTROSPECTION=true` pour l'activer). **Ce token n'a donc de
  valeur que face à un remote qui interroge cet endpoint** — sans intégration
  forge configurée, il ne donne pas accès à un GitHub/GitLab réel. Une v2
  brancherait un `gitlabIssuer`/`githubAppIssuer` échangeant l'identité OIDC
  de l'utilisateur contre un vrai credential scoped forge, sans autre
  changement au reste du flux.
- **Forwarding d'agent SSH** (l'autre moitié de CAP-25) reste hors
  périmètre v1 — voir `docs/specs/specs.md`.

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
- **AD-4 — L'agent invité est seul propriétaire de la config Selkies** : le
  build d'image n'installe que les logiciels ; cloud-init ne fait que le
  bootstrap (montage `/home`, dépôt de l'agent + unité systemd + `/etc/vdi-env`) ;
  l'agent applique la config Selkies désirée (UID/GID, jeton maître, mot de
  passe/options de session, résolution) à chaque poll heartbeat, uniquement en
  cas de dérive détectée par comparaison de hachage. En cas d'échec de poll, la
  dernière config connue reste appliquée (fail-safe).
- **Cross-cluster** : quand le backend et le cluster de workload ne partagent
  pas de réseau routable, le chemin bureau Selkies/log passe par un tunnel
  inversé initié par l'agent du cluster de workload
  (`VdiWorkloadCluster.spec.backendURL` résout l'URL du backend pour le
  heartbeat, résolue au moment de la génération du cloud-init).
