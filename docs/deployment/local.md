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

`deploy/local-k3s/` ne dépend d'aucun service/paquet hôte au-delà de k3s.
Traefik est exposé sur **8080/8443** (et non 80/443, réservés à un éventuel
nginx de l'hôte) : l'URL locale est `https://<ip>.sslip.io:8443/`. Surchargez
les ports via `TRAEFIK_HTTP_PORT` / `TRAEFIK_HTTPS_PORT` si besoin.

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
  route `<port>-<slug>.<ip>.sslip.io` (servi sur le port 8443 de Traefik) vers
  `portal-backend` (`sslip.io` résout n'importe quel préfixe) ;
  `PORT_PROXY_DOMAIN` vaut le nom d'hôte sans port (`__LOCAL_HOST__`). Le
  certificat auto-signé par défaut de Traefik ne couvre
  pas le wildcard : le navigateur affichera un avertissement — à accepter en
  dev.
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
