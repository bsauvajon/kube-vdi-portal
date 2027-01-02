# Kube-VDI 🖥️🚀

**Kube-VDI** est un portail de service moderne et performant conçu pour permettre aux data scientists et aux développeurs de provisionner à la volée des environnements de travail virtuels (VDI) isolés au sein d'un cluster Kubernetes. 

Le système s'appuie sur **KubeVirt** pour l'exécution des machines virtuelles sous-jacentes et sur des environnements de bureau Linux **XFCE** diffusés dans le navigateur par **Selkies** (Debian avec outils Python, Go, etc.).

---

## 🌟 Fonctionnalités Clés

- **Monorepo Hybride** : Backend performant en Go (Gin & client-go) et Frontend haute densité en React + TypeScript et Tailwind CSS v4.
- **Dynamic CRD Management** : Intégration transparente avec l'API Kubernetes via le client dynamic de `client-go` pour soumettre les ressources personnalisées `VdiSession` et valider les modèles `VdiProfile` sans dépendances de génération complexes.
- **Isolation Native** : Création automatique à la volée des espaces de noms (`vdi-<user-id>`) avec des mécanismes d'isolation logicielle et de gestion fine des droits d'accès.
- **Synchronisation de Types** : Générateur AST automatisé traduisant instantanément les structs Go des Custom Resources en définitions TypeScript pour garantir une parité totale de type entre le Frontend et le Backend.
- **Dashboard Zinc Dark** : Interface utilisateur premium, responsive, à haute densité d'information, avec bandeau de conformité DLP/Clipboard réglementaire, contrôle des sessions et suivi des quotas de stockage NFS.

---

## 📁 Architecture du Projet

```text
kube-vdi/
├── portal-backend/          # API REST & Contrôleurs Kubernetes (Go)
│   ├── cmd/
│   │   ├── server/          # Point d'entrée du serveur d'API REST
│   │   └── typescriptify/   # Script de synchronisation AST Go -> TypeScript
│   ├── internal/
│   │   └── api/             # Routeurs, Handlers REST, Client K8s & Tests
│   └── pkg/
│       └── apis/vdi/v1alpha1/ # Schémas et définitions des CRD (VdiSession, etc.)
├── portal-frontend/         # Interface utilisateur (React, Vite, TypeScript, Tailwind CSS v4)
│   └── src/
│       ├── types/           # Types partagés auto-générés (shared.ts)
│       ├── views/           # Vues et composants principaux (Dashboard, etc.)
│       └── main.tsx         # Point d'entrée React
├── portal-operator/         # Console d'administration (bundle séparé, base /operator/)
├── deploy/                  # Manifests Kubernetes (CRD, production, local-k3s, keycloak, dex)
├── packer/                  # Build des images de base (Packer + cloud-init)
├── scripts/                 # Scripts de déploiement sandbox et d'environnement local
├── docs/                    # Documentation technique (architecture, specs, stack, deployment, usage)
├── Makefile                 # Automatisation des tâches courantes (init, run, gen)
└── README.md                # Documentation de présentation
```

---

## 📚 Documentation

La documentation technique complète est consolidée dans [`docs/`](docs/README.md) :

- **Architecture** — composants, flux, invariants ADR : [`docs/architecture/architecture.md`](docs/architecture/architecture.md)
- **Spécifications** — capacités (CAP), contraintes, non-objectifs : [`docs/specs/specs.md`](docs/specs/specs.md)
- **Stack technique** — technologies et versions : [`docs/stack/stack.md`](docs/stack/stack.md)
- **Déploiement production** — runbook complet : [`docs/deployment/production.md`](docs/deployment/production.md)
- **Déploiement local** — k3d/k3s : [`docs/deployment/local.md`](docs/deployment/local.md)
- **Utilisation** — guide utilisateur et opérateur : [`docs/usage/usage.md`](docs/usage/usage.md)

---

## 🚀 Démarrage Rapide

### 1. Initialisation de l'environnement
Configurez et installez les dépendances du Backend Go et du Frontend React en exécutant :
```bash
make init
```

### 2. Lancement du Portail

- **Lancer le backend Go** (écoute par défaut sur le port `:8080`) :
  ```bash
  make run-backend
  ```
  *Note : En l'absence de configuration Kubernetes active (kubeconfig), le backend bascule automatiquement en mode simulation (Mock) in-memory.*

- **Lancer le frontend React** (Vite Dev Server) :
  ```bash
  make run-frontend
  ```

### 3. Synchronisation des Types
Pour regénérer les types TypeScript du Frontend à partir des structures Go du Backend :
```bash
make generate-types
```

## 🤝 Contribuer

Les évolutions et corrections de bugs se traitent **via les issues GitHub**
(templates bug / évolution dans `.github/ISSUE_TEMPLATE/`). Voir
[`CONTRIBUTING.md`](CONTRIBUTING.md) pour le flux de travail, les labels et les
conventions de code.

---

## 🧪 Validation & Tests

La suite de tests unitaires du backend valide le comportement des endpoints REST (création de sessions, listage, vérification de doublons, validation DNS-1123, isolation des utilisateurs via les en-têtes `X-User-Id`, etc.).

Pour exécuter les tests dans le backend :
```bash
cd portal-backend
go test -v -count=1 ./...
```

---

## 📦 Déploiement dans la Sandbox de Démo

Pour les démonstrations de bout en bout et les tests d'intégration réels avec KubeVirt, un script d'automatisation permet de provisionner un environnement Kubernetes complet dans une machine virtuelle ou une machine de test dédiée (Ubuntu 22.04 LTS) supportant la virtualisation imbriquée.

### 1. Lancement du déploiement
Exécutez le script d'installation sur la machine cible :
```bash
chmod +x scripts/deploy-demo-sandbox.sh
sudo ./scripts/deploy-demo-sandbox.sh
```

Ce script configure automatiquement les composants suivants :
- **k3s** : Cluster Kubernetes léger avec configuration personnalisée (Traefik et ServiceLB désactivés).
- **Gateway API** : Ressources d'accès et d'interception réseau.
- **KubeVirt** : Déploiement de l'opérateur `virt-operator` et configuration du mode accélération matérielle (avec repli sur l'émulation logicielle si `/dev/kvm` n'est pas disponible).
- **Registre local** : Un registre Docker local privé sur le port `5000` (namespace `registry`) pour stocker les images construites.
- **Stockage partagé** : Configuration du volume persistant local pour simuler le stockage NFS partagé des répertoires `/home/ubuntu` utilisateurs.
- **Déploiement applicatif** :
  - **Backend Go** : Compilation de la source et exécution en tant que service systemd (`kube-vdi-backend.service`) connecté directement à l'API k3s locale.
  - **Frontend React** : Build de production statique déployé et servi par **Nginx** sur le port `80`.
  - **Reverse Proxy** : Configuration de routage Nginx pour rediriger de manière transparente `/api` (REST) et les connexions WebSockets de streaming VNC vers le backend.

### 2. Accès à l'application
Une fois le déploiement terminé, l'interface du portail est directement accessible à l'adresse suivante :
- **URL** : `http://<adresse-ip-de-la-vm>/`

Vous pouvez suivre l'état des services et des ressources Kubernetes avec :
```bash
sudo systemctl status kube-vdi-backend
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
kubectl get pods -A
```

## 🏭 Packaging Kubernetes de Production

Les manifestes Kubernetes-natifs (Deployment/Service/Ingress/NetworkPolicy/RBAC)
utilisés pour un déploiement de production se trouvent sous `deploy/production/`
(base Kustomize). Ce chemin est distinct de la sandbox de démo ci-dessus et ne
la remplace pas.

- **Runbook complet** : voir [`docs/deployment/production.md`](docs/deployment/production.md).
- **Prérequis cluster : Cilium comme CNI, non-négociable.** `ciliumnetworkpolicy.yaml`
  est inclus directement dans la base `kustomization.yaml` (pas un overlay optionnel) :
  `kubectl apply -k deploy/production` échouera avec
  `no matches for kind "CiliumNetworkPolicy"` sur tout cluster n'utilisant pas Cilium.
  Voir le runbook pour la marche à suivre sur un autre CNI.
- **Validation locale** : `make validate-production-packaging` (rend les
  manifestes avec `kustomize` puis les valide avec `kubeconform`).
- **CI** : le job `packaging-validation` (`.github/workflows/ci.yml`) exécute la
  même validation à chaque push/PR.

### Required status checks

La branche `main` est protégée par le ruleset `protect-main` (Settings →
Rules → Rulesets) : PR obligatoire, squash seul, conversations de revue à
résoudre, et ces checks requis avant tout merge — GitHub les affiche par leur
`name:` de workflow, pas par l'ID du job YAML :
- `Backend Lint`
- `Backend Tests & Build`
- `Frontend Lint & Build`
- `Operator Console Lint & Build`
- `Production Packaging Validation`
- `E2E Port Proxy (mock)`
- `Issue linked` (PR liée à une issue, cf. `CONTRIBUTING.md`) — les PR
  Dependabot/Renovate sont exemptées (job sauté) et mergées automatiquement
  (squash) par le workflow `Dependabot Auto-Merge` dès que les checks requis
  sont verts (`allow_auto_merge` activé côté dépôt)
- `CodeRabbit` (revue automatique, cf. `.coderabbit.yaml`)

L'installation de l'application GitHub `coderabbitai` et l'activation du
ruleset sont des prérequis mainteneur, faits dans les paramètres du dépôt
GitHub — un fichier de workflow ne peut pas, à lui seul, rendre un check
obligatoire.
