# Contribuer à Kube-VDI

Kube-VDI suit un flux **« issue d'abord »** : chaque modification (bug,
évolution, documentation, CI) part d'une issue GitHub et arrive sur `main` par
une pull request, analysée automatiquement par **CodeRabbit** puis relue par un
humain. Les issues sont traitées par un agent de développement automatisé
(intégré à l'infrastructure Hermes du propriétaire du dépôt) ou par un
contributeur humain.

## Flux de travail

1. **Ouvrez une issue** — c'est obligatoire, y compris pour une correction
   mineure. Utilisez le template adapté :
   - 🐛 [Bug report](.github/ISSUE_TEMPLATE/bug_report.md) — comportement
     anormal, avec étapes de reproduction.
   - ✨ [Demande d'évolution](.github/ISSUE_TEMPLATE/feature_request.md) —
     nouvelle capacité, avec critères d'acceptation.
2. **Implémentez sur une branche dédiée** `fix/<slug>`, `feat/<slug>` (ou
   `docs/`, `ci/`, `chore/`) en partant de `main`. Jamais de push direct sur
   `main`.
3. **Ouvrez la pull request** dont le corps contient `Closes #<numéro d'issue>`
   (le template de PR le rappelle). Le check CI **`Issue linked`** échoue si la
   PR ne lie aucune issue — exemptions : PR Dependabot/Renovate, ou label
   `no-issue` posé explicitement. Les PR Dependabot/Renovate restent vues par
   CodeRabbit (diffs de lockfiles : rien à relire) et activent l'auto-merge
   (workflow `Dependabot Auto-Merge`) : elles sont mergées en squash dès que
   les checks requis sont verts.
   - l'agent de développement, s'il traite l'issue, crée la branche,
     implémente + teste, vérifie en local (tests backend, lint, build
     frontend/operator), ouvre la PR et commente l'issue pour le suivi.
4. **Revue automatique CodeRabbit** : elle démarre dès l'ouverture de la PR et
   se met à jour à chaque push (voir section dédiée ci-dessous).
5. **Revue humaine et merge** : la CI passe (`go test -race`, golangci-lint,
   builds frontend/operator, validation du packaging, e2e proxy de port), le
   check `CodeRabbit` est vert, les conversations sont résolues ; un mainteneur
   merge sur `main` (squash).

> La branche `main` est protégée par le ruleset `protect-main` : PR
> obligatoire, conversations de revue résolues. Checks requis, par leur nom
> exact : `Backend Lint`, `Backend Tests & Build`, `Frontend Lint & Build`,
> `Operator Console Lint & Build`, `Production Packaging Validation`,
> `E2E Port Proxy (mock)`, `Issue linked`, `CodeRabbit`. L'installation de
> l'application CodeRabbit et l'activation du ruleset sont des prérequis
> mainteneur, faits dans les réglages GitHub du dépôt (un workflow ne peut pas
> rendre un check obligatoire). La CI s'exécute sur chaque push/PR.

## Revue automatique (CodeRabbit)

- CodeRabbit (application GitHub `coderabbitai`, gratuite sur dépôt public)
  analyse chaque PR ouverte ou mise à jour : résumé, commentaires ligne à
  ligne, évaluation de l'issue liée et checks pré-merge.
- La configuration du dépôt est `.coderabbit.yaml` : profil `chill`, revue en
  français, **instructions par chemin** qui reprennent les règles de sécurité
  et d'architecture de ce document (isolation par namespace, OIDC,
  `src/types/shared.ts` généré, ADR-05, placeholders `__NOM__`, AD-1…). Toute
  règle projet ajoutée ici doit l'être aussi dans `.coderabbit.yaml`, sinon la
  première passe automatique ne la voit pas.
- Outils activés : golangci-lint (config `portal-backend/.golangci.yml`),
  ESLint, ShellCheck, Hadolint, Yamllint, actionlint, zizmor, gitleaks.
- Ce que l'auteur (humain ou agent) doit faire de la revue :
  - **corriger** ce qui est juste ;
  - **répondre** (`@coderabbitai …`) là où l'outil se trompe, avec
    l'argument technique ;
  - **résoudre** les conversations traitées. Une PR n'est pas mergeable avec
    une conversation ouverte ou un check CodeRabbit en échec.
- CodeRabbit est un filet de sécurité, pas la revue finale : la revue humaine
  reste requise et l'auteur du diff en reste responsable.

## Labels

| Label | Usage |
|---|---|
| `bug` | Comportement anormal |
| `enhancement` | Évolution / nouvelle capacité |
| `documentation` | Documentation uniquement |
| `good first issue` | Tâche d'entrée de gamme |
| `priority: high` / `priority: normal` / `priority: low` | Priorité de traitement |

## Conventions de code

- **Backend (Go)** : `gofmt` + golangci-lint (`go test -race ./...` doit passer).
  Toute logique métier doit être couverte par des tests unitaires
  (mode mock in-memory, `ClearMockStore()` entre les tests).
- **Frontend (React/TypeScript)** : `npm run lint` et `npm run build` doivent
  passer. Ne jamais éditer `src/types/shared.ts` à la main — régénérer avec
  `make generate-types` puis committer le résultat.
- **Console opérateur** : projet séparé (`portal-operator/`), **aucun import
  croisé** avec `portal-frontend` (ADR-05 : zéro code administratif dans le
  bundle utilisateur — vérifié par le CI).
- **Manifests Kubernetes** : `make validate-production-packaging` (kustomize +
  kubeconform) doit passer ; les placeholders `__NOM__` de `deploy/production/`
  ne doivent jamais être substitués par de vraies valeurs dans le dépôt.
- **Commits** : messages conventionnels (`feat:`, `fix:`, `docs:`, `chore:`,
  `refactor:`, `test:`), en anglais.
- **CRD** : toute modification de `pkg/apis/vdi/v1alpha1/types.go` doit être
  accompagnée de la régénération des types (`make generate-types`) et de la
  mise à jour des CRD dans `deploy/crds/` si le schéma change.

## Environnement de développement

Voir [docs/deployment/local.md](docs/deployment/local.md) pour les trois modes
(mock pur, k3d, k3s complet) et [docs/README.md](docs/README.md) pour la vue
d'ensemble de la documentation technique.
