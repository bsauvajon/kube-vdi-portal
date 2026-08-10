# Contribuer à Kube-VDI

Kube-VDI est développé et maintenu **via GitHub Issues** : les évolutions et
corrections de bugs sont traitées à partir des issues, par un agent de
développement automatisé qui produit une pull request soumise à revue humaine.

## Flux de travail

1. **Ouvrez une issue** en utilisant le template adapté :
   - 🐛 [Bug report](.github/ISSUE_TEMPLATE/bug_report.md) — comportement
     anormal, avec étapes de reproduction.
   - ✨ [Demande d'évolution](.github/ISSUE_TEMPLATE/feature_request.md) —
     nouvelle capacité, avec critères d'acceptation.
2. L'agent de développement (intégré à l'infrastructure Hermes du propriétaire
   du dépôt) **traite l'issue automatiquement** :
   - création d'une branche dédiée `fix/<slug>` ou `feat/<slug>` ;
   - implémentation + tests ;
   - vérification locale (tests backend, lint, build frontend) ;
   - ouverture d'une **pull request** référençant l'issue ;
   - commentaire de suivi sur l'issue (état, choix, points d'attention).
3. La **revue humaine** se fait sur GitHub : la PR passe par la CI
   (`go test -race`, golangci-lint, builds frontend/operator, validation du
   packaging), puis est mergée sur `main` par un mainteneur.

> La CI s'exécute sur chaque push/PR (tests Go avec `-race`, golangci-lint,
> builds frontend/operator, validation du packaging). La protection de branche
> `main` avec checks requis est activable dans Settings → Branches (nécessite
> GitHub Pro pour un dépôt privé) ; sur plan Free, vérifiez manuellement les
> checks avant de merger.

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
