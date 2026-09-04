# Documentation Kube-VDI

Bienvenue dans la documentation technique de **Kube-VDI**, le portail de
provisionnement à la volée d'environnements de travail virtuels (VDI) isolés
dans un cluster Kubernetes, adossé à KubeVirt.

## Structure

| Section | Contenu |
|---|---|
| [Architecture](architecture/architecture.md) | Vue d'ensemble du système, composants, flux et invariants d'architecture (ADR) |
| [Spécifications](specs/specs.md) | Capacités (CAP), contraintes et non-objectifs du produit |
| [Stack technique](stack/stack.md) | Technologies et versions utilisées par chaque composant |
| [Déploiement](deployment/production.md) | Runbook de déploiement en production (Kubernetes + Kustomize) |
| [Déploiement local](deployment/local.md) | Mise en place d'un environnement de développement local (k3d / k3s) |
| [Utilisation](usage/usage.md) | Guide d'utilisation du portail (sessions, jobs, images) |
| [Observabilité](observability.md) | Métriques Prometheus `/metrics`, KPIs SPEC, scraping et alerting |
| [Audit SNDS §7](audit.md) | Journal d'audit/export, horodatage NTP, pipeline SIEM, rétention 6 mois, intégrité |

## Références rapides

- **API Kubernetes :** groupe `vdi.corp.internal/v1alpha1`, CRD dans `deploy/crds/`
- **Type-sync :** `make generate-types` (structs Go → `shared.ts` frontend)
- **CI :** `.github/workflows/ci.yml` (tests backend, builds frontend/operator, validation packaging)
