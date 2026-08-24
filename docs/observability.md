# Observabilité — KPIs SPEC (Chantier 4)

Ce document couvre l'instrumentation Prometheus du backend : ce qui est
mesuré, comment le lire, et ce qui reste délibérément hors périmètre du
portail. Contexte complet : issue #8 (« Chantier 4 — Observabilité des
signaux de succès (KPIs SPEC) ») et `docs/specs/specs.md` (« Signaux de
succès »).

## Endpoint

`GET /metrics` sur le backend, format texte Prometheus standard
(`prometheus/client_golang`). Décision D1 : non authentifié OIDC — au même
titre que `/health` — mais l'accès doit être restreint réseau (voir
« Posture d'accès » ci-dessous), jamais exposé publiquement.

## Table KPI SPEC → métrique

| KPI / contre-signal SPEC | Métrique Prometheus | Type | Exemple PromQL |
|---|---|---|---|
| Boot-à-bureau < 15 s (profils en cache) | `vdi_session_boot_latency_seconds` | histogram | `histogram_quantile(0.90, sum(rate(vdi_session_boot_latency_seconds_bucket[5m])) by (le))` |
| Compilation d'image personnalisée < 5 min | `vdi_image_build_duration_seconds{result}` | histogram | `histogram_quantile(0.90, sum(rate(vdi_image_build_duration_seconds_bucket{result="Completed"}[15m])) by (le))` |
| Durée job batch | `vdi_batch_job_duration_seconds{result}` | histogram | `histogram_quantile(0.90, sum(rate(vdi_batch_job_duration_seconds_bucket{result="Completed"}[15m])) by (le))` |
| Parité d'environnement 100 % | `vdi_env_parity_mismatch_total{reason}` | counter | `sum(rate(vdi_env_parity_mismatch_total[1h])) by (reason)` |
| Reclaim idle ≥ 30 % de la capacité | `vdi_idle_reclaimed_seconds_total{resource}` | counter | `sum(rate(vdi_idle_reclaimed_seconds_total{resource="cpu"}[1h])) * 3600` (cœurs·heures récupérés / h) |
| Arrêts automatiques | `vdi_session_auto_stop_total{reason}` | counter | `sum(rate(vdi_session_auto_stop_total[1h])) by (reason)` |
| Sessions actives | `vdi_active_sessions` | gauge | `vdi_active_sessions` |
| Jobs batch en attente | `vdi_pending_batch_jobs` | gauge | `vdi_pending_batch_jobs` |
| Builds en cours | `vdi_builds_in_progress` | gauge | `vdi_builds_in_progress` |
| Trafic API (D5, périmètre minimal) | `vdi_http_requests_total{code,route,method}`, `vdi_http_request_duration_seconds{code,route,method}` | counter, histogram | `histogram_quantile(0.95, sum(rate(vdi_http_request_duration_seconds_bucket[5m])) by (le, route))` |

La liste faisant foi est `metrics.KPINames`
(`internal/metrics/metrics.go`), vérifiée par
`TestExposedMetricNamesContract` — voir « Non-régression CI » plus bas.

## Sémantique du boot latency (D2)

`vdi_session_boot_latency_seconds` mesure de la création de la VMI (kubevirt)
au **premier heartbeat réussi de l'agent invité**, pas seulement
`status.phase=Running` — ce dernier ne couvre pas la fin du bootstrap
cloud-init ni le démarrage de KasmVNC, donc sous-estimerait la latence perçue
par l'utilisateur.

Le marqueur `status.firstAgentHeartbeatTime` (extension CRD `VdiSession`,
`omitempty`) est écrit une seule fois par démarrage, dans
`recordFirstAgentHeartbeat` (`internal/api/agent_handler.go`) : la présence
du champ garde l'observation idempotente et fait survivre l'état à un
redémarrage du backend. `internal/controllers/session_controller.go` retire
ce marqueur (ainsi que `status.stopReason`) à chaque arrêt de session, pour
que le prochain démarrage soit remesuré à froid.

## Sémantique du reclaim idle (D3)

Instrumenté à un seul point — `internal/controllers/sweeper_controller.go`
— pour exclure tout double-comptage (décision D3 de l'issue #8) :

- **Fenêtre d'accrual** : à chaque tick (60 s), le sweeper accumule dans
  `vdi_idle_reclaimed_seconds_total{resource}` le produit
  `delta_secondes × cœurs` (cpu) et `delta_secondes × cœurs_gpu` (gpu, si
  `spec.resources.gpu` est un entier positif), pour chaque session dont
  `status.stopReason == "inactivity"` et dont `status.lastActiveTime` est à
  moins de **24 h** — au-delà, la capacité libérée n'est plus considérée
  comme « fraîchement reclaimée » et l'accrual s'arrête.
- `delta_secondes` est le temps écoulé depuis le tick précédent
  (`lastReclaimSample`), plafonné à 5 ticks (5 min) pour qu'un sweeper resté
  bloqué (redémarrage backend, etc.) ne surcrédite pas la capacité au
  redémarrage. Le tout premier tick n'accrue rien (pas d'échantillon
  précédent pour calculer un delta).
- L'unité est en **cœurs·secondes** (`rate(...) * 3600` donne des
  cœurs·heures récupérés par heure — comparable à la capacité totale
  provisionnée pour juger le seuil de 30 %).
- `status.stopReason="inactivity"` est écrit par le sweeper au moment même
  de l'arrêt automatique (`stopSession`), accompagné d'un unique
  `vdi_session_auto_stop_total{reason="inactivity"}.Inc()`. Un arrêt manuel
  (utilisateur) ne pose jamais ce champ.

## Parité d'environnement

`vdi_env_parity_mismatch_total{reason}` incrémente sur un événement concret
de divergence, jamais sur un état stable :

- `reason="session_image_pull_fallback"` : une session bascule de son image
  personnalisée vers l'image de base suite à un échec de pull persistant
  (`session_controller.go`), sur la transition `false → true` de
  `status.imagePullFallbackActive` uniquement — pas à chaque reconcile tant
  que le fallback reste actif.
- `reason="batch_base_image_fallback"` : un job batch demande une image
  personnalisée (`spec.customImageName` non vide) mais démarre sur l'image
  de base par défaut faute de `builtImage` résolu — compté une seule fois,
  au moment de la création du `batch/v1 Job` sous-jacent, jamais sur les
  ticks de synchronisation de statut suivants.

## Mode mock (sans cluster Kubernetes)

Sans `KUBECONFIG` (mode mock, voir CLAUDE.md), les contrôleurs réels
(`Start()`) ne tournent pas ; les gauges (`vdi_active_sessions`,
`vdi_pending_batch_jobs`, `vdi_builds_in_progress`) restent à leur valeur
initiale (0) et aucune latence de boot n'est mesurée (pas d'agent invité
réel pour envoyer un heartbeat).

Les contrôleurs mock (`reconcileMockBuildJob`, `reconcileMockBatchJob`,
`ReconcileMockSweeperData`) simulent les transitions de statut pour l'UI de
démo, mais **n'observent jamais** les histograms de durée
(`vdi_image_build_duration_seconds`, `vdi_batch_job_duration_seconds`) : ce
sont des KPIs synthétiques sans signification en simulation. `Reconcile
MockSweeperData` pose bien `status.stopReason="inactivity"` sur un arrêt
auto simulé (cohérence UI), sans appeler les compteurs de métriques.

## Posture d'accès à `/metrics`

- Pas d'authentification OIDC (même modèle que `/health`), pour rester
  scrapable par un Prometheus qui n'a pas de client OIDC.
- Accès restreint réseau : en production, seul le namespace `monitoring`
  (Prometheus) doit pouvoir atteindre le port du backend — voir la
  `NetworkPolicy` `allow-prometheus-scrape` dans `deploy/production/`.
- Aucun label à cardinalité utilisateur/session : les labels HTTP sont
  `code`/`route`/`method` où `route` est le gabarit de route Gin
  (`c.FullPath()`, jamais le chemin brut) — voir
  `internal/metrics/metrics.go` et `internal/api/metrics_test.go`.

## D4 — NFS et métriques infra (hors périmètre portail)

Le débit du stockage partagé NFS (contre-signal SPEC : « saturation NFS ne
doit pas dépasser 80 % de la capacité réseau sous pic ») n'est **pas**
instrumenté par le backend applicatif. Recommandation retenue (issue #8,
D4) : mesure via `node_exporter` + `kube-prometheus` au niveau infra (modèle
cible de production), avec une règle d'alerte au seuil de 80 % documentée
dans le runbook de déploiement (`docs/deployment/production.md`). Le quota
utilisateur reste consultable côté applicatif via `GET /nfs-quota`.

## Latence visuelle KasmVNC (hors instrumentation automatique)

Le signal SPEC « latence visuelle : réponse clavier/souris KasmVNC ≥
4.0/5.0 » est un score perceptuel, non mesurable côté serveur (le backend
ne voit jamais les événements clavier/souris du client, qui transitent en
WebSocket VNC opaque via le proxy). Il reste un signal **qualitatif**,
recueilli hors métriques Prometheus (retours utilisateurs / pilote), et
n'a pas de contrepartie dans `/metrics`.

## Non-régression CI

`.github/workflows/ci.yml` exécute
`go test -run TestExposedMetricNamesContract -count=1 ./internal/metrics/...`
sur chaque PR : ce test échoue si une métrique de `metrics.KPINames` cesse
d'être exposée par le `Registry` (renommage, oubli d'enregistrement, etc.),
avant qu'un dashboard Grafana ou une règle d'alerte ne casse silencieusement
en aval.
