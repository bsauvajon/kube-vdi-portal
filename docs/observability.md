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
| Boot-à-bureau < 15 s (profils en cache) | `vdi_session_boot_latency_seconds{profile}` | histogram | `histogram_quantile(0.90, sum(rate(vdi_session_boot_latency_seconds_bucket[5m])) by (le))` |
| Compilation d'image personnalisée < 5 min | `vdi_image_build_duration_seconds{result}` | histogram | `histogram_quantile(0.90, sum(rate(vdi_image_build_duration_seconds_bucket{result="Completed"}[15m])) by (le))` |
| Durée job batch | `vdi_batch_job_duration_seconds{result}` | histogram | `histogram_quantile(0.90, sum(rate(vdi_batch_job_duration_seconds_bucket{result="Completed"}[15m])) by (le))` |
| Parité d'environnement 100 % | `vdi_env_parity_mismatch_total{reason}` | counter | `sum(rate(vdi_env_parity_mismatch_total[1h])) by (reason)` |
| Reclaim idle ≥ 30 % de la capacité | `vdi_idle_reclaimed_seconds_total{resource}` | counter | `sum(rate(vdi_idle_reclaimed_seconds_total{resource="cpu"}[1h])) / vdi_provisioned_cpu_cores` (ratio cœurs récupérés / cœurs provisionnés) |
| Arrêts automatiques | `vdi_session_auto_stop_total{reason}` | counter | `sum(rate(vdi_session_auto_stop_total[1h])) by (reason)` |
| Sessions actives | `vdi_active_sessions` | gauge | `vdi_active_sessions` |
| Jobs batch en attente | `vdi_pending_batch_jobs` | gauge | `vdi_pending_batch_jobs` |
| Builds en cours | `vdi_builds_in_progress` | gauge | `vdi_builds_in_progress` |
| Dénominateur parité (sessions + jobs démarrés) | `vdi_session_starts_total`, `vdi_batch_job_starts_total` | counter | `1 - (sum(rate(vdi_env_parity_mismatch_total[1h])) / (sum(rate(vdi_session_starts_total[1h])) + sum(rate(vdi_batch_job_starts_total[1h]))))` |
| Dénominateur capacité provisionnée | `vdi_provisioned_cpu_cores`, `vdi_provisioned_gpu_cores` | gauge | `vdi_provisioned_cpu_cores` |
| Trafic API (D5, périmètre minimal) | `vdi_http_requests_total{code,route,method}`, `vdi_http_request_duration_seconds{code,route,method}` | counter, histogram | `histogram_quantile(0.95, sum(rate(vdi_http_request_duration_seconds_bucket[5m])) by (le, route))` |

La liste faisant foi est `metrics.KPINames`
(`internal/metrics/metrics.go`), vérifiée dans les deux sens par
`TestExposedMetricNamesContract` — voir « Non-régression CI » plus bas. La
liste figée de référence (`goldenKPINames` dans `metrics_test.go`) garantit
qu'un renommage cohérent métrique + `KPINames` (qui casserait les dashboards
sans faire échouer un test unidirectionnel) casse bien la CI.

## Sémantique du boot latency (D2)

`vdi_session_boot_latency_seconds` mesure de la création de la VMI (kubevirt)
au **premier heartbeat réussi de l'agent invité**, pas seulement
`status.phase=Running` — ce dernier ne couvre pas la fin du bootstrap
cloud-init ni le démarrage de Selkies, donc sous-estimerait la latence perçue
par l'utilisateur.

Le marqueur `status.firstAgentHeartbeatTime` (extension CRD `VdiSession`,
`omitempty`) est écrit une seule fois par démarrage, dans
`recordFirstAgentHeartbeat` (`internal/api/agent_handler.go`) : la présence
du champ garde l'observation idempotente et fait survivre l'état à un
redémarrage du backend. `internal/controllers/session_controller.go` retire
ce marqueur à chaque arrêt de session, pour que le prochain démarrage soit
remesuré à froid.

L'histogramme porte un label `profile` (le `spec.profileName` de la session,
cardinalité bornée par le catalogue de profils géré par l'opérateur — jamais
un id utilisateur/session). Le KPI SPEC cible « < 15 s **profils en cache** »
(boot à chaud) : la distinction chaud/froid n'est pas mesurable côté serveur
(le backend ne sait pas si l'image du profil était déjà tirée sur le nœud),
le label `profile` permet au moins de filtrer par profil et de détecter les
profils dégradés. Un premier boot à froid est attendu plus lent qu'un boot à
chaud ; à comparer entre profils plutôt qu'en absolu.

> [!IMPORTANT]
> Déploiement : `status.firstAgentHeartbeatTime` et `status.stopReason`
> doivent exister dans le schéma CRD AVANT de déployer le backend, sinon
> l'API server les élague et le garde tombe en fail-open (latence observée à
> chaque heartbeat, 30 s/session). Toujours appliquer `deploy/crds/` d'abord
> (voir la note dans `deploy/crds/vdisessions.yaml`).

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
- L'unité est en **cœurs·secondes** : `sum(rate(vdi_idle_reclaimed_seconds_total{resource="cpu"}[1h]))`
  vaut déjà des **cœurs** (= cœurs·secondes/seconde = cœurs·heures/heure) —
  ne pas multiplier par 3600, cela surestimerait d'un facteur 3600. Le ratio
  au seuil de 30 % se lit avec le dénominateur de capacité provisionnée :
  `sum(rate(...[1h])) / vdi_provisioned_cpu_cores` (voir le tableau ci-dessus).
- `status.stopReason="inactivity"` est écrit par le sweeper au moment même
  de l'arrêt automatique (`stopSession`), accompagné d'un unique
  `vdi_session_auto_stop_total{reason="inactivity"}.Inc()`. Un arrêt manuel
  (utilisateur) ne pose jamais ce champ. Le marqueur survit à l'arrêt de la
  session (le session controller ne l'efface qu'au démarrage suivant), ce
  qui permet à l'accrual de créditer la capacité libérée pendant toute la
  fenêtre de 24 h.

## Parité d'environnement

`vdi_env_parity_mismatch_total{reason}` incrémente sur un événement concret
de divergence, jamais sur un état stable :

- `reason="session_image_pull_fallback"` : une session bascule de son image
  personnalisée vers l'image de base suite à un échec de pull persistant
  (`session_controller.go`), sur la transition `false → true` de
  `status.imagePullFallbackActive` uniquement — pas à chaque reconcile tant
  que le fallback reste actif. L'incrément n'a lieu qu'après l'écriture de
  statut réussie, pour ne pas recompler une transition dont l'écriture a
  échoué (elle serait redétectée au tick suivant).
- `reason="batch_base_image_fallback"` : un job batch demande une image
  personnalisée (`spec.customImageName` non vide) mais l'image bootable
  résolue provient d'un `VdiProfile` — le `VdiCustomImage` référencé n'a
  jamais atteint `Built`, ou a été supprimé entre-temps (`resolveBatchImage`,
  `batch_controller.go`). Il n'y a plus de repli ad-hoc sur l'image de base
  par défaut (D2) : le job attente (`errImageStillBuilding`) ou boote l'image
  du profil. Compté une seule fois, au moment de la création effective du
  `VirtualMachineInstance` sous-jacent (branche « VMI absent » de
  `reconcileBatchJobAt`), jamais sur les ticks de synchronisation de statut
  suivants.

Le **dénominateur** du ratio de parité (le « 100 % » du KPI) est exposé par
`vdi_session_starts_total` (transitions de session vers `Running`) et
`vdi_batch_job_starts_total` (VMIs batch headless créés) — voir le PromQL du
tableau. Sans ces dénominateurs, un ratio mismatch/volume n'est pas calculable
depuis `/metrics` seul.

## Mode mock (sans cluster Kubernetes)

Sans `KUBECONFIG` (mode mock, voir CLAUDE.md), les contrôleurs réels
(`Start()`) ne tournent pas ; les gauges (`vdi_active_sessions`,
`vdi_pending_batch_jobs`, `vdi_builds_in_progress`) restent à leur valeur
initiale (0) et aucune latence de boot n'est mesurée (pas d'agent invité
réel pour envoyer un heartbeat).

Les contrôleurs mock (`reconcileMockBuildJob`, `reconcileMockBatchJob`)
simulent les transitions de statut pour l'UI de démo, mais **n'observent
jamais** les histograms de durée (`vdi_image_build_duration_seconds`,
`vdi_batch_job_duration_seconds`) : ce sont des KPIs synthétiques sans
signification en simulation. En mode démo (`DEV_MODE=true` avec client
fake), c'est le sweeper **réel** (`SweepingController`) qui tourne sur le
client fake et pose `status.stopReason="inactivity"` via `stopSession` lors
d'un arrêt auto simulé (cohérence UI), sans effet sur les compteurs de
métriques. `ReconcileMockSweeperData` (`sweeper_controller.go`) est un
helper de test unitaire uniquement — il n'a aucun appelant hors tests.

## Posture d'accès à `/metrics`

- Pas d'authentification OIDC (même modèle que `/health`), pour rester
  scrapable par un Prometheus qui n'a pas de client OIDC.
- Accès restreint réseau : en production, seul le namespace `monitoring`
  (Prometheus) doit pouvoir atteindre le port du backend — voir la
  `NetworkPolicy` `allow-prometheus-scrape` dans `deploy/production/`.
  **Limite L4** : une NetworkPolicy filtre par pod/namespace/port, pas par
  chemin — la règle ouvre donc toute l'API (dont `/internal/agent/binary`,
  non authentifié) au namespace `monitoring`, pas seulement `/metrics`.
  `monitoring` est une frontière de confiance infra ; n'y placez pas de
  workload non fiable. Le nom du namespace est en dur dans le manifest :
  gardez-le synchronisé avec le déploiement Prometheus réel, et ajoutez une
  alerte « scrape absent » (`up{job="portal-backend"} == 0`) pour qu'un
  sélecteur mal configuré échoue bruyamment au lieu de laisser tomber
  silencieusement les séries KPI.
- Le middleware HTTP n'enregistre **pas** les scrapes de `/metrics`
  eux-mêmes (ils s'auto-infleraient dans `vdi_http_requests_total`), ni les
  routes hijackées/SSE (VNC, logs de build/batch) : leurs durées en heures
  satureraient les buckets de l'histogramme (DefBuckets, max 10 s).
- Aucun label à cardinalité utilisateur/session : les labels HTTP sont
  `code`/`route`/`method` où `route` est le gabarit de route Gin
  (`c.FullPath()`, jamais le chemin brut) — voir
  `internal/metrics/metrics.go` et `internal/api/metrics_test.go`.

## Limitations connues

- **Deux réplicas sans leader election** : les contrôleurs
  (session/batch/image/sweeper) tournent dans chaque réplica du backend.
  Les transitions terminales (durée de build, durée de job batch) et les
  transitions de démarrage peuvent donc être observées par les deux réplicas
  dans le même tick, produisant 2 échantillons pour un même événement. Les
  observations sont placées **après** l'écriture de statut réussie, ce qui
  élimine le re-comptage sur écriture échouée ; la déduplication complète
  nécessiterait une leader election (suivi proposé, hors périmètre Chantier
  4). Les gauges (sessions actives, capacité provisionnée) sont
  idempotentes — dernière écriture gagnante — et ne sont pas affectées.

## D4 — NFS et métriques infra (hors périmètre portail)

Le débit du stockage partagé NFS (contre-signal SPEC : « saturation NFS ne
doit pas dépasser 80 % de la capacité réseau sous pic ») n'est **pas**
instrumenté par le backend applicatif. Recommandation retenue (issue #8,
D4) : mesure via `node_exporter` + `kube-prometheus` au niveau infra (modèle
cible de production), avec une règle d'alerte au seuil de 80 % documentée
dans le runbook de déploiement (`docs/deployment/production.md`, section
« Observabilité NFS »). Le quota utilisateur reste consultable côté
applicatif via `GET /nfs-quota`.

## Journaux d'audit SNDS §7

Les événements d'accès aux données et d'actions sensibles (SNDS §7, palier 3) ne sont **pas** exposés via `/metrics` : ils sont nominatifs (`userId`, `ip`, `sessionId`) et soumis à rétention 6 mois. Voir `docs/audit.md` (socle #24) : horodatage NTP (7.4), pipeline SIEM (index `kube-vdi-audit-*` / `kube-vdi-export-*`), ILM 180 j et posture d'intégrité. En bref : le backend émet deux flux JSON Lines (`type: audit` et `type: export`) sur `stdout` par défaut, collectés par Fluent Bit/Vector vers le SIEM/ELK — `/metrics` reste anonyme par design.

## Latence visuelle Selkies (hors instrumentation automatique)

Le signal SPEC « latence visuelle : réponse clavier/souris Selkies ≥
4.0/5.0 » est un score perceptuel, non mesurable côté serveur (le backend
ne voit jamais les événements clavier/souris du client, qui transitent en
WebSocket Selkies opaque via le proxy). Il reste un signal **qualitatif**,
recueilli hors métriques Prometheus (retours utilisateurs / pilote), et
n'a pas de contrepartie dans `/metrics`.

## Non-régression CI

`.github/workflows/ci.yml` exécute
`go test -run TestExposedMetricNamesContract -count=1 ./internal/metrics/...`
sur chaque PR (avec `if: always()`, donc même si le run principal échoue).
Ce test vérifie la surface des métriques **dans les deux sens** :
`metrics.KPINames` doit être exactement la liste figée `goldenKPINames`
(codée dans `metrics_test.go`), et toute métrique Gatherée doit soit être
dans `KPINames`, soit être une métrique runtime/process standard
(`go_*`/`process_*`). Un renommage cohérent métrique + `KPINames` — qui
casserait les dashboards sans qu'un test unidirectionnel le détecte —
échoue donc bien la CI.
