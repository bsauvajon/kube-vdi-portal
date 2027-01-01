# Audit SNDS §7 — Journal d'événements et socle de conformité

> **Epic #20 — Traçabilité des sessions**. Ce document est le socle transverse SNDS §7 (issue #24) : référence de temps commune (7.4), pipeline SIEM, rétention 6 mois (7.2) et posture d'intégrité. Il couvre aussi le périmètre du journal d'audit (phase 1, issue #21) et du journal d'export dédié (issue #22) pour que la configuration SIEM soit cohérente de bout en bout.

## Contexte

Le référentiel SNDS (arrêté du 6 mai 2024) exige, section 7 « Traçabilité », une traçabilité imputable, horodatée et conservée 6 mois des accès aux données et des actions sensibles :

- **7.4 Horodatage** : référence de temps commune et cohérente (NTP).
- **7.2 Journaux de traces** : dispositif de journalisation des événements de sécurité, conservation **6 mois**.
- **7.5 Incidents / 8 Contrôle** : caractère probant des journaux (intégrité, imputabilité palier 3).

Kube-VDI n'avait aucun journal d'audit nominatif avant ce chantier ; les métriques Prometheus (`docs/observability.md`)
sont anonymisées par design et ne couvrent pas cette exigence.

Le backend émet désormais deux flux **audit** et **export** structurés (JSON Lines) : `audit` (accès et actions sensibles, catégories A/B/C/D) et `export` (sorties de données avec volumétrie/hash).

Collecte existante : logs K8s sur `stdout` des conteneurs, SIEM/ELK cible déjà en place. Ce socle documente comment ces flux s'y branchent.

## Périmètre — matrice routes → catégories

> La liste faisant foi côté code est `auditRouteCategory` dans
> `portal-backend/internal/api/audit_middleware.go` — toute évolution du
> périmètre doit modifier cette table et ce document conjointement, puis
> être validée RSSI/DPO via l'AARR.

| Cat. | Signification | Routes (template `c.FullPath()`) | Méthode |
|------|---------------|----------------------------------|---------|
| **A — Accès données** | Consultation ou sortie de données SNDS | `/api/v1/vdi-sessions/:id/vnc` , `/api/v1/vdi-sessions/:id/vnc/*any` | GET |
| | | `/api/v1/transfers/:id/download` | GET |
| | | `/api/v1/transfers/:id/download-token` | POST |
| | | `/api/v1/custom-images/:id/logs` | GET |
| | | `/api/v1/batch-jobs/:id/logs` | GET |
| | | `/api/v1/batch-jobs` | POST |
| **B — Actions ressources** | Création/suppression/contrôle des ressources | `/api/v1/vdi-sessions` | POST |
| | | `/api/v1/vdi-sessions/:id` | DELETE |
| | | `/api/v1/vdi-sessions/:id/start` , `.../stop` , `.../restart` , `.../tier` | POST |
| | | `/api/v1/custom-images` | POST |
| | | `/api/v1/custom-images/:id` | DELETE |
| | | `/api/v1/user-secrets` | POST |
| | | `/api/v1/user-secrets/:name` | DELETE |
| | | `/api/v1/batch-jobs/:id` | DELETE |
| | | `/api/v1/files/upload` | POST |
| **C — Credentials/tokens** | Émission/consultation/révocation de jetons | `/api/v1/vdi-sessions/:id/vnc-token` | POST |
| | | `/api/v1/vdi-sessions/:id/git-token` | POST, GET, DELETE |
| | | `/api/v1/vdi-sessions/:id/port-token` | POST |
| | | `/api/v1/custom-images/:id/log-token` | POST |
| | | `/api/v1/batch-jobs/:id/log-token` | POST |
| **D — Opérateur / exports** | Décisions admin palier 3 | `/api/v1/operator/transfer-cases/:namespace/:name/approve` , `.../reject` | POST |
| | | `/api/v1/operator/size-profiles` | POST |
| | | `/api/v1/operator/size-profiles/:name` | PUT, DELETE |
| | | `/api/v1/operator/gpo` | PUT |

**Hors périmètre (aucun événement émis)** : lectures de config — `GET /health`,
`GET /metrics`, `GET /whoami` (et `GET /operator/whoami` — exclu explicitement
malgré OIDC), `GET /vdi-profiles`, `GET /size-profiles`, `GET /approved-snippets`,
`GET /custom-images` (list), `GET /batch-jobs` (list), `GET /vdi-sessions` (list),
`GET /vdi-sessions/:id/status`, `GET /nfs-quota`, `GET /user-secrets` (list),
`GET /schedule-info`, `GET /port-proxy/config`, `GET /files`, `GET /transfer-cases`,
`GET /operator/transfer-cases`, `GET /operator/size-profiles`,
`GET /operator/gpo`, `GET /operator/gpo/sync-state`, heartbeats et routes
internes (`/internal/*`). Les routes non trouvées (`FullPath() == ""`) et les
`OPTIONS` préflight ne produisent pas non plus d'événement.

> La liste faisant foi côté code est `auditRouteCategory` dans
> `portal-backend/internal/api/audit_middleware.go` — toute évolution du
> périmètre doit modifier cette table et ce document conjointement, puis
> être validée RSSI/DPO via l'AARR.

### Enregistrements de session (chantier 3) — événements dédiés

Les opérations sur les enregistrements de session émettent des événements
`type: "audit"` hors table de routes (le handler porte l'identité et la clé
d'objet, jamais de contenu vidéo) :

| Action | Cat. | Émis par | `userId` | `resource` | `detail` |
|--------|------|----------|----------|------------|----------|
| `recording.upload` | A | `POST /api/v1/internal/agent/recordings` (succès 201, ou 200 sur ré-upload idempotent) | `userId` résolu serveur depuis la session | `recordings/<ns>/<session>/<fichier>.mp4` | `filename=… size=… sha256=… [durationSeconds=…]` |
| `recording.view` | A | `GET /api/v1/operator/recordings/*id/url?action=view` (émission d'URL signée 300 s) | identité opérateur (`sub`) | clé d'objet | — |
| `recording.download` | A | `GET /api/v1/operator/recordings/*id/url?action=download` (émission d'URL) | identité opérateur (`sub`) | clé d'objet | — |
| `recording.purge` | D | purge de rétention backend (toutes les 24 h + démarrage) | `system` | clé d'objet supprimée | `ageDays=<n>` |

- Aucun événement `recording.*` ne contient de contenu vidéo, de jeton
  (`token=` de l'URL signée) ni de header d'autorisation : uniquement des
  métadonnées (`filename`, `size`, `sha256`, `durationSeconds`, `ageDays`).
- Le flux de contenu `GET /api/v1/operator-recordings/content?token=…` n'émet
  pas d'événement supplémentaire : l'autorisation est le jeton HMAC émis (et
  audité) par `recording.view`/`recording.download`, valable 300 s.
- Le listing `GET /api/v1/operator/recordings` est une lecture de métadonnées
  hors périmètre (même traitement que les autres listes opérateur). En cas de
  succès il n'émet pas d'événement de route, mais ses **échecs
  d'autorisation** (401/403) sont audités via `auditAuthorizationFailureRoutes`
  (`internal/api/audit_middleware.go`), conformément à la spec §7 — de même
  que ceux de `GET /api/v1/operator/recordings/*id/url`.

## Schéma d'événement

Chaque ligne du journal est un objet JSON (JSON Lines, une ligne = un événement)
:

```json
{
  "timestamp": "2026-09-03T08:12:33.123456789Z",
  "userId": "alice",
  "sessionId": "sess-abc-123",
  "action": "POST /api/v1/vdi-sessions/:id/start",
  "resource": "sess-abc-123",
  "result": "200",
  "ip": "10.0.1.23",
  "category": "B",
  "type": "audit"
}
```

| Champ | Source | Notes |
|-------|--------|-------|
| `timestamp` | `time.Now().UTC().Format(time.RFC3339Nano)` | UTC, nano-précision. L'horloge dépend du NTP des nœuds K8s (cf. § Horodatage). |
| `userId` | `c.GetString("userId")` (OIDC `sub`), ou `"anonymous"` | Toujours renseigné. Sur routes publiques sensibles (`GET /transfers/:id/download`) aucun contexte OIDC n'existe — valeur `anonymous`. |
| `sessionId` | `c.Param("id")` si présent et non-opérateur | Vide pour les routes opérateur `operator/transfer-cases` (clé composite). |
| `action` | `METHOD + " " + c.FullPath()` | **Template** de route Gin, jamais le path brut — évite fuite d'IDs et cardinalité infinie (même règle que `metricsMiddleware`). |
| `resource` | `c.Param("id")` / `:name` / `:namespace/:name` | Identifiant de la ressource cible, jamais query/body. |
| `result` | `c.Writer.Status()` | Code HTTP en string (`"200"`, `"404"`, `"500"`). Pour les routes streaming/hijackées (VNC, logs SSE, download), un **second événement d'ouverture** (`"started"`, émis avant traitement) précède l'événement de fermeture — voir §Sécurité. Pour un upgrade WebSocket, la fermeture porte le status Gin par défaut (`200`), pas `101`. |
| `ip` | `c.ClientIP()` | IP du pair (`RemoteAddr`) par défaut ; `X-Forwarded-For` / `X-Real-IP` uniquement si le proxy est déclaré via `TRUSTED_PROXIES` (voir §Sécurité). |
| `category` | Table `auditRouteCategory` | `A`|`B`|`C`|`D`. |
| `type` | Constante | Toujours `"audit"` (distingué du `type: "export"`). |

**Garanties** : aucun header `Authorization` / `Cookie`, aucun query `?token=`,
aucun body (secrets, contenu de fichiers) n'est journalisé. Le flux contient
uniquement des métadonnées d'accès. Le jeton HMAC des URL d'enregistrement
(`/api/v1/operator-recordings/content?token=…`) est retiré de la requête par
un middleware de rédaction monté avant `gin.Logger`, et n'apparaît donc pas
dans le log d'accès du backend (le handler le lit depuis le contexte).

Exemple route opérateur :

```json
{"timestamp":"2026-09-03T09:00:00.000000000Z","userId":"admin@example.com","action":"POST /api/v1/operator/transfer-cases/:namespace/:name/approve","resource":"vdi-abc/case-42","result":"200","ip":"192.168.1.10","category":"D","type":"audit"}
```

Exemple route publique (anonyme) :

```json
{"timestamp":"2026-09-03T09:01:00.000000000Z","userId":"anonymous","sessionId":"case-42","action":"GET /api/v1/transfers/:id/download","resource":"case-42","result":"200","ip":"203.0.113.5","category":"A","type":"audit"}
```

## Variables d'environnement

| Variable | Défaut | Description |
|----------|--------|-------------|
| `AUDIT_LOG_PATH` | *(stdout)* | Chemin fichier append-only pour le journal. Si vide, JSON Lines sur `stdout` (collecte K8s / SIEM). Fichier ouvert en `O_APPEND\|O_CREATE\|O_WRONLY 0640`. |
| `AUDIT_BUFFER_SIZE` | `1024` | Taille du canal bufferisé. Un buffer plein déclenche un drop non-bloquant (log `audit: dropped event …`). |
| `TRUSTED_PROXIES` | *(aucun — aucun proxy de confiance)* | IPs/CIDRs de l'ingress/LB frontal, séparés par virgules (ex. `10.0.0.4,10.0.0.5` ou `10.0.0.0/8`). Seuls ces pairs autorisent `X-Forwarded-For`/`X-Real-IP` pour le champ `ip`. **À renseigner en production derrière un LB**, sinon `ip` = adresse du LB. Valeur invalide → repli « aucun proxy » (fail-safe). |
| `AUDIT_EXPORT_PATH` | *(stdout)* | **Journal d'export SNDS §7** — même sémantique que `AUDIT_LOG_PATH` mais pour les sorties de données (`type: "export"`). Alias accepté : `AUDIT_EXPORT_TARGET` (wording issue #22). Chemin `stdout` explicite = `os.Stdout`. Flux distingué (SIEM/index séparé). |
| `AUDIT_EXPORT_BUFFER_SIZE` | `1024` | Taille du canal export (fallback `AUDIT_BUFFER_SIZE` si vide). |

Exemples :

```bash
# Par défaut — stdout (12-factor, Fluent Bit / Vector → SIEM)
AUDIT_LOG_PATH="" ./bin/server

# Fichier local (on-prem / debug)
AUDIT_LOG_PATH=/var/log/kube-vdi/audit.jsonl AUDIT_BUFFER_SIZE=2048 ./bin/server
```

En Kubernetes, monter `AUDIT_LOG_PATH` sur un volume `emptyDir` ou `hostPath`
et configurer la collecte (Fluent Bit sidecar ou DaemonSet) avec un parser
JSON Lines et un label dédié `stream: audit`.

## Horodatage et référence de temps — SNDS 7.4

### Source de temps

- Le champ `timestamp` est produit par l'horloge système du **pod backend** en UTC (`time.Now().UTC()`). Le pod hérite de l'horloge du **nœud K8s** : l'image `gcr.io/distroless/static-debian12:nonroot` n'embarque **aucun** démon NTP.
- La cohérence inter-nœuds dépend donc du **NTP au niveau OS des nœuds**.

### Configuration recommandée (nœuds Debian 12)

Deux options selon l'infra, **une seule source par cluster** :

**Option A — `systemd-timesyncd`** (défaut cloud-init Debian 12) :

```ini
# /etc/systemd/timesyncd.conf
[Time]
NTP=ntp.infra.corp.internal
FallbackNTP=time.google.com
```

```bash
systemctl enable --now systemd-timesyncd
timedatectl status          # doit afficher "System clock synchronized: yes" et "NTP service: active"
timedatectl timesync-status # offset, serveur, poll
```

**Option B — `chrony`** (si infra chrony déjà en place) :

```ini
# /etc/chrony/chrony.conf
pool ntp.infra.corp.internal iburst
makestep 1.0 3
```

```bash
chronyc sources -v   # sources NTP, état ^*
chronyc tracking     # offset système, stratum, leap status
chronyc sourcestats -v
```

**Exigence** : tous les nœuds du cluster pointent la **même source NTP infra** (`ntp.infra.corp.internal` — à substituer par la source réelle). Un écart NTP entre nœuds se traduit par un décalage des `timestamp` selon le nœud d'exécution (2 réplicas backend possibles).

### Vérification et preuve

```bash
# Sur chaque nœud (ou via DaemonSet debug)
timedatectl status
chronyc tracking 2>/dev/null || timedatectl timesync-status
# Attendu : offset < 100 ms, même source, "synchronized: yes"
```

- Archiver les captures `timedatectl` / `chronyc` de chaque nœud dans le dossier d'exploitation.
- Alerte recommandée : `node_timex_sync_status != 1` ou `abs(node_timex_offset_seconds) > 0.1` via `node_exporter` (`kube-prometheus`).
- Cluster managé (EKS/GKE/AKS) : NTP géré par le provider (ex. AWS `169.254.169.254`) — documenter la référence provider au lieu de la config OS.

### Format et tri

`RFC3339Nano` (`2006-01-02T15:04:05.999999999Z`) — triable lexicographiquement, parsable par tout SIEM. La nano-précision préserve l'ordre même sous pic.

## Pipeline SIEM — collecte et index (SNDS 7.2)

### Architecture

```
Pod backend (stdout JSON Lines audit+export)
        │
        │  stdout conteneur (JSON Lines, label stream)
        ▼
DaemonSet Fluent Bit (ou Vector/Promtail selon stack existante)
  parser JSON + filter kubernetes + RewriteTag par $type
        │
        ▼
SIEM / ELK cible
  index kube-vdi-audit-YYYY.MM.DD   (type audit)
  index kube-vdi-export-YYYY.MM.DD  (type export)
  index kube-vdi-app-YYYY.MM.DD     (lignes backend non-audit, repli)
  ILM 180j, WORM, RBAC auditeurs
```

- **Mode recommandé** : `AUDIT_LOG_PATH=""` et `AUDIT_EXPORT_PATH=""` → `stdout` (12-factor). Aucun volume K8s, collecte K8s standard (`kubectl logs` = JSON Lines). Le mode fichier reste supporté pour debug on-prem.
- **Stack de collecte** : réutiliser la stack existante du cluster (Fluent Bit DaemonSet le plus courant en ELK K8s ; alternative Vector avec `kubernetes_logs` source + `remap` ; Promtail/Loki possible avec `pipeline_stages` JSON). À identifier via `kubectl -n kube-system get ds` / `kubectl -n logging get pods` — le manifest fourni (`deploy/production/fluentbit-config.yaml`) est un exemple Fluent Bit prêt à adapter : changer `Host`/`Port`/`Index` selon l'ELK réel.
- Les flux sont **distingués** dès la collecte par la règle `RewriteTag` sur le champ `type` :

  - `type: audit`  → tag `es.audit`  → index `kube-vdi-audit-*`
  - `type: export` → tag `es.export` → index `kube-vdi-export-*`
  - toute autre ligne backend (logs Go/Gin, panics) → tag d'origine → index de repli `kube-vdi-app-*` (filet §7.5/incident, sinon perdues en silence)

### Configuration Fluent Bit (exemple)

Voir `deploy/production/fluentbit-config.yaml` : ConfigMap avec `fluent-bit.conf` + `parsers.conf` (parser `audit_json`, `Time_Key timestamp` en `%N` nanos, `RewriteTag` par `$type`, sorties `es` vers `elasticsearch.logging.svc.cluster.local:9200` avec `Logstash_Prefix kube-vdi-audit` / `kube-vdi-export` / `kube-vdi-app`). Adapter `Host` à l'ELK réel. La Kustomization l'inclut en `resources:`.

Vector (alternative) : source `kubernetes_logs`, transform `remap` avec `if .type == "export"`, sinks `elasticsearch` distincts.

### Runbook — vérifier le pipeline < 1 min

```bash
# 1. Émettre un événement d'audit (mock-token en VDI_LOCAL_MODE, ou vrai OIDC)
VDI_LOCAL_MODE=true go run ./cmd/server &
curl -s -H "Authorization: Bearer mock-token-alice" -X POST localhost:8080/api/v1/vdi-sessions \
  -H "Content-Type: application/json" -d '{"name":"sess-test","profileName":"demo"}' -i

# → une ligne JSON apparaît sur stdout du backend (type audit, category B)

# 2. Vérifier l'absence hors périmètre
curl -s -H "Authorization: Bearer mock-token-alice" localhost:8080/api/v1/whoami
curl -s localhost:8080/api/v1/health
# → aucune ligne audit

# 3. Vérifier le SIEM (Kibana Discover)
# Index kube-vdi-audit-* → l'événement apparaît en < 60 s (champ timestamp vs @timestamp ingestion)
# Index kube-vdi-export-* → après un GET /transfers/:id/download, ligne type export avec volume/hash
```

Dépannage pipeline :

| Symptôme | Cause probable | Action |
|----------|----------------|--------|
| Rien dans Kibana | Stack collecte non identifiée / NetworkPolicy bloque ELK | Vérifier `fluentbit` DaemonSet + `ciliumnetworkpolicy.yaml` egress vers SIEM |
| `@timestamp` ≠ `timestamp` | Parse `Time_Format` en échec | Valider `%N` avec un enregistrement réel (cf. commentaire `parsers.conf`) |

## Rétention 6 mois et conformité RGPD — SNDS 7.2

- **Exigence SNDS** : conservation **6 mois (180 jours)** stricts — ni plus (minimisation RGPD), ni moins (traçabilité).
- Le journal **local** (`stdout` ou `AUDIT_LOG_PATH`) n'est **pas** la conservation de référence : il est éphémère (rotation du runtime conteneur, `emptyDir` vidé au redémarrage pod). La rétention de référence est **côté SIEM**.
- **Côté SIEM/ELK** : Index Lifecycle Management (ILM) Elasticsearch :

  ```json
  PUT _ilm/policy/kube-vdi-audit
  {
    "policy": {
      "phases": {
        "hot": { "actions": {} },
        "delete": { "min_age": "180d", "actions": { "delete": {} } }
      }
    }
  }
  PUT _ilm/policy/kube-vdi-export
  { "policy": { "phases": { "hot": { "actions": {} }, "delete": { "min_age": "180d", "actions": { "delete": {} } } } } }
  ```

  Appliquer aux index templates `kube-vdi-audit-*` et `kube-vdi-export-*`. Équivalent OpenSearch : Index State Management (ISM) avec `min_index_age: 180d`.

- **Côté local** : si `AUDIT_*_PATH` fichier, rotation `logrotate` ou rétention volume **7 jours max** puis suppression après acquittement SIEM — jamais 6 mois en local.
- **Preuve** : captures `GET _ilm/policy/kube-vdi-audit,GET _ilm/policy/kube-vdi-export` + `GET _cat/indices/kube-vdi-*?v` + screenshot Kibana → Stack Management → Index Lifecycle Policies (policy `180d` visible). Archiver dans le dossier d'exploitation.
- **Registre RGPD** : le traitement « journaux nominatifs d'audit/export » doit être inscrit au registre (voir § Registre).
- La rotation locale du fichier `AUDIT_LOG_PATH` est laissée à la plateforme (`logrotate`, retention du volume) — le backend ne ré-ouvre pas le fichier sur `SIGHUP` (phase 1).

## Intégrité / caractère probant — posture D1

### Décision

**Recommandation validée** : déléguer le caractère probant à l'export **hors périmètre de l'attaquant** (SIEM), **si** l'exploitant SIEM atteste par écrit rétention + horodatage + contrôle d'accès + append-only. Sinon, compléter par un chaînage local (hash chaîné).

*Alternative rejetée* : fichier local seul rotatif — insuffisant (attaquant compromettant le pod peut l'effacer).

### Option 1 — Délégation SIEM (recommandée si attestation obtenue)

Le SIEM garantit :

1. Stockage **append-only / WORM** (pas de `DELETE` hors ILM).
2. Horodatage d'ingestion indépendant (horloge SIEM synchronisée NTP, distincte du backend).
3. Contrôle d'accès **RBAC** restreint aux seuls auditeurs/RSSI, journalisé.
4. Rétention **180 j** automatique.
5. Intégrité (pas de modification manuelle).

L'attaquant compromettant le pod backend ne peut altérer le SIEM. C'est la posture par défaut documentée ici.

**Template d'attestation à faire signer par l'exploitant SIEM :**

> L'exploitant du SIEM/ELK [nom infra] atteste que :
> 1. Les index `kube-vdi-audit-*` et `kube-vdi-export-*` sont en stockage append-only (WORM ou équivalent, pas de DELETE hors ILM).
> 2. L'horodatage d'ingestion est produit par l'horloge SIEM synchronisée NTP [source], indépendante de l'horloge applicative.
> 3. Le contrôle d'accès restreint la lecture/écriture aux seuls rôles [auditeurs/RSSI], journalisé.
> 4. La rétention est configurée à 180 jours (ILM `delete.min_age: 180d`), ni plus ni moins, avec suppression automatique.
> 5. L'intégrité est garantie (pas de modification/suppression manuelle hors ILM).
> Date, signature, cachet.

Archiver l'attestation signée dans le dossier d'exploitation. Sans elle, basculer sur l'option 2.

### Option 2 — Chaînage local complémentaire (si SIEM non attesté)

Hash chaîné : chaque ligne `H_n = SHA256(H_{n-1} || canonical_json_n)` avec champ additionnel `chainHash`/`prevHash` hex. Vérification offline par replay du fichier : recalcul de la chaîne, détection d'altération/suppression. Implémentation possible dans `portal-backend/internal/api/audit_chain.go` (wrapper autour de `AuditWriter`/`ExportWriter`, `sync.Mutex` sur `prev`). Ne pas implémenter si l'attestation SIEM est obtenue — documenter le choix et le fallback.

## Sécurité

- **Aucune donnée sensible** dans les événements (cf. critères issue #21) :
  pas de `Authorization`, `Cookie`, `X-User-Id` brut, body ou query. Vérifié
  par test `TestAuditMiddleware_NoSensitiveDataLeak`.
- **Imputabilité de l'IP (`ip`)** : par défaut Gin fait confiance à
  `X-Forwarded-For` (mode « trust all »), ce qui permet à un client joignant
  le backend hors LB de forger son IP. Le routeur appelle donc
  `configureTrustedProxies` : sans `TRUSTED_PROXIES`, **aucun proxy n'est
  approuvé** et `ip` = pair TCP (`RemoteAddr`, non forgeable) ; derrière un
  ingress/LB, déclarer ses IPs/CIDRs via `TRUSTED_PROXIES` pour journaliser la
  vraie IP cliente. Vérifié par
  `TestAuditMiddleware_ClientIPSpoofSafeByDefault` et
  `TestAuditMiddleware_TrustedProxiesHonoredWhenConfigured`.
- **Routes hijackées/streaming (VNC WebSocket, logs SSE, download)** :
  l'événement post-traitement n'est émis qu'à la **fermeture** de la connexion
  — une session longue ou un pod tué en cours de session ne laisserait aucune
  trace. Le middleware émet donc aussi un événement d'**ouverture**
  (`result: "started"`) avant traitement pour ces routes
  (`auditOpenEmitRoutes`). La paire ouverture/fermeture partage
  `action`/`sessionId`/`resource`/`ip` (corrélation SIEM : `"started"` →
  `"<status>"`). Limites assumées : l'ouverture précède le middleware OIDC,
  donc `userId` peut y valoir `"anonymous"` (la fermeture porte le `userId`
  résolu) ; pour un upgrade WebSocket la fermeture porte le status Gin par
  défaut (`200`), pas `101`.
- Utilisation systématique de `c.FullPath()` (template) — jamais `c.Request.URL.Path`.
  Les IDs apparaissent uniquement dans `resource`/`sessionId`, pas dans `action`.
- `json.Marshal` échappe automatiquement les CRLF/injectés dans `userId`/`resource`
  (pas de log injection).
- Écriture **asynchrone** (canal buffer + goroutine) — le hot-path HTTP (dont
  VNC WebSocket) n'est jamais bloqué. En cas de saturation, l'événement est
  droppé avec `log.Printf("audit: dropped …")` et compteur `dropped`.

## Runbook — vérifier le journal

```bash
# 1. Vérifier que le middleware émet (local, mock mode — l'audit lit le sub OIDC, donc fournir un mock-token)
VDI_LOCAL_MODE=true go run ./cmd/server &
curl -H "Authorization: Bearer mock-token-alice" -H "Content-Type: application/json" \
  -X POST localhost:8080/api/v1/vdi-sessions \
  -d '{"name":"sess-test","profileName":"demo-profile"}'
# → une ligne JSON apparaît sur stdout du backend (userId=alice, category=B)
# Sans Authorization, la route OIDC répond 401 mais émet tout de même un événement (userId=anonymous).

# 2. Vérifier l'absence d'événement hors périmètre
curl -H "Authorization: Bearer mock-token-alice" localhost:8080/api/v1/whoami
curl localhost:8080/api/v1/health
# → aucune ligne audit

# 3. Vérifier la route publique anonyme
curl localhost:8080/api/v1/transfers/case-42/download -i
# → {"userId":"anonymous",...,"category":"A",...}

# 4. Fichier local
AUDIT_LOG_PATH=/tmp/audit.jsonl ./bin/server &
tail -f /tmp/audit.jsonl | jq .
```

Dépannage :

| Symptôme | Cause probable | Action |
|----------|----------------|--------|
| Aucune ligne sur `stdout` | Route hors périmètre (`GET` config) | Vérifier `auditRouteCategory` |
| `userId: "anonymous"` sur route OIDC | Token invalide / `VDI_LOCAL_MODE` sans `X-User-Id` | Vérifier `Authorization: Bearer mock-token-alice` ou `X-User-Id` |
| `audit: dropped event …` dans les logs | `AUDIT_BUFFER_SIZE` trop petit sous pic | Augmenter `AUDIT_BUFFER_SIZE` ou accélérer la collecte SIEM |
| Fichier vide malgré `AUDIT_LOG_PATH` | Permissions / volume non monté | Vérifier `0640` et mount K8s |

## Limites et suites

- **Phase 1 audit (issue #21) — LIVRÉ** : middleware `auditMiddleware` + writer async — 32 routes A/B/C/D, `FullPath` template, `anonymous` pour routes publiques, `AUDIT_LOG_PATH`/`AUDIT_BUFFER_SIZE`, `TRUSTED_PROXIES`, paire ouverture/fermeture `"started"` pour routes streaming (PR #25).
- **Phase 1 export (issue #22) — LIVRÉ** : journal `type: "export"` distingué (`portal-backend/internal/api/export_log.go`) avec `volume_octets` (comptage streaming), `hash_sha256` (Tee SHA-256 sans buffer complet), `destinataire` (`userId` + `ip` + `sessionId`), `operatorId` (décisions admin), `result` (`success`/`partial`/`error`/`denied`) et `resource` (PR #26).
- **Socle transverse (issue #24) — LIVRÉ (ce document)** : validation NTP, pipeline SIEM `audit`/`export` (+ repli `app`), rétention 6 mois prouvée, attestation d'intégrité.
- **Phase 2 in-VM (issue #23)** : clipboard et enregistrements via webhook Selkies, `auditd`/historique shell, transferts CAP-22 — remontée via jambe heartbeat sortante de l'agent invité, preuve = journal backend, indices = sources in-VM contournables si root.
- **Kill criteria socle** : si aucune cible SIEM ne garantit l'intégrité → basculer sur chaînage local + stockage WORM.

## Journal d'export — schéma et exploitation (Phase 1, issue #22)

### Périmètre export

| Sortie | Handler | `resource` | Compté comme |
|--------|---------|------------|--------------|
| Download home | `GET /transfers/:id/download` | `transfers/<id>/download` | Octets `cat` du fichier de quarantaine ; live : Tee sur `c.Writer`, mock : Tee sur `io.Copy` |
| Logs batch | `GET /batch-jobs/:id/logs` | `batch-jobs/<id>/logs` | Somme `len(line)` des payloads SSE (tunnel VMI ou mock) |
| Logs build | `GET /custom-images/:id/logs` | `custom-images/<id>/logs` | Somme `len(line)` des stages `prepare-tools`…`kaniko-executor` + mock ticker |
| Décision opérateur | `POST /operator/transfer-cases/:ns/:name/approve` ou `reject` | `operator/transfer-cases/<ns>/<name>/approve` ou `reject` | `sizeBytes` du transfer case (`status.sizeBytes`), `hash_sha256` vide |

`POST /transfers/:id/download-token` (mint de token) n'émet **pas** d'export —
le volume/hash n'est connu qu'au streaming (`StreamTransferDownload`). Les
exports interrompus (`ctx.Done()` / `ExecInPodStdin` erreur avec octets déjà
envoyés) sont marqués `result: "partial"` avec `volume`/`hash` partiels ;
les échecs sans octets `result: "error"` ; les refus opérateur `result: "denied"`.

### Schéma export

```json
{
  "timestamp": "2026-09-03T08:12:33.123456789Z",
  "type": "export",
  "userId": "alice",
  "operatorId": "admin@example.com",
  "sessionId": "case-42",
  "resource": "transfers/case-42/download",
  "volume_octets": 1048576,
  "hash_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "destinataire": {"userId":"alice","ip":"203.0.113.5","sessionId":"case-42"},
  "result": "success",
  "ip": "203.0.113.5"
}
```

| Champ | Source | Notes |
|-------|--------|-------|
| `timestamp` | `time.Now().UTC().Format(time.RFC3339Nano)` | UTC, NTP cluster (cf. § Horodatage). |
| `type` | Constante | Toujours `"export"` (distingué de `type: "audit"`). |
| `userId` | `userId` du owner (download/logs) ou `targetUser` (approve) | `anonymous` si absent. |
| `operatorId` | `operatorReviewer(c)` | Uniquement sur décisions `operator/…/approve`/`reject`. |
| `sessionId` | `c.GetString("sessionId"/"sid")` ou `X-Session-Id` ou `c.Param("id")` | Vide pour routes opérateur composite. |
| `resource` | Template ci-dessus | Jamais path brut. |
| `volume_octets` | Compteur streaming (`countingHashWriter.n`) ou somme `len(line)` | Réel, jamais taille annoncée. |
| `hash_sha256` | `hex(sha256(payloads))` en streaming (Tee, jamais `ReadAll`) | Vide pour décisions opérateur ; hash partiel si `partial`. |
| `destinataire` | `{userId, ip, sessionId}` via `c.ClientIP()` | IP : `RemoteAddr` par défaut, `X-Forwarded-For` si `TRUSTED_PROXIES` (cf. §Sécurité). |
| `result` | `success`/`partial`/`error`/`denied` | `partial` = interrompu après `volume>0`, `denied` = `reject`. |
| `ip` | `c.ClientIP()` | Idem `destinataire.ip`. |

Flux distingué : `AUDIT_EXPORT_PATH` (ou alias `AUDIT_EXPORT_TARGET`) → fichier
ou `stdout` ; SIEM : parser JSON Lines avec label `stream: export`, index
séparé de `audit`, rétention 6 mois, contrôle d'accès restreint.

### Runbook export

```bash
# 1. Mode mock : download + log stream produisent un export
NFS_MOUNT_PATH=/tmp/kube-vdi VDI_LOCAL_MODE=true go run ./cmd/server &
# ... créer fichier /tmp/kube-vdi/users/brice/hello.txt puis demander token + download
curl "http://localhost:8080/api/v1/transfers/<id>/download?token=<token>" -o /tmp/out
# → sur stdout du backend : une ligne {"type":"export","resource":"transfers/...", "volume_octets":..., "hash_sha256":"..."}

# 2. Fichier dédié
AUDIT_EXPORT_PATH=/tmp/export.jsonl ./bin/server &
tail -f /tmp/export.jsonl | jq 'select(.type=="export")'

# 3. Vérifier l'alias
AUDIT_EXPORT_TARGET=/tmp/export2.jsonl ./bin/server &

# 4. Décision opérateur
curl -X POST -H "Authorization: Bearer mock-token-alice" \
  http://localhost:8080/api/v1/operator/transfer-cases/vdi-.../case42/approve
# → {"type":"export","resource":"operator/transfer-cases/.../approve","operatorId":"admin",...}

# 5. Vérifier drop buffer
AUDIT_EXPORT_BUFFER_SIZE=1 ./bin/server &
# → sous pic : "export: dropped event resource=..."
```

## Registre RGPD — entrée traitement

| Champ registre | Valeur |
|----------------|--------|
| Traitement | Journaux d'audit et d'export SNDS §7 (traçabilité des accès aux données) |
| Responsable | [Organisation] — DPO [nom] |
| Finalité | Sécurité, traçabilité imputable, conformité SNDS §7, investigation incident |
| Base légale | Obligation légale (SNDS) + intérêt légitime (sécurité SI) — à valider DPO |
| Catégories de données | `userId` (sub OIDC/pseudonyme), `ip`, `sessionId`/`resource` (IDs techniques), `action`/`result`/`category` ; **pas de** contenu fichier, body, Authorization |
| Catégories de personnes | Utilisateurs portail, opérateurs, destinataires transferts |
| Destinataires | Équipe SIEM/RSSI (RBAC index ELK), auditeurs |
| Durée de conservation | **6 mois (180 j)** à compter de l'événement, suppression automatique ILM |
| Mesures de sécurité | Export hors périmètre attaquant (SIEM WORM), RBAC, TLS, pseudonymisation `userId` = sub OIDC, NTP synchronisé |
| Transfert hors UE | Non (SIEM en UE) |

À faire valider par le DPO et archiver la validation.

## Références

- Epic #20, issues #24 (socle), #21 (audit), #22 (export), #23 (phase 2 in-VM).
- `portal-backend/internal/api/audit_middleware.go` — audit générique
- `portal-backend/internal/api/export_log.go` — journal d'export distingué (issue #22)
- `portal-backend/internal/api/router.go` — `configureTrustedProxies`, points d'insertion
- `docs/observability.md` — métriques Prometheus (anonymisées, hors audit).
- `docs/deployment/production.md` § Journalisation & SIEM (SNDS §7) — runbook NTP + SIEM.
- `deploy/production/fluentbit-config.yaml` — exemple de collecte Fluent Bit.
- `deploy/production/configmap.yaml` — variables `AUDIT_*`.
