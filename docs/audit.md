# Audit SNDS §7 — Journal d'événements

Conformité **SNDS §7 Traçabilité (palier 3)** — Epic #20. Ce document décrit
le journal d'audit du backend (phase 1, issue #21), son périmètre, son schéma,
son exploitation et ses limites.

## Contexte

Le référentiel SNDS exige une traçabilité imputable, horodatée et conservée
6 mois des accès aux données et des actions sensibles. Kube-VDI n'avait aucun
journal d'audit avant ce chantier ; les métriques Prometheus (`docs/observability.md`)
sont anonymisées par design et ne couvrent pas cette exigence.

Le backend émet désormais un flux **audit** structuré (JSON Lines) pour chaque
action des catégories A/B/C/D ci-dessous. Un futur journal **export** dédié
(issue #22 — volume, hash SHA-256, destinataire) complétera ce socle pour les
sorties de données à fort risque.

## Périmètre — matrice routes → catégories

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
| `type` | Constante | Toujours `"audit"` (distingué du futur `type: "export"`). |

**Garanties** : aucun header `Authorization` / `Cookie`, aucun query `?token=`,
aucun body (secrets, contenu de fichiers) n'est journalisé. Le flux contient
uniquement des métadonnées d'accès.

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

## Horodatage et référence de temps (SNDS 7.4)

- Le champ `timestamp` est produit par l'horloge système du pod backend en
  **UTC** (`time.Now().UTC()`). La cohérence inter-nœuds dépend du **NTP**
  du cluster : en production les nœuds Debian synchronisent via
  `systemd-timesyncd` ou `chrony` sur la source NTP de l'infra (à documenter
  dans `docs/deployment/production.md`). Un écart NTP entre nœuds se traduit
  par un décalage des timestamps d'événements selon le nœud d'exécution.
- Format `RFC3339Nano` (`2006-01-02T15:04:05.999999999Z`) — triable
  lexicographiquement et parsable par tout SIEM.
- La **preuve d'intégrité** (caractère probant) est déléguée à l'export SIEM
  hors périmètre de l'attaquant (stockage WORM / append-only côté SIEM) — voir
  § Rétention. Si le SIEM ne garantit pas intégrité + rétention par écrit,
  compléter par un chaînage local (hash chaîné) — chantier socle #24.

## Rétention 6 mois et export SIEM (SNDS 7.2)

- Exigence SNDS : conservation **6 mois** des journaux de traces.
- Le journal local (`stdout` ou `AUDIT_LOG_PATH`) n'est pas la conservation
  de référence : il est **exporté vers le SIEM/ELK existant** via la collecte
  K8s (Fluent Bit / Vector / Promtail selon la stack du cluster).
- Configurer côté SIEM deux index/streams séparés : `audit` (ce flux) et
  `export` (futur journal d'export #22). Appliquer une **rétention 6 mois**
  stricte (ni plus, ni moins — contrainte RGPD) et un contrôle d'accès
  restreint aux seuls auditeurs/RSSI.
- La rotation locale du fichier `AUDIT_LOG_PATH` est laissée à la plateforme
  (`logrotate`, retention du volume) — le backend ne ré-ouvre pas le fichier
  sur `SIGHUP` (phase 1).
- Le traitement « journaux nominatifs » doit être inscrit au **registre RGPD**
  (finalité : sécurité/traçabilité SNDS, base légale : obligation légale /
  intérêt légitime, durée : 6 mois) — à faire valider DPO.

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
| `userId: "anonymous"` sur route OIDC | Token invalide / `VDI_LOCAL_MODE` sans `X-User-Id` | Vérifier `Authorization: Bearer mock-token-…` ou `X-User-Id` |
| `audit: dropped event …` dans les logs | `AUDIT_BUFFER_SIZE` trop petit sous pic | Augmenter `AUDIT_BUFFER_SIZE` ou accélérer la collecte SIEM |
| Fichier vide malgré `AUDIT_LOG_PATH` | Permissions / volume non monté | Vérifier `0640` et mount K8s |

## Limites phase 1 / suites

- **Phase 1 export (issue #22) — LIVRÉ** : journal `type: "export"` distingué
  (`portal-backend/internal/api/export_log.go`) avec `volume_octets` (comptage
  streaming), `hash_sha256` (Tee SHA-256 sans buffer complet), `destinataire`
  (`userId` + `ip` + `sessionId`), `operatorId` (décisions admin),
  `result` (`success`/`partial`/`error`/`denied`) et `resource`.
  Couvre : `GET /transfers/:id/download` (live + mock, Tee sur `c.Writer`),
  `GET /batch-jobs/:id/logs` et `GET /custom-images/:id/logs`
  (live tunnel / mock ticker, hash sur payloads SSE), et
  `POST /operator/transfer-cases/:namespace/:name/approve`/`reject`
  (live + mock, `operatorId` = `operatorReviewer(c)`).
  Flux distingué : writer asynchrone dédié `ExportWriter` (channel 1024,
  drop non-bloquant) vers `AUDIT_EXPORT_PATH`/`AUDIT_EXPORT_TARGET` ou
  `stdout`, configurable indépendamment du journal `audit` (`AUDIT_LOG_PATH`),
  pour un index/streams SIEM séparé et une rétention/contrôle d'accès
  spécifique.
  Dépend du socle audit #21 (réutilise le pattern `AuditWriter`).
- **Phase 2 in-VM (issue #23)** : clipboard KasmVNC DLP, `auditd`/historique
  shell, transferts CAP-22 — remontée via jambe heartbeat sortante de l'agent
  invité, preuve = journal backend, indices = sources in-VM contournables si
  root.
- **Socle transverse (issue #24)** : validation NTP, pipeline SIEM
  `audit`/`export` séparés, rétention 6 mois prouvée, attestation d'intégrité.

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
| `destinataire` | `{userId, ip, sessionId}` via `c.ClientIP()` | IP respecte `X-Forwarded-For` (cf. limites audit). |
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
curl -X POST -H "Authorization: Bearer $OP_TOKEN" \
  http://localhost:8080/api/v1/operator/transfer-cases/vdi-.../case42/approve
# → {"type":"export","resource":"operator/transfer-cases/.../approve","operatorId":"admin",...}

# 5. Vérifier drop buffer
AUDIT_EXPORT_BUFFER_SIZE=1 ./bin/server &
# → sous pic : "export: dropped event resource=..."
```

## Références

- `portal-backend/internal/api/audit_middleware.go` — audit générique
- `portal-backend/internal/api/export_log.go` — journal d'export distingué (issue #22)
- `portal-backend/internal/api/audit_middleware_test.go` — tests audit
- `portal-backend/internal/api/router.go:157` — point d'insertion
- `docs/observability.md` — métriques Prometheus (anonymes, distinctes de l'audit nominatif)
