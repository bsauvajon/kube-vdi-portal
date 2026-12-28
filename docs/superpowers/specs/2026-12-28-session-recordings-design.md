# Spec — Gestion des enregistrements de session (chantier 3)

> Statut : validé par Brice le 28/12/2026 (brainstorming), prêt pour plan
> d'implémentation. Périmètre : pile **Selkies** (KasmVNC OSS n'a pas
> d'enregistrement). Dépend du modèle GPO du chantier 2
> (`2026-12-28-session-gpo-design.md`) pour `recordingEnabled`.

## 1. Contexte et objectif

En pile Selkies, `selkiesconfig.Recorder` démarre automatiquement un segment
`<session>-<timestamp>.mp4` dans `/var/lib/vdi/recordings` (`0700
vdi-selkies`, disque éphémère de la VM). Les fichiers sont perdus à la
destruction de la VM, il n'y a ni export vers un stockage contrôlé, ni
rétention 6 mois, ni consultation dans le portail, et le `recording.stop`
final n'est pas délivré au backend au SIGTERM de l'agent. Le backend n'a
aujourd'hui aucun client de stockage objet.

**Objectif** : exporter les segments vers un stockage objet S3-compatible
contrôlé (Ceph RGW en prod, MinIO en local), appliquer une rétention SNDS de
180 jours gérée par le backend, corriger le flush final à l'arrêt, permettre
à l'opérateur de lister, lire et télécharger les enregistrements (URL signée
courte durée, accès journalisé), et rendre l'enregistrement pilotable par GPO
(`recordingEnabled`).

**Non-objectifs** :
- consultation par l'utilisateur final (portail utilisateur) ;
- streaming live / diffusion en direct ;
- lifecycle policy du bucket S3 (aucune règle de suppression côté stockage) ;
- upload direct VM → S3 ou credentials S3 dans la VM ;
- watermark/censure de zone (non repris de KasmVNC) ;
- chiffrement côté client des enregistrements (au repos : chiffrement du
  stockage objet).

## 2. Politique d'enregistrement

- `recordingEnabled` (`*bool`) est ajouté au modèle GPO du chantier 2 :
  `VdiProfileSpec` + CRD `vdiprofiles.yaml` + `EffectivePolicy` /
  `policyOverride` / `applyOverride` / `builtInDefaultPolicy` (défaut intégré
  **`true`**) + `hashPolicy` + réponse heartbeat
  `sessionOptions.recordingEnabled` + `PolicyConfig.tsx` (6e interrupteur,
  libellé « Enregistrement des sessions »).
- Agent Selkies : le recorder devient piloté par l'état désiré reçu au
  heartbeat.
  - `recordingEnabled=true` et premier `Apply` réussi : démarrage du segment
    automatique (comportement POC conservé).
  - `recordingEnabled=false` : `DELETE /api/recording` (finalise le segment en
    cours), pas de nouveau segment tant que la politique reste `false` ; le
    segment finalisé est uploadé normalement.
  - Bascule `false → true` à chaud : démarrage d'un nouveau segment au cycle
    suivant, sans redémarrer Selkies.
  - Changement de configuration Selkies (`selkiesconfig.Apply`) : le
    comportement existant demeure (`StopRecordingBeforeRestart` →
    `DELETE /api/recording` → restart Selkies → nouveau segment si activé).

## 3. Capture, finalisation et flush final

- Répertoire local inchangé : `/var/lib/vdi/recordings`, `0700
  vdi-selkies:vdi-selkies`, hors home NFS ; segments fMP4 nommés
  `<session>-<unix>.mp4` (noms relatifs à `SELKIES_FILE_MANAGER_PATH`).
- **Flush final à l'arrêt de l'agent (corrige la limite POC)** : sur SIGTERM,
  l'agent :
  1. appelle `DELETE /api/recording` (timeout 5 s) pour finaliser le segment ;
  2. maintient le récepteur webhook d'audit vivant jusqu'à réception du
     `recording.stop` émis par Selkies (ou expiration d'un délai court) ;
  3. uploade le dernier segment (voir §4) ;
  4. pousse un dernier heartbeat portant les événements accumulés (dont
     `recording.stop`) et `appliedPolicyHash` ;
  5. s'arrête, le tout dans un budget borné (15 s au total ; au-delà, arrêt
     forcé avec erreur loguée — le fichier reste lisible et sera repris au
     prochain démarrage).

## 4. Upload agent → backend

### 4.1 Endpoint

`POST /api/v1/internal/agent/recordings`

- Authentification : identique au heartbeat agent (`POST
  /api/v1/internal/agent/heartbeat`) — jeton agent par VM (credential
  per-VM + rotation existante) ; le token identifie `namespace` et `session`.
  Aucune nouvelle classe de credential.
- Requête : corps = flux binaire du fichier MP4 (chunked accepté, sans
  buffering complet en mémoire côté backend), en-têtes :
  - `X-VDI-Recording-Filename` : basename strict
    `^<session>-[0-9]{10,}\.mp4$` (le préfixe doit être la session du token ;
    tout `/`, `..` ou autre nom → 400) ;
  - `X-VDI-Recording-Sha256` : hex SHA-256 attendu du fichier (obligatoire) ;
  - `X-VDI-Recording-Duration` : durée en secondes, décimal optionnel, bornée
    `[0, 7 jours]` comme les événements d'audit.
- Taille maximale : 4 GiB par segment (`Content-Length` ou compteur de flux,
  `413` au-delà), timeout de lecture borné.
- Traitement backend : validation du nom + appartenance session/token, calcul
  du SHA-256 au fil de l'eau, streaming vers S3 (upload multipart via le SDK),
  comparaison du SHA-256 au header (mismatch → abandon de l'upload multipart,
  suppression des parties, `400`, aucun objet final). À la fin, écriture des
  métadonnées d'objet (voir §5).
- Idempotence : si l'objet existe déjà avec le même SHA-256 et la même taille
  → `200` sans réécriture ; même clé mais contenu différent → `409`.
- Réponse : `201 {"data":{"key":"...","size":123,"sha256":"..."}}` (ou `200`
  en cas d'idempotence).
- Émission d'audit `recording.upload` (flux JSONL existant, voir §7) avec
  identité serveur (`namespace`, `session`, `userId` injectés depuis la
  session, jamais depuis le client), `filename`, `size`, `sha256`,
  `durationSeconds` si fourni.

### 4.2 File d'attente locale (agent)

- L'agent uploade chaque segment finalisé : sur événement `recording.stop`
  (webhook) et périodiquement (toutes les 60 s) en balayant
  `/var/lib/vdi/recordings` à la recherche de fichiers terminés non acquittés
  (y compris au démarrage pour le rattrapage).
- Un fichier n'est supprimé du disque de la VM qu'après accusé `201`/`200`;
  en cas d'échec (réseau, backend indisponible, 5xx), il reste en place et
  l'upload est retenté avec backoff exponentiel borné (max 5 min). Le segment
  en cours d'écriture par Selkies n'est jamais touché.
- Un `4xx` non retryable (ex. nom invalide) est logué en erreur et le fichier
  est conservé (pas de suppression silencieuse de preuve) ; les `401`/`403`
  déclenchent la même récupération de credential que le heartbeat.
- Ordre : snapshots/inflight un segment à la fois (pas d'upload concurrent).

## 5. Stockage objet S3-compatible

- Nouvelle dépendance : `github.com/minio/minio-go/v7` (S3-compatible, path
  style MinIO, upload multipart streaming).
- Configuration par variables d'environnement du backend (valeurs via Secret
  Kubernetes dans `deploy/`, aucun défaut codé en dur) :
  - `VDI_RECORDINGS_S3_ENDPOINT` (ex. `http://minio.kube-vdi.svc.cluster.local:9000`);
  - `VDI_RECORDINGS_S3_BUCKET` (ex. `recordings`) ;
  - `VDI_RECORDINGS_S3_ACCESS_KEY`, `VDI_RECORDINGS_S3_SECRET_KEY` ;
  - `VDI_RECORDINGS_S3_REGION` (défaut `us-east-1`) ;
  - `VDI_RECORDINGS_S3_PATH_STYLE` (`true` pour MinIO) ;
  - `RECORDINGS_URL_SIGNING_KEY` (clé HMAC des URL signées, Secret partagé
    entre réplicas).
- Si la configuration S3 est absente ou incomplète : l'upload est désactivé
  (les POST renvoient `503`), une erreur est loguée au démarrage, et
  l'enregistrement local continue (aucune perte de fichier côté VM tant que
  le disque tient).
- Clé d'objet : `recordings/<namespace>/<session>/<filename>` (namespace =
  `vdi-<md5>`, session = nom de la VdiSession, filename = basename validé).
- Métadonnées d'objet (`x-amz-meta-*`) : `username`, `session`, `filename`,
  `duration-seconds` (si fourni), `sha256`, `uploaded-at` (RFC3339). Le
  `userId` brut n'est pas stocké en métadonnée (contrainte ASCII S3) : le
  filtrage par utilisateur se fait par namespace dérivé (`HashUserNamespace`).
- Manifests `deploy/` : ajout du bucket MinIO local et des variables/Secret
  dans `deploy/local-k3s/` ; note de déploiement pour le bucket RGW de
  production (sans lifecycle policy — voir §6).

## 6. Rétention 180 jours (backend)

- Job de purge dans le processus backend : exécuté au démarrage puis toutes
  les 24 h ; liste tous les objets sous le préfixe `recordings/` dans le
  bucket, supprime ceux dont `LastModified` est antérieur à `now - 180 jours`
  (constante `recordingsRetentionDays = 180`, exigence SNDS 7.2 — ni plus,
  ni moins), sans lifecycle policy côté bucket.
- Chaque suppression émet un événement d'audit `recording.purge` (clé
  d'objet, âge en jours) ; un résumé (nombre supprimés, nombre d'échecs) est
  logué à chaque passage. Une erreur S3 sur un objet n'arrête pas la boucle
  (l'objet sera retenté au passage suivant).
- Horloge injectable pour les tests ; pas de suppression si `LastModified`
  est absent/illisible (log + conservation).

## 7. Consultation opérateur et audit

- Routes sous `/api/v1/operator/*` (mêmes middlewares d'auth opérateur
  fail-closed que les autres routes de la console, `OPERATOR_SUBJECTS`) :
  - `GET /api/v1/operator/recordings` : liste paginée (paramètres `userId`
    → préfixe namespace dérivé, `session`, `from`, `to` ; taille de page max
    100, continuation token S3) ; renvoie pour chaque objet : `id` (clé
    d'objet), `namespace`, `session`, `username`, `filename`, `sizeBytes`,
    `durationSeconds` (si présent), `sha256`, `uploadedAt`.
  - `GET /api/v1/operator/recordings/:id/url?action=view|download` : vérifie
    l'existence de l'objet, émet une URL signée courte durée (TTL **300 s**,
    jeton HMAC-SHA256 sur `key+action+operator+exp`, clé
    `RECORDINGS_URL_SIGNING_KEY`) pointant sur
    `GET /api/v1/operator-recordings/content?token=...` (hors préfixe
    `/operator` authentifié : le jeton porte l'autorisation, usage lecture
    seule).
  - `GET /api/v1/operator-recordings/content?token=...` : vérifie
    signature + expiration (`401` sinon), streame l'objet S3 avec support
    `Range` (lecture vidéo HTML5) et `Content-Type: video/mp4` ;
    `Content-Disposition: attachment` pour `download`.
- Audit (flux JSONL existant `docs/audit.md`, jamais de contenu vidéo) :
  - `recording.view` / `recording.download` émis à l'émission de l'URL, avec
    identité opérateur (`sub`/username), clé d'objet, action ;
  - `recording.upload` (§4.1) et `recording.purge` (§6) ;
  - les échecs d'autorisation sur les routes opérateur restent couverts par
    l'audit existant des routes sensibles.
- Console opérateur (`portal-operator`, ADR-05) : nouvelle vue
  `src/views/Recordings.tsx` + entrée de navigation — filtres
  utilisateur/session/période, tableau (date, utilisateur, session, durée,
  taille, fichier), lecteur vidéo HTML5 utilisant l'URL `view`, bouton
  télécharger (`download`). Aucun code ajouté dans `portal-frontend`.

## 8. Tests

### 8.1 Backend Go

- GPO : `recordingEnabled` dans les défauts (`true`), la chaîne override et
  `hashPolicy` ; payload heartbeat `sessionOptions.recordingEnabled`.
- Upload : auth agent requise (401 sans/avec mauvais jeton) ; nom de fichier
  validé (préfixe session, `.mp4`, pas de `/` ni `..`, sinon 400) ; SHA-256
  calculé = header (mismatch → 400 et aucun objet final) ; idempotence
  (même contenu → 200, contenu différent → 409) ; taille > max → 413 ;
  métadonnées d'objet écrites ; audit `recording.upload` émis avec identité
  serveur.
- Stockage : configuration absente → 503 + pas de panic ; client S3 isolé
  derrière une interface testable (fake en tests, MinIO réel en E2E).
- Purge : objet de 181 jours supprimé, objet de 179 jours conservé, échec
  S3 n'interrompt pas la boucle, audit `recording.purge` émis ; horloge
  injectée.
- URL signée : signature valide → flux ; token expiré/altéré/mauvais objet →
  401 ; TTL 300 s ; `Range` relayé ; audit `recording.view`/`download` émis à
  l'émission.
- Listing : filtres userId (namespace dérivé)/session/période, pagination,
  auth opérateur fail-closed (403 sans `OPERATOR_SUBJECTS`).
- `go test ./... -count=1` PASS.

### 8.2 Agent Go

- Recorder piloté par `recordingEnabled` : `true` démarre, `false` appelle
  `DELETE /api/recording` sans nouveau segment, bascule à chaud, restart
  Selkies existant conservé.
- Flush final : séquence DELETE → attente `recording.stop` → upload →
  heartbeat final → sortie, dans le budget de 15 s ; timeout respecté.
- File d'uploads : segment finalisé uploadé puis supprimé après 201 ;
  échec réseau → fichier conservé + retry ; rattrapage au démarrage ;
  segment en cours jamais supprimé ; 401 → récupération de credential.

### 8.3 Frontends et E2E locale (k3s + MinIO)

- `make generate-types` ; `npm run build` + `npm run lint` dans
  `portal-operator` (0 nouvelle erreur) ; `npm run build` dans
  `portal-frontend`.
- E2E : session Selkies → après `DELETE /api/recording`/arrêt, l'objet
  `recordings/<ns>/<session>/<fichier>.mp4` apparaît dans MinIO, le fichier
  local est supprimé après ack ; `recordingEnabled=false` via GPO → aucun
  nouveau segment ; SIGTERM agent → `recording.stop` livré au backend, dernier
  segment uploadé ; console opérateur : liste, lecture vidéo, téléchargement
  OK ; accès utilisateur final refusé (routes absentes du portail et
  `/api/v1/operator/*` 403) ; lignes d'audit `recording.*` présentes ;
  purge d'un objet antidaté > 180 jours supprimé ; non-régression KasmVNC
  (aucun enregistrement).

## 9. Risques et parades

| Risque | Parade |
|---|---|
| Perte d'enregistrement à l'arrêt ou sur panne réseau | Flush final borné §3 + suppression locale après accusé seulement + rattrapage au démarrage |
| Disque VM saturé par des uploads en échec | Retry borné, erreur loguée ; le disque éphémère reste dimensionné pour plusieurs heures ; alerte sur échecs répétés |
| Corruption/falsification du fichier en transit | SHA-256 calculé pendant le flux et comparé au header ; mismatch = upload abandonné |
| Fuite d'accès aux vidéos | Stockage privé, URL signée HMAC 300 s, routes opérateur fail-closed, aucun code dans le portail utilisateur |
| Retention non conforme (SNDS 180 j) | Purge backend quotidienne + audit `recording.purge` ; aucune lifecycle bucket divergente |
| S3 indisponible | Upload désactivé/503, enregistrement local conservé, reprise automatique |
| Régression KasmVNC | Recorder uniquement sur la pile Selkies ; chemin KasmVNC inchangé |
