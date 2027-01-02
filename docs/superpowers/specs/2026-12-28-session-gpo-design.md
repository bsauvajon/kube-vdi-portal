# Spec — GPO de session pilotées par l'opérateur (chantier 2)

> Statut : validé par Brice le 28/12/2026 (brainstorming), prêt pour plan
> d'implémentation. Périmètre : pile **Selkies** (le chemin KasmVNC garde son
> comportement actuel, clipboard seul). Les préférences utilisateur
> persistantes (résolution, thème, apps au démarrage) sont hors périmètre :
> elles feront l'objet d'un chantier ultérieur.

## 1. Contexte et objectif

Aujourd'hui, la seule politique opérateur par session est `clipboardEnabled`
(GPO `VdiProfile`, chaîne `profil image → profil global « global » → défaut
intégré`, hash de politique poussé par heartbeat et accusé dans
`status.appliedPolicyHash`). Les autres capacités Selkies (impression, micro,
caméra, audio) sont figées à `false` dans `renderEnv`, les transferts de
fichiers sont coupés en dur (`SELKIES_FILE_TRANSFERS=none`) et le presse-papiers
binaire reste désactivé en dur.

**Objectif** : étendre le mécanisme GPO existant pour piloter depuis la console
opérateur les options de session Selkies — clipboard, impression, micro,
caméra, audio — avec la même chaîne de résolution, le même hash et la même
propagation par heartbeat.

**Non-objectifs** :
- transferts de fichiers Selkies : restent `SELKIES_FILE_TRANSFERS=none` en
  dur, pas un GPO (les transferts passent exclusivement par CAP-22) ;
- `SELKIES_ENABLE_BINARY_CLIPBOARD=false` reste en dur ;
- aucun changement d'image ni de KubeVirt (pas de PulseAudio/CUPS, pas de
  virtio-snd, pas de passthrough USB) : une capacité activée par GPO n'est
  effective que si la VM et le poste la supportent ;
- pas de préférences utilisateur ni d'interface utilisateur dans ce chantier ;
- pile KasmVNC inchangée (elle ne lit que `clipboardEnabled`).

## 2. Modèle de politique

### 2.1 Champs et défauts

`VdiProfileSpec` (Go) gagne quatre pointeurs `*bool` (même sémantique que
`ClipboardEnabled` : `nil` = non défini, la résolution passe au lien suivant) :

| Champ JSON | Env Selkies | Défaut intégré |
|---|---|---|
| `clipboardEnabled` (existant) | `SELKIES_ENABLE_CLIPBOARD` | `true` |
| `printingEnabled` | `SELKIES_PRINTING_ENABLED` | `false` |
| `microphoneEnabled` | `SELKIES_MICROPHONE_ENABLED` | `false` |
| `webcamEnabled` | `SELKIES_WEBCAM_ENABLED` | `false` |
| `audioEnabled` | `SELKIES_AUDIO_ENABLED` | `false` |

`EffectivePolicy` (internal/api/gpo.go) gagne ces quatre booléens ;
`builtInDefaultPolicy` fixe les défauts ci-dessus ; `policyOverride` transmet
les pointeurs écrits sur un `VdiProfile` ; `applyOverride` les applique dans
la chaîne `profil image → global → défaut intégré` inchangée.
`hashPolicy` inclut les cinq booléens (libellé et ordre stables, ex.
`clipboardEnabled=%v;printingEnabled=%v;microphoneEnabled=%v;webcamEnabled=%v;audioEnabled=%v;autoApproveMaxSizeBytes=%d;sensitiveFilePatterns=%s`).

### 2.2 CRD et types

- `deploy/crds/vdiprofiles.yaml` : ajout des quatre propriétés booléennes
  optionnelles dans `spec`.
- `pkg/apis/vdi/v1alpha1/types.go` : `VdiProfileSpec` gagne
  `PrintingEnabled`, `MicrophoneEnabled`, `WebcamEnabled`, `AudioEnabled`
  (`*bool`, `omitempty`).
- `make generate-types` régénère `portal-frontend/src/types/shared.ts` et
  `portal-operator/src/types/shared.ts`.

### 2.3 API et console opérateur

- `GET /api/v1/operator/gpo` : `data` ajoute `printingEnabled`,
  `microphoneEnabled`, `webcamEnabled`, `audioEnabled` (valeurs résolues) ;
  `policyHash` reflète le nouveau calcul.
- `PUT /api/v1/operator/gpo` : le payload accepte les quatre nouveaux
  `*bool` ; comme pour `clipboardEnabled`, `null`/omis = champ non écrit dans
  le profil global (retombe sur le défaut intégré), booléen explicite =
  écrit. Validation : booléens uniquement (pas de coercition).
  `buildGlobalProfileSpec` écrit les champs présents dans le spec du profil
  `global`.
- `portal-operator/src/views/PolicyConfig.tsx` : cinq interrupteurs —
  presse-papiers (libellé blocage existant), impression, microphone, caméra,
  audio — avec une mention « Capacité effective seulement si la VM/le poste la
  supporte ». La table de synchronisation (`/operator/gpo/sync-state`, badge
  Synchronisé / En attente / Hors ligne) continue de comparer le
  `policyHash` du serveur.

## 3. Propagation vers l'agent

### 3.1 Réponse heartbeat

La réponse `POST /api/v1/internal/agent/heartbeat` (champ `data`) ajoute :

```json
"sessionOptions": {
  "printingEnabled": false,
  "microphoneEnabled": false,
  "webcamEnabled": false,
  "audioEnabled": false
}
```

`clipboardEnabled`, `policyHash`, `posixUid`, `posixGid`, `vncPassword`,
`resolution`, `desktopStack`, `selkiesMasterToken` sont inchangés. Les valeurs
proviennent de `ResolveEffectivePolicy(ctx, profileName)` via une résolution
unique de `EffectivePolicy` par session (le helper clipboard-only actuel est
remplacé par cette résolution, qui alimente aussi le hash de politique).

### 3.2 Agent Selkies

- `heartbeat.KasmConfig` / `heartbeatResult` transportent les options
  (`SessionOptions` ou champs équivalents) jusqu'au callback `ApplyKasmConfig`.
- `selkiesconfig.Config` gagne `PrintingEnabled`, `MicrophoneEnabled`,
  `WebcamEnabled`, `AudioEnabled` (le clipboard y est déjà).
- `selkiesconfig.renderEnv` écrit les cinq variables depuis la config, avec
  les valeurs par défaut intégrées ci-dessus ; `SELKIES_FILE_TRANSFERS=none`,
  `SELKIES_ENABLE_BINARY_CLIPBOARD=false`, `SELKIES_ENABLE_RESIZE=false` et
  les autres lignes restent inchangées.
- `desiredHash` inclut les cinq options : tout changement de politique
  réécrit `selkies.env` et redémarre `selkies.service` via le chemin existant
  (arrêt d'enregistrement avant restart compris), sans redémarrer le bureau
  Xfce.
- **Accusé de politique** : après un `Apply` Selkies réussi, l'agent avance
  `appliedPolicyHash` avec le `policyHash` du heartbeat et le rapporte au
  cycle suivant (aujourd'hui seul `ApplyClipboard` le fait — en pile Selkies
  `ApplyClipboard` est `nil`, donc le badge reste « En attente »). Un échec
  d'`Apply` n'avance pas le hash (comportement actuel conservé).

### 3.3 Chemin KasmVNC

Inchangé : `kasmconfig.Apply` et `clipboard.Apply` lisent uniquement
`clipboardEnabled` ; les nouveaux champs n'ont aucun effet sur cette pile.

## 4. Tests

### 4.1 Backend Go

- `gpo_test.go` : défauts intégrés des cinq champs ; override profil image >
  global > défaut pour chacun (y compris `false` explicite contre défaut
  `true` pour clipboard) ; `hashPolicy` change à chaque champ et reste stable
  sinon.
- `operator_gpo_test.go` : `GET /operator/gpo` expose les quatre champs
  résolus ; `PUT /operator/gpo` écrit chaque combinaison, `null`/omis laisse
  le champ non défini, valeurs non booléennes rejetées (400) ; profil `global`
  relu correctement.
- `agent_handler_test.go` : la réponse heartbeat contient `sessionOptions`
  avec les valeurs résolues pour le profil de la session ; non-régression des
  champs existants.
- `selkiesconfig_test.go` : `renderEnv` écrit les cinq variables selon la
  config ; `desiredHash` change quand une option change ; `Apply` redémarre
  `selkies.service` et pas `vdi-desktop` sur changement de politique ; valeurs
  par défaut quand champs absents.
- `heartbeat` : l'accusé `appliedPolicyHash` est avancé après succès de
  `ApplyKasmConfig` en pile Selkies, pas après échec ; chemin KasmVNC
  inchangé.
- `go test ./... -count=1` PASS.

### 4.2 Frontends

- `make generate-types` ; `npm run build` et `npm run lint` dans
  `portal-operator` (0 nouvelle erreur) ; `npm run build` dans
  `portal-frontend` (types partagés) ; tests existants inchangés.

### 4.3 Recette E2E locale (k3s)

1. Console opérateur : basculer `printingEnabled`, `microphoneEnabled`,
   `webcamEnabled`, `audioEnabled` depuis la page Politiques ; vérifier
   `GET /operator/gpo` et le profil `global`.
2. Session Selkies active : sous ≤ 2 heartbeats, `grep SELKIES_ /etc/vdi/selkies.env`
   montre les nouvelles valeurs, `selkies.service` a redémarré, le PID de
   `startxfce4` est inchangé, la console se reconnecte.
3. `status.appliedPolicyHash` de la session égale le `policyHash` courant
   (badge « Synchronisé »), y compris en pile Selkies.
4. Non-régression KasmVNC : session `VDI_DESKTOP_STACK=kasmvnc`, bascule
   clipboard → comportement existant inchangé.

## 5. Risques et parades

| Risque | Parade |
|---|---|
| Régression du hash de politique (badges « En attente ») | Nouveaux champs inclus dans `hashPolicy`, test dédié + recette E2E §4.3.3 |
| Restart Selkies intempestif sur heartbeat sans changement | Options incluses dans `desiredHash`, `Apply` sans effet si hash inchangé |
| Confusion sur l'effet réel des toggles | Libellé console « capacité effective seulement si la VM/le poste la supporte » ; hors image/KubeVirt |
| Bypass CAP-22 par transferts Selkies | `SELKIES_FILE_TRANSFERS=none` en dur, testé dans `renderEnv` |
| Impact KasmVNC (rollback) | Chemin KasmVNC non modifié, non-régression testée |
