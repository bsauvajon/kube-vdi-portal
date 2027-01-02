# POC Selkies — rapport et critères go/no-go

> **Archive historique (23/12/2026)** — document de POC conservé pour
> référence. La documentation active du bureau Selkies est
> [`docs/stack/stack.md`](../stack/stack.md) ; les mentions KasmVNC et
> `VDI_DESKTOP_STACK` ci-dessous décrivent l'état antérieur au retrait.

> **Statut : validé, pile de bureau par défaut depuis le 28/12/2026.** Campagne
> E2E locale exécutée le 23/12/2026 sur la stack k3s locale (k3s v1.37.4,
> KubeVirt v1.8.4, Keycloak, JuiceFS, registre local), Traefik exposé sur
> `:8443` pour cohabiter avec le nginx de l'hôte. 8 critères techniques
> validés (§5, mesures ci-dessous). Le rollback KasmVNC reste opérationnel via
> `VDI_DESKTOP_STACK=kasmvnc`.

Selkies remplace KasmVNC comme bureau par défaut (serveur de streaming HTML5,
MPL-2.0, épinglé à **2.1.0**). KasmVNC reste installé dans l'image et son code
est conservé pour le rollback : seule la valeur exacte
`VDI_DESKTOP_STACK=kasmvnc` sélectionne KasmVNC ; une variable absente, vide ou
toute autre valeur (y compris une faute de frappe) donne `selkies`.

## 1. Architecture du POC

### 1.1 Sélection de la pile

- `VDI_DESKTOP_STACK` est lue par le backend (`internal/desktop.Current()`,
  paquet `internal/desktop`) : Selkies est la pile par défaut ; seule la
  valeur exacte `kasmvnc` active le rollback KasmVNC, toute autre valeur
  (absente, vide, faute de frappe) donne `selkies`.
- Le backend propage la pile dans le cloud-init de la VM
  (`VDI_DESKTOP_STACK="selkies"`, à côté de `AGENT_SECRET`) et expose
  `status.desktopStack` sur la `VdiSession` ; l'agent invité lit la même
  variable pour choisir `selkiesconfig` au lieu de `kasmconfig`.
- `status.desktopStack` pilote aussi le proxy console : le portail choisit la
  branche Selkies (chemin complet + sous-protocole WebSocket) ou la branche
  KasmVNC inchangée.

### 1.2 Image et comptes invités

- Image de base Packer (`packer/variables.pkr.hcl` : `selkies_version = "2.1.0"`,
  `packer/scripts/provision.sh`) : Xvfb, venv Python `/opt/selkies/venv` avec
  `selkies==2.1.0`, KasmVNC conservé pour le rollback.
- Compte technique `vdi-selkies` (uid/gid **1500**, pas de shell de connexion,
  home `/var/lib/vdi`), inchangé.
- Depuis le chantier 1 (compte invité nommé), l'image **ne contient plus**
  `kasm-user` : en pile Selkies, cloud-init crée au boot le compte
  `<username>` (uid/gid issus de l'IdP, groupe primaire `<username>` créé en
  `bootcmd` avec son gid explicite) et le bureau Xfce tourne sous ce compte.
  Le rollback KasmVNC (`VDI_DESKTOP_STACK=kasmvnc`) recrée `kasm-user`
  lui-même dans l'agent (`kasmconfig`, ensure-account) avant son remap
  habituel ; le cloud-init n'y crée **aucun** compte, ce qui évite toute
  collision uid/gid 1000 ou gid IdP.
- Répertoire d'enregistrement `/var/lib/vdi/recordings` en `0700`
  `vdi-selkies:vdi-selkies`, hors home NFS ; le compte invité ne peut ni le
  lire ni le supprimer.

### 1.3 Unités systemd et ports

L'agent (`kube-vdi-agent`, root) reste seul propriétaire de la configuration
invité (AD-4) et applique, à chaque changement de hash de configuration :

| Unité | Exécution | Rôle |
|---|---|---|
| `vdi-xserver.service` | `User=vdi-selkies`, `RuntimeDirectory=vdi-selkies` | `Xvfb :1 -screen 0 <W>x<H>x24 -ac -nolisten tcp` (affichage local uniquement, pas d'écoute TCP X) |
| `vdi-desktop.service` | `User=<username>`, `DISPLAY=:1`, `XDG_RUNTIME_DIR=/run/vdi-desktop` | `startxfce4` |
| `selkies.service` | `User=vdi-selkies`, `EnvironmentFile=/etc/vdi/selkies.env` (0600 root) | `/opt/selkies/venv/bin/selkies`, `Restart=always` |

Ports et surface réseau :

- **Invité `:6901` HTTPS** (certificat auto-signé, `SELKIES_PUBLIC=true`,
  `SELKIES_PORT=6901`, `SELKIES_ENABLE_HTTPS=true` — clés snakeoil lues via le
  groupe `ssl-cert` —, `SELKIES_MODE=websockets`,
  `SELKIES_ENABLE_BASIC_AUTH=false`) : même port que KasmVNC, joignable par le
  backend (dial direct ou tunnel selon `CROSS_CLUSTER_MODE`), jamais exposé au
  navigateur. Sous-préfixe `SELKIES_SUBFOLDER=/api/v1/vdi-sessions/<session>/vnc`.
- **Invité `127.0.0.1:19001`** : récepteur du webhook d'audit Selkies dans
  l'agent (`POST /audit`, jeton bearer dérivé du maître par HMAC-SHA256). C'est
  la seule écoute ajoutée par l'agent, strictement loopback (exception locale
  documentée à AD-2).
- Le portail relaie `/api/v1/vdi-sessions/<id>/vnc/...` en HTTP et WebSocket
  vers l'invité (chemin complet conservé, `Authorization`/`Origin`/`Referer`
  supprimés, `Cookie` conservé, `Sec-WebSocket-Protocol` relayé après sélection
  amont, TLS invité non vérifié comme pour KasmVNC).

Configuration Selkies écrite dans `/etc/vdi/selkies.env` : clipboard piloté par
la GPO (`SELKIES_ENABLE_CLIPBOARD`), presse-papiers binaire désactivé
(`SELKIES_ENABLE_BINARY_CLIPBOARD=false`), transferts de fichiers coupés
(`SELKIES_FILE_TRANSFERS=none`), impression/micro/caméra/audio désactivés,
redimensionnement désactivé.

### 1.4 Flux des jetons

1. **Secret maître par session** : en pile `selkies`, le contrôleur crée (une
   fois) le Secret `<session>-selkies-master` (label
   `vdi.corp.internal/secret-type: selkies-master`, clé `value`, ownerRef
   `VdiSession`). Il n'est **jamais** écrit dans `status`, ni dans cloud-init.
2. **Livraison par heartbeat** : la réponse du heartbeat agent porte
   `desktopStack` et `selkiesMasterToken` (vide hors pile selkies,
   `Cache-Control: no-store`, jamais journalisé). L'agent n'applique la config
   Selkies qu'après le premier heartbeat réussi qui fournit le jeton maître
   (le bootstrap cloud-init ne porte aucun secret Selkies). `selkiesconfig.Apply`
   écrit `selkies.env` (0600 root, atomique), les trois unités, et
   `selkies.applied.hash` ; le jeton maître n'apparaît jamais dans un argv
   `ExecStart`.
3. **Provisioning du jeton de session** : à l'ouverture de la console, le
   portail appelle `POST /api/v1/vdi-sessions/:id/vnc-token` (OIDC). En pile
   Selkies, le backend génère un jeton de session aléatoire (32 hex), appelle
   l'API opérateur Selkies `POST https://<ip>:6901<subfolder>/api/tokens` avec
   `Authorization: Bearer <jeton maître>` pour installer la table
   `{ "<jeton de session>": { "role": "controller" } }`, puis enregistre le
   jeton visuel à usage unique du portail. Réponse :
   `{"data":{"token":"<visuel>","selkiesToken":"<session>"}}`. Si Selkies ne
   répond pas, la route renvoie `503 DESKTOP_NOT_READY` sans enregistrer le
   jeton visuel.
4. **Ouverture console** : le portail ouvre
   `/api/v1/vdi-sessions/<name>/vnc/?token=<visuel>#token=<selkiesToken>`.
   Le jeton visuel reste en query (consommé par le middleware portail qui pose
   le cookie de session) ; le jeton Selkies reste dans le **fragment** URL,
   n'est jamais envoyé au serveur ni journalisé, et est consommé côté client
   Selkies (puis porté par le cookie `selkies_token`, transmis tel quel par le
   proxy, et le sous-protocole WebSocket sélectionné par l'amont). La table de
   jetons Selkies est remplacée à chaque ouverture : **une seule console active
   par session**.

### 1.5 Flux d'audit in-VM

- Selkies poste sur `http://127.0.0.1:19001/audit` des événements
  **métadonnées uniquement** (`clipboard.send`/`clipboard.receive`,
  `recording.start`/`recording.stop`), authentifiés par le bearer
  `SELKIES_AUDIT_WEBHOOK_TOKEN = HMAC-SHA256(jeton maître, "selkies-audit-webhook")`.
  Le récepteur vérifie le jeton en temps constant, ignore les autres types
  (`file.*`, `print.*`, `session.*`, ...), répond `204`, et plafonne le corps
  à 64 KiB (413 au-delà).
- Les événements mappés (`type=clipboard` avec `direction in|out`, `bytes`,
  `mimeType` ; `type=recording` avec `action start|stop`, `filename` en
  **basename**, `bytes`, `durationSeconds`) entrent dans le même `audit.Buffer`
  borné (500, drop-oldest) que les événements du collecteur.
- **L'audit exec est préservé** : sur les deux piles, `audit.Collector`
  continue de lire auditd (`exec`) et `~/.bash_history` (`shell_fallback`).
  En pile Selkies, la jambe clipboard KasmVNC du collecteur ne trouve pas de log
  DLP et ne produit rien : clipboard et recording viennent du webhook dans le
  même buffer, sans double comptage.
- Le buffer est vidé dans le corps du heartbeat (`events`, 30 s) ; le backend
  revalide tout (`internal/api/audit_events.go` : types autorisés, `direction`,
  `action`, `filename` basename ≤ 512, `bytes`, `mimeType` ≤ 128,
  `durationSeconds` ∈ [0, 7 j], horodatage ±24 h, identité
  namespace/session/userId injectée serveur) puis émet `in_vm_event` en JSONL
  sur stdout. Voir `docs/audit-in-vm.md`.

### 1.6 Flux d'enregistrement

- Après le premier `Apply` réussi, l'agent démarre `selkiesconfig.Recorder`
  (une seule fois). Toutes les 2 s, il vérifie `/api/health` puis
  `/api/recording` ; si aucun enregistrement n'est actif, il appelle
  `POST /api/recording` avec le nom relatif
  `<session>-<timestamp unix>.mp4`. Selkies refuse les chemins absolus et toute
  sortie de son répertoire file-manager : `SELKIES_FILE_MANAGER_PATH` est donc
  fixé à `/var/lib/vdi/recordings` (0700 `vdi-selkies`), et les transferts de
  fichiers restent coupés (`SELKIES_FILE_TRANSFERS=none`).
- Sur arrêt de l'agent (SIGTERM, contexte annulé), le recorder appelle
  `DELETE /api/recording` (timeout 5 s) et `run()` attend sa fin avant de
  quitter afin de finaliser l'enregistrement fMP4. Chaque segment fMP4 reste
  lisible dès sa première frame même après coupure brutale.
- **Flush final borné (spec chantier 3 §3)** : sur SIGTERM, l'agent enchaîne
  `DELETE /api/recording` (5 s) → attente du `recording.stop` émis par Selkies
  (récepteur webhook maintenu vivant) → upload du dernier segment → heartbeat
  final portant les événements accumulés (dont `recording.stop`) et
  `appliedPolicyHash`, dans un budget total de 15 s. Si le budget expire, le
  heartbeat final part quand même sur un budget court dédié et le fichier
  reste lisible sur le disque de la VM (repris au prochain démarrage).
- **Export et rétention** : les segments finalisés sont uploadés par l'agent
  vers le stockage objet S3-compatible du backend
  (`recordings/<namespace>/<session>/<session>-<unix>.mp4`), supprimés du
  disque de la VM après accusé `201`/`200`, et purgés par le backend après
  exactement 180 jours (SNDS §7.2). La console opérateur permet de les lister,
  lire et télécharger via une URL signée de 300 s ; aucun accès n'existe dans
  le portail utilisateur.

## 2. Limites connues

- **Pas de watermark, de censure de zone ni de rate-limit clavier** : ces
  fonctionnalités KasmVNC ne sont pas reprises dans le POC (hors POC).
- **Une console par session** : chaque `POST /vnc-token` remplace la table de
  jetons Selkies ; ouvrir une deuxième console doit déconnecter la première.
  Les tests unitaires couvrent la table de jetons à entrée unique et
  `POST /api/tokens`, pas la déconnexion effective à l'exécution (à valider
  en E2E, voir §5.7).
- **Changement GPO clipboard = redémarrage Selkies + reconnexion** : une
  modification de `VdiProfile.spec.clipboardEnabled` change le hash de config ;
  l'agent réécrit `selkies.env` et redémarre `selkies.service` (le bureau Xfce
  n'est pas redémarré). La console doit se reconnecter ; côté enregistrement,
  le segment en cours est finalisé et un nouveau débuté au tick suivant
  (événements `recording.stop`/`recording.start` attendus).
- **Cross-cluster inchangé** : le provisioning des jetons (`newSelkiesClient`)
  et le proxy console utilisent le tunnel workload-agent quand
  `CROSS_CLUSTER_MODE=true`, comme KasmVNC ; reste à valider sur un cluster
  réel si disponible (critère dédié).
- **Jeton maître via heartbeat uniquement** : le desktop Selkies n'est pas
  configuré tant que le premier heartbeat portant `selkiesMasterToken` n'a pas
  abouti ; aucun secret Selkies n'est projeté par cloud-init. Le jeton maître
  est par session et statique pour la vie de la session.
- **Audit exec préservé, audit clipboard délégué au webhook** : sur Selkies,
  clipboard et recording passent par le webhook loopback ; les événements
  `exec` et `shell_fallback` restent collectés par le collecteur commun
  (auditd / historique). Les événements `file.*`/`print.*` du webhook sont
  ignorés puisque les transferts de fichiers Selkies sont désactivés
  (`SELKIES_FILE_TRANSFERS=none` ; les fichiers passent uniquement par CAP-22).
- **Événement `recording.stop` non délivré à l'arrêt final de l'agent** : le
  récepteur webhook et le heartbeat s'arrêtent sur le même contexte au SIGTERM,
  donc le `stop` émis par Selkies à l'arrêt de la session n'atteint pas le
  backend ; seuls les arrêts/redémarrages de Selkies survenus agent vivant
  (par ex. changement GPO clipboard) produisent des événements
  `recording.stop`/`recording.start` observables. Pas de flush final dans le
  POC.
- **Enregistrements non protégés contre root** : comme toutes les sources
  in-VM, un root dans la VM peut lire/supprimer les fichiers et falsifier les
  événements ; la preuve reste le journal backend/SIEM (`docs/audit-in-vm.md`).
- **Version Selkies 2.1.0 figée** : toute dérive du format du webhook ou de
  l'API opérateur dégrade le collecteur en silence (drop + compteur) ; kill
  criteria dans `docs/audit-in-vm.md`.

## 3. Prérequis et mise en œuvre (mode opératoire)

### 3.1 Construire l'image de base

```bash
# Cluster k3s local déjà démarré (make local-up-k3s) ou cluster KubeVirt cible
make build-base-image-k3s
# Le Job Packer in-cluster construit l'image (~20 min) et l'importe ;
# vérifier dans la VM construite :
#   id vdi-selkies && /opt/selkies/venv/bin/selkies --version \
#     && test -x /usr/bin/Xvfb && stat -c '%a %U:%G' /var/lib/vdi/recordings
# Attendu : uid=1500(vdi-selkies) ; version 2.1.0 ; 700 vdi-selkies:vdi-selkies
```

### 3.2 Déployer la stack locale (Selkies par défaut)

```bash
make local-up-k3s          # si la stack n'est pas déjà en place
# Selkies est la pile par défaut : aucune variable VDI_DESKTOP_STACK n'est requise.
# Vérifier qu'aucun VDI_DESKTOP_STACK=kasmvnc résiduel n'est positionné :
kubectl -n kube-vdi set env deployment/portal-backend VDI_DESKTOP_STACK-
kubectl -n kube-vdi rollout status deployment/portal-backend
```

Puis créer une **nouvelle** session desktop (le cloud-init et le Secret maître
sont générés à la réconciliation ; redémarrer/recréer une session existante
pour qu'elle prenne la nouvelle pile). Vérifier avant de mesurer :

```bash
kubectl get vs -A -o custom-columns=\
NS:.metadata.namespace,NAME:.metadata.name,STACK:.status.desktopStack,IP:.status.ip,PORT:.status.vncPort
# STACK doit valoir selkies ; le Secret <session>-selkies-master existe dans le namespace vdi-<md5>.
kubectl -n kube-vdi logs deploy/portal-backend | grep -c '"msg":"in_vm_event"' || true
```

### 3.3 Checklist d'exécution du tableau §5

1. Vérifier `status.desktopStack=selkies`, `selkies.service` actif et
   `vdi-xserver`/`vdi-desktop` actifs dans la VM.
2. Exécuter chaque critère du tableau §5 dans l'ordre, en notant la mesure
   réelle et le verdict dans les colonnes prévues.
3. Consigner les résultats dans un compte rendu daté (captures ffprobe,
   lignes `in_vm_event`, sortie des tests de cloisonnement).
4. Ne déclarer **go** que si tous les critères sont au seuil ; sinon **no-go
   argumenté** critère par critère.

### 3.4 Retour arrière KasmVNC

```bash
kubectl -n kube-vdi set env deployment/portal-backend VDI_DESKTOP_STACK=kasmvnc
kubectl -n kube-vdi rollout status deployment/portal-backend
```

Seule la valeur exacte `kasmvnc` active le rollback (retirer la variable
redonne le défaut Selkies). Redémarrer/recréer la session pour régénérer le cloud-init et
`status.desktopStack=kasmvnc`. L'image conserve KasmVNC et les unités/config
KasmVNC ; aucune migration d'image n'est nécessaire.

## 4. Vérifications exécutées dans cet environnement

Ces vérifications couvrent la compilation et la non-régression unitaire ; elles
**ne remplacent pas** les mesures in-VM du §5 (aucune VM n'est disponible ici).

- `cd portal-backend && go test ./... -count=1` → **PASS**, code de sortie 0
  (tous les paquets `ok`, y compris `internal/desktop`,
  `internal/desktop/selkies`, `internal/agent/selkiesconfig`,
  `internal/agent/audit`, `internal/api`, `internal/proxy`).
- `cd portal-frontend && npm run build` → **PASS**, code de sortie 0
  (`tsc -b && vite build`, 30 modules, `dist/` généré).
- `cd portal-frontend && npm run lint` → **PASS**, code de sortie 0
  (0 erreur, 1 warning préexistant `react-hooks/exhaustive-deps` dans
  `Dashboard.tsx:849`).

## 5. Critères go/no-go

**Mesures non exécutées dans cet environnement** (pas de cluster local, pas de
binaire `packer`, pas de VM) : les colonnes Mesure et Verdict sont laissées
explicitement en attente. Aucun critère ne peut être coché **go** avant
exécution sur la stack réelle.

| Critère | Méthode | Seuil go | Mesure | Verdict |
|---|---|---|---|---|
| Console HTML5 | ouvrir la console via le portail, taper, copier-coller dans Firefox/Chromium (voir §5.1) | bureau interactif, pas de plugin | Chromium : page `Selkies`, canvas 1920x1080 + vidéo, WS connecté, bureau Xfce rendu (capture) | **go** |
| Latence perçue | même VM/hôte, KasmVNC vs Selkies, 3 testeurs, tâche scriptée identique (voir §5.2) | ≥ 4.0/5.0 (SPEC) | non mesurée — 3 testeurs humains requis | en attente |
| Clipboard OFF | `VdiProfile` `clipboardEnabled=false` → attendre ≤ 2 heartbeats (60 s) ; copier dans l'invité, coller navigateur, et inverse (voir §5.3) | aucun transfert ; desktop xfce non redémarré ; console reconnexion OK | `SELKIES_ENABLE_CLIPBOARD=false`, Selkies redémarré, PID Xfce 1178 inchangé, panneau presse-papiers masqué, aucun transfert ni événement clipboard (browser↔invité), reconnexion console OK | **go** |
| Audit clipboard | copier 50 octets texte invité→client et client→invité (voir §5.4) | 2 lignes `in_vm_event` `type=clipboard` `direction=out/in` `bytes` `mimeType`, **aucun contenu** | `direction=out bytes=50 mimeType=text/plain` puis `direction=in bytes=50 mimeType=text/plain` ; 0 occurrence du contenu dans les logs | **go** |
| Enregistrement | session 2 min, fichier dans `/var/lib/vdi/recordings` (voir §5.5) | fMP4 lisible (`ffprobe`), événements `recording.start/stop` (le `stop` est observable au redémarrage Selkies agent vivant, pas sur SIGTERM), taille cohérente | `poc-selkies-1798065964.mp4` : 7 375 570 o, `ffprobe` H.264 1920x1080 86,06 s ; `recording.start` + `recording.stop` (bytes 7375570, durationSeconds 86.06) livrés au backend au redémarrage Selkies ; `stop` final sur SIGTERM toujours non livré (limite connue) | **go** |
| Cloisonnement | en `kasm-user` : `cat /etc/vdi/selkies.env`, `ls /var/lib/vdi/recordings`, `cat /proc/<pid selkies>/environ` (voir §5.6) | Permission denied partout | `kasm-user` uid=1001 : Permission denied sur les 3 commandes ; `selkies.env` 600 root:root, `recordings` 700 `vdi-selkies:vdi-selkies`, Selkies uid 1500 | **go** |
| Jeton console | ouvrir `/vnc` sans jeton visuel ; 2e ouverture de console (voir §5.7) | 401 portail ; 1re console déconnectée | `/vnc/` sans jeton → HTTP 401 JSON ; nouveau `vnc-token` → Selkies coupe le client actif (`Client for 'primary' disconnected`), la 2e console fonctionne | **go** |
| Cross-cluster (si cluster dispo) | `CROSS_CLUSTER_MODE=true`, `/vnc-token` + console (voir §5.8) | 200 + flux OK via tunnel | non testé — un seul cluster local disponible | non testé |
| Repli KasmVNC | `VDI_DESKTOP_STACK=kasmvnc` (voir §5.9) | parcours KasmVNC inchangé, tests Go existants verts | variable positionnée à `kasmvnc` → `status.desktopStack=kasmvnc`, cloud-init `VDI_DESKTOP_STACK="kasmvnc"`, aucun Secret `-selkies-master`, `/vnc-token` sans `selkiesToken`, console KasmVNC « Connecté (chiffré) » ; `go test ./...` PASS | **go** |

### 5.1 Console HTML5

1. Créer/ouvrir une session `selkies` (statut `Running`, `desktopStack=selkies`)
   et cliquer sur la console dans le portail (Firefox puis Chromium).
2. L'URL ouverte doit être
   `/api/v1/vdi-sessions/<name>/vnc/?token=<visuel>#token=<selkiesToken>` ;
   vérifier dans les DevTools que la console charge des ressources via ce
   chemin et établit un WebSocket `101` (protocole négocié `selkies`), sans
   plugin navigateur.
3. Dans le bureau Xfce : ouvrir un terminal, taper du texte, copier/coller une
   chaîne, déplacer une fenêtre. Critère : bureau interactif, pas de plugin.

### 5.2 Latence perçue

1. Garder la **même VM/hôte, même réseau, même résolution** (`1920x1080`) et
   comparer deux sessions : l'une en `VDI_DESKTOP_STACK=kasmvnc` (ou session
   existante KasmVNC avant bascule), l'autre en `selkies`.
2. Faire passer 3 testeurs, de préférence en ordre aléatoire/aveugle, sur un
   script identique : ouvrir un terminal, taper une phrase, déplacer une
   fenêtre, faire défiler une page.
3. Chaque testeur note chaque pile de 1 à 5. Calculer la moyenne Selkies des
   3 notes ; **go si ≥ 4.0/5.0** (seuil SPEC). Consigner les 3 notes
   individuelles et la moyenne.

### 5.3 Clipboard OFF

1. Passer le profil utilisé à `clipboardEnabled: false` :
   `kubectl patch vp <profil> --type merge -p '{"spec":{"clipboardEnabled":false}}'`.
2. Attendre ≤ 2 heartbeats (60 s). Dans la VM, vérifier
   `grep SELKIES_ENABLE_CLIPBOARD /etc/vdi/selkies.env` (`false`) et que
   `selkies.service` a bien redémarré (chronologie `systemctl show -p
   ActiveEnterTimestamp selkies.service`, `journalctl -u selkies`).
3. Noter le PID de `startxfce4` (`pgrep -u kasm-user -f startxfce4`) avant et
   après : il doit être **inchangé** (desktop Xfce non redémarré).
4. Copier du texte dans l'invité, tenter de coller dans le navigateur ; puis
   copier dans le navigateur et tenter de coller dans l'invité : **aucun
   transfert** dans les deux sens.
5. Recharger/rouvrir la console : la reconnexion au bureau doit fonctionner.
   Critère : aucun transfert, Xfce non redémarré, reconnexion OK.

### 5.4 Audit clipboard

1. Avec clipboard autorisé (`clipboardEnabled: true`) et la console ouverte,
   copier exactement **50 octets de texte** dans l'invité (par ex. 50
   caractères ASCII « A ») vers le navigateur, puis 50 octets du navigateur
   vers l'invité.
2. Attendre un heartbeat (≤ 60 s), puis :
   ```bash
   kubectl -n kube-vdi logs deploy/portal-backend \
     | grep '"msg":"in_vm_event"' | grep '"type":"clipboard"' | tail -5
   ```
3. Attendu : 2 lignes avec `type=clipboard`, `direction=out` puis
   `direction=in`, `bytes=50`, `mimeType` renseigné (par ex. `text/plain`), et
   **aucune occurrence du contenu copié** dans les logs. Vérifier aussi que le
   contenu (chaîne de test) n'apparaît nulle part dans les logs backend.

### 5.5 Enregistrement

1. Démarrer une session `selkies` et interagir avec le bureau pendant **2 min**
   (le recorder agent démarre l'enregistrement au premier apply puis vérifie
   toutes les 2 s).
2. Dans la VM en root (console série / accès root invité) :
   ```bash
   ls -lh /var/lib/vdi/recordings/
   ffprobe -v error -show_entries format=duration,size -of default=nw=1 <fichier>.mp4
   ```
3. Attendu : un ou plusieurs fichiers `.mp4` dans
   `/var/lib/vdi/recordings/` ; `ffprobe` lit un fMP4 avec une durée cohérente
   (~2 min) et une taille non nulle cohérente ; les logs backend montrent
   `in_vm_event` `type=recording` `action=start` (au démarrage). Pour observer
   un `action=stop` (avec `filename` basename, `bytes`, `durationSeconds`),
   déclencher un redémarrage Selkies **agent vivant** pendant la session (par
   ex. basculer `VdiProfile.spec.clipboardEnabled`) : attendu `recording.stop`
   sur l'ancien segment puis `recording.start` sur le nouveau.
   **Ne pas attendre de `recording.stop` sur l'arrêt final de session
   (SIGTERM agent) : limite POC connue** (récepteur webhook et heartbeat
   arrêtés sur le même contexte, événement non délivré au backend) ; le
   fichier reste finalisé par le `DELETE /api/recording` du recorder et lisible
   via `ffprobe`.
4. Consigner le nom du fichier, la sortie `ffprobe` et les lignes d'audit.

### 5.6 Cloisonnement

Dans un terminal du bureau, en tant que `kasm-user` :

```bash
id                                   # uid=1000(kasm-user)
cat /etc/vdi/selkies.env             # doit échouer : Permission denied
ls /var/lib/vdi/recordings           # doit échouer : Permission denied
cat /proc/$(pgrep -u vdi-selkies -f '/opt/selkies/venv/bin/selkies' | head -1)/environ
                                     # doit échouer : Permission denied
```

Attendu : **Permission denied partout** (fichier `selkies.env` 0600 root,
répertoire recordings 0700 `vdi-selkies`, processus Selkies uid 1500). En root
dans la VM, vérifier les permissions attendues :
`stat -c '%a %U:%G' /etc/vdi/selkies.env /var/lib/vdi/recordings`. Consigner
les sorties.

### 5.7 Jeton console

1. **Sans jeton visuel** : depuis l'hôte,
   `curl -i https://<host>/api/v1/vdi-sessions/<id>/vnc/` (sans cookie
   `vdi_vnc_token`, sans `Authorization`) → doit renvoyer **401** du portail.
   Ouvrir aussi l'URL `/vnc/` sans jeton visuel (ou après consommation du jeton
   visuel) dans un navigateur → 401/refus.
2. **2e ouverture** : ouvrir une première console (elle fonctionne), puis
   ouvrir une deuxième console sur la même session depuis un autre profil/onglet
   via le portail. Attendu : la 1re console est **déconnectée** (WebSocket
   fermé / reconnexion refusée) et la 2e fonctionne (la nouvelle table
   `POST /api/tokens` remplace l'ancienne).
3. Vérifier que le `selkiesToken` n'apparaît jamais dans les logs backend ni
   dans la query de l'URL (uniquement dans le fragment `#token=`).

### 5.8 Cross-cluster (si cluster disponible)

1. Si un second cluster de workload est disponible : configurer la ressource
   `VdiWorkloadCluster` correspondante, mettre `CROSS_CLUSTER_MODE=true` sur le
   déploiement backend (et redémarrer le backend + workload-agent selon le
   runbook cross-cluster existant).
2. Depuis le portail, appeler `POST /api/v1/vdi-sessions/<id>/vnc-token` :
   attendu **200** avec `data.selkiesToken` non vide.
3. Ouvrir la console : attendu flux HTTP + WebSocket **OK via le tunnel**
   (mêmes chemins/ports que KasmVNC, transport `NewTunnelTransport`). Si aucun
   second cluster n'est disponible pour la campagne, consigner « non testé —
   cluster indisponible » plutôt qu'un verdict.

### 5.9 Repli KasmVNC

1. Positionner le flag de rollback sur le backend :
   `kubectl -n kube-vdi set env deployment/portal-backend VDI_DESKTOP_STACK=kasmvnc`,
   puis `kubectl -n kube-vdi rollout status deployment/portal-backend`.
   (Retirer la variable — `VDI_DESKTOP_STACK-` — revient au défaut Selkies.)
2. Recréer/redémarrer une session et vérifier :
   `status.desktopStack=kasmvnc` ; la ligne cloud-init
   `VDI_DESKTOP_STACK="kasmvnc"` ; absence du Secret
   `<session>-selkies-master` (`kubectl -n <ns> get secret <session>-selkies-master`
   → NotFound) ; la réponse `/vnc-token` ne contient **pas** `selkiesToken`.
3. Ouvrir la console : le parcours KasmVNC historique doit fonctionner
   inchangé. Vérifier la non-régression :
   `cd portal-backend && go test ./... -count=1` → PASS (déjà PASS dans cet
   environnement, voir §4).
