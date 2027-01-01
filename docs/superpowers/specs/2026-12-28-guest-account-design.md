# Spec — Compte utilisateur invité nommé (chantier 1)

> Statut : validé par Brice le 28/12/2026 (brainstorming), prêt pour plan
> d'implémentation. Périmètre : pile **Selkies** uniquement ; le chemin KasmVNC
> reste fonctionnel jusqu'au chantier final de retrait.

## 1. Contexte et objectif

Aujourd'hui, toutes les VM de session ouvrent un compte générique
`kasm-user` (uid/gid 1000 dans l'image), remappé à chaud par l'agent
(`usermod`/`groupmod` via `posixuser.RemapUser`) vers `spec.posixUid/Gid` —
lui-même issu des claims Keycloak `uid_number`/`gid_number`. Le nom `kasm-user`
est codé en dur dans les unités systemd, les détecteurs d'activité, les chemins
`/home/kasm-user/.Xauthority` et `/run/kasm-desktop`. Le compte ne correspond
donc jamais à l'utilisateur réel, et le remap au boot est une source de course
(`usermod: user kasm-user is currently used by process`). Côté batch, le VMI
headless exécute `runuser -u #<uid>` sans qu'aucun compte correspondant n'existe
dans l'image.

**Objectif** : dans une VM de session (desktop ou batch), le compte utilisateur
porte le nom de login réel de l'utilisateur (`spec.username`), avec son uid/gid
unique issus de l'IdP, pour toute la vie de la VM.

**Non-objectifs / hors périmètre** :
- compte technique `vdi-selkies` (uid/gid 1500, Xvfb/Selkies, enregistrements) :
  inchangé ;
- retrait de KasmVNC, de `VDI_DESKTOP_STACK`, de `kasmconfig`, `posixuser`,
  `clipboard` : chantier final ultérieur ;
- gestion de la configuration des sessions (GPO + préférences utilisateur NFS) :
  chantier 2 ;
- gestion des enregistrements : chantier 3 ;
- unicité de `username` entre utilisateurs IdP : précondition déjà portée par
  le home NFS `/users/<username>` et par l'IdP (username unique Keycloak).

## 2. Décisions de conception

1. **Source unique d'identité** : `spec.username` + `spec.posixUid`/`posixGid`
   de la `VdiSession` (et de la `VdiBatchJob`). Le cloud-init et l'agent
   dérivent la même identité de ces champs ; aucun nouveau champ heartbeat.
2. **Compte créé par cloud-init au boot** : nom `<username>`, uid/gid du spec,
   home `/home/<username>` (recouvert par le montage NFS), shell `/bin/bash`,
   groupe primaire `<username>` de gid `<gid>`, mot de passe verrouillé, aucun
   privilège sudo. Le gid est fixé par une ligne `bootcmd` (`groupadd --gid`),
   cloud-init ne sachant pas créer un groupe à gid imposé (cf. §3.2).
3. **Image sans `kasm-user`** : `packer/scripts/provision.sh` ne crée plus
   `kasm-user` ; le chemin KasmVNC (`kasmconfig`) crée le compte à la volée s'il
   manque avant son remap, ce qui préserve le rollback sans collision d'uid
   (notamment le fallback 1000) et sans suppression de compte au boot.
4. **Batch aligné sur desktop** : le VMI headless crée le même compte
   `<username>` avec les mêmes uid/gid ; son unité passe de
   `runuser -u #<uid>` à `runuser -u <username>`.
5. **Identité immuable au boot** : plus aucun `usermod`/`groupmod`/`pkill` à
   chaud en pile Selkies. L'agent **vérifie** (`getent passwd`) que le compte
   correspond exactement à l'uid/gid/home attendus et échoue explicitement
   sinon (aucune écriture de configuration). Changer d'identité = recréer la VM
   (nouveau cloud-init).
6. **Séparation des secrets** : les secrets agent (`AGENT_SECRET`,
   `VDI_VNC_TOKEN`, …) vivent dans `/etc/vdi/agent.env` (`0600 root:root`,
   `EnvironmentFile` de l'unité agent) ; l'utilisateur ne lit que ses propres
   variables et secrets dans `/etc/vdi-env` (`0600 <username>:<username>`).
7. **Validation fail-closed des noms/uid réservés** côté API (session et batch)
   et re-vérifiée côté contrôleur avant création du VMI.

## 3. Design détaillé

### 3.1 Identité et validation

- `VdiSessionSpec` (Go, `pkg/apis/vdi/v1alpha1/types.go`) gagne
  `Username string \`json:"username,omitempty"\`` — le champ existe déjà dans
  `deploy/crds/vdisessions.yaml` et dans `VdiBatchJobSpec`. `make generate-types`
  régénère `portal-frontend/src/types/shared.ts` et
  `portal-operator/src/types/shared.ts`.
- Résolution du username (comportement existant conservé) : `spec.username`,
  sinon `security.SanitizeUsername(spec.user)`, sinon `"user"` — puis validation
  ci-dessous. La règle `^[a-z][a-z0-9_-]{0,31}$` (déjà appliquée par
  `SanitizeUsername`) est la seule acceptée pour un compte POSIX.
- **Noms réservés refusés** : `root`, `daemon`, `bin`, `sys`, `sync`, `games`,
  `man`, `lp`, `mail`, `news`, `uucp`, `proxy`, `www-data`, `backup`, `list`,
  `irc`, `_apt`, `nobody`, `messagebus`, `sshd`, `systemd-network`,
  `systemd-timesync`, `systemd-resolve`, `systemd-coredump`, `tss`, `uuidd`,
  `tcpdump`, `pollinate`, `ntp`, `debian`, `kasm-user`, `vdi-selkies`, ainsi
  que tout nom commençant par `_` ou `systemd-`.
- **uid/gid réservés refusés** : hors plage `1000..59999`, ou égal à `1500`
  (`vdi-selkies`) ou `1600` (`debian`). Le fallback 1000 reste accepté (mode
  local sans claims Keycloak) : l'image ne contient plus de compte à uid 1000.
- Emplacements de validation :
  - création de session (`internal/api`, handler des `VdiSession`) et création
    de job batch : réponse `400` avec message explicite ;
  - contrôleur (`ReconcileSession`, réconciliation batch) : re-vérification en
    défense en profondeur ; en cas de violation, le VMI n'est pas créé et la
    session passe en `Error` avec `warningMessage` explicite.

### 3.2 Cloud-init desktop

- `CloudInitConfig` (Go) gagne la section `users` nécessaire : un utilisateur
  `<username>` avec `uid`, `primary_group: <username>` (le groupe porte le
  même nom que le compte), `homedir: /home/<username>`,
  `shell: /bin/bash`, `lock_passwd: true`, `no_create_home: true`, sans
  `sudo`. La création du home local est désactivée : le home NFS est déjà
  créé et chowné `uid:gid`
  par `EnsureUserHomeDir` côté backend, cloud-init ne doit ni le recréer ni
  copier de squelette dedans.
- **Le groupe primaire est créé hors du module `groups`** : cloud-init n'a
  pas de clé `gid` (ni dans `groups`, ni dans `users`) et son module
  `groups` appelle `groupadd <name>` sans `-g`, donc il ne peut pas fixer de
  gid. Le groupe est créé avec son gid explicite en stage `init`, avant le
  module `users_groups` : `bootcmd` contient une entrée qui vérifie le gid
  existant (`getent group <username>`) puis `groupadd --gid <gid> <username>`
  (idempotent, `bootcmd` s'exécutant à chaque boot ; un gid divergent fait
  échouer le bootcmd avec un message explicite plutôt que de laisser une
  identité fausse), puis l'utilisateur est lié par nom via
  `primary_group: <username>`.
  - **Cette entrée est la PREMIÈRE de `bootcmd`** : `cc_bootcmd` concatène
    toute la liste en UN script `/bin/sh`, donc toute entrée placée après un
    bloc qui contient `exit` devient inatteignable. Le bloc DNS
    (`clusterLocalResolvedFix`) est en outre enveloppé dans un sous-shell
    `( … )` pour que ses `exit 0` ne terminent jamais le script.
- `write_files` :
  - `/etc/vdi/agent.env` (`0600 root:root`) : `AGENT_SECRET`, `VDI_VNC_TOKEN`,
    `VDI_SESSION_NAMESPACE`, `VDI_SESSION_NAME`, `VDI_API_BASE`,
    `VDI_USER_ID`, `VDI_USERNAME`, `VDI_DESKTOP_STACK`, `HOME_MOUNT_PATH`.
  - `/etc/vdi-env` (`0600 <username>:<username>`) : `HOME_MOUNT_PATH`,
    `VDI_USERNAME`, et uniquement les variables d'environnement de type secret
    utilisateur (`vdi.corp.internal/secret-key-type: env`).
  - `/etc/profile.d/vdi-env.sh` (`0644 root:root`, non différé) : le
    **consommateur** de `/etc/vdi-env`, pour les shells de login (et, via un
    hook `runcmd` append-only et idempotent dans `/etc/bash.bashrc`, pour les
    shells bash **non-login** qu'ouvre `xfce4-terminal`). Sans lui les secrets
    `secret-key-type: env` seraient inertes. Il ne référence jamais
    `/etc/vdi/agent.env` : `AGENT_SECRET` reste hors de l'environnement
    utilisateur. Deux garde-fous :
    - il **parse** le fichier au lieu de le sourcer (les valeurs sont des
      secrets choisis par l'utilisateur : une valeur contenant `$(…)` ne doit
      jamais s'exécuter dans ses shells) ;
    - il vérifie l'**ownership** (`id -u` = `stat -c %u /etc/vdi-env`), pas la
      seule lisibilité : root passe `[ -r ]` sur n'importe quel fichier, donc un
      garde de lisibilité seul exporterait les secrets de l'utilisateur dans
      chaque shell de login root. Il ne contient ni `return` ni `exit` — il est
      sourcé, et en sortir tuerait le shell.
  - fichiers secrets (`/run/secrets/<nom>`) : `0400 <username>:<username>`.
  - Le groupe s'écrit **par nom** : `write_files` résout les deux moitiés de
    `owner` via `getpwnam`/`getgrnam`, donc `<username>:<gid numérique>`
    fait échouer tout le module. Le gid effectif reste bien `<gid>` (le
    groupe `<username>` a été créé avec ce gid).
  - Les entrées owned par l'utilisateur portent `defer: true` : `write_files`
    s'exécute avant `users_groups` au stage `init`, l'écriture est donc
    reportée au stage `final`.
- **Périmètre Selkies uniquement** : sur le rollback KasmVNC
  (`VDI_DESKTOP_STACK=kasmvnc`), le cloud-init desktop ne crée **aucun**
  compte — ni `bootcmd` `groupadd`, ni section `users` — et aucune entrée
  `write_files` n'est owned par `<username>` (elles retombent sur
  `root:root` sans `defer`, puis sont rechownées `PosixUID:PosixGID` par
  `kasmconfig.Apply`, voir §3.4). `kasmconfig` crée et remappe `kasm-user`
  lui-même ; un compte cloud-init à uid/gid 1000 (fallback local) ou au gid
  IdP rendrait `groupadd -g 1000 kasm-user` / `groupmod -g <gid> kasm-user`
  impossibles et casserait le rollback.
- L'unité `kube-vdi-agent.service` lit `EnvironmentFile=/etc/vdi/agent.env`
  au lieu de `/etc/vdi-env`. Le `-` (fichier optionnel) n'est **pas** utilisé
  sur l'unité desktop : le fichier est écrit par le même cloud-init, son
  absence est un bootstrap cassé et l'agent doit échouer bruyamment plutôt que
  de démarrer sans `AGENT_SECRET` et boucler sur des 401.
- `runcmd` ne fait plus `chown kasm-user` ; /etc/vdi-env et /run/secrets sont
  déjà portés par `write_files` avec le bon owner.
- Plus aucune référence à `kasm-user` dans le cloud-init desktop en pile
  Selkies.

### 3.3 Cloud-init batch

- Même création de compte `<username>` (bootcmd `groupadd --gid` **en première
  entrée** + `users` avec `primary_group`, uid/gid du spec, home
  `/home/<username>`, shell `/bin/bash`, `lock_passwd: true`).
- Même séparation des fichiers : `/etc/vdi/agent.env` (`0600 root:root`, avec
  `VDI_BATCH_MODE=true`, `VDI_BATCH_LOG_PATH`, …), `/etc/vdi-env`
  (`0600 <username>:<username>`, variables utilisateur uniquement) et le
  consommateur `/etc/profile.d/vdi-env.sh` (`0644 root:root`).
- **Le batch crée son compte quel que soit le stack du backend** : aucun
  `VDI_DESKTOP_STACK` n'est projeté vers un VMI headless
  (`batchEnvLines` ne le porte pas) et l'agent n'y branche aucune jambe
  `kasmconfig` (mode batch) — rien n'y crée ni ne remappe donc `kasm-user`, et
  la collision uid/gid 1000 que le chemin desktop doit éviter ne peut pas
  exister. Le `runuser -u <username>` du job exige, lui, que le compte existe.
- `kube-vdi-batch.service` : **aucun `EnvironmentFile`**, et
  `ExecStart=/usr/sbin/runuser -u <username> -- /opt/vdi/batch-entrypoint.sh`.
  `runuser -u` sans `--login` ne nettoie pas l'environnement (il ne pose que
  HOME/SHELL/USER/LOGNAME par-dessus l'environnement hérité), donc un
  `EnvironmentFile` sur cette unité transmettrait `AGENT_SECRET` au job non
  privilégié, lisible via `/proc/self/environ`. `runuser -l -u` n'est pas une
  alternative : util-linux rejette `--login` combiné à `--user`. L'entrypoint
  n'a besoin d'aucune de ces variables (job dir, log, sentinelle et chemin de
  commande sont bakés dans le script).
- `batchEnvLines` et le contrôleur batch transmettent `spec.Username` (déjà
  présent dans la CRD) et appliquent la même validation noms/uid réservés.

### 3.4 Image de base et compatibilité KasmVNC

- `packer/scripts/provision.sh` : suppression de
  `useradd -m -s /bin/bash -u 1000 kasm-user` et du
  `usermod -aG ssl-cert kasm-user`. `vdi-selkies` (1500) et le groupe
  `ssl-cert` pour lui restent inchangés.
- `internal/agent/kasmconfig` (pile KasmVNC uniquement) : avant le remap,
  ensure-account idempotent — si `getent passwd kasm-user` échoue, créer le
  groupe et le compte `kasm-user` (uid/gid 1000, home `/home/kasm-user`,
  shell `/bin/bash`, `ssl-cert`) puis poursuivre le remap existant. Le
  comportement KasmVNC est inchangé par ailleurs.
  - **Ordre hash / ensure-account (arbitrage)** : l'ensure-account reste
    **après** le court-circuit de hash. Une config déjà appliquée doit rester
    un vrai no-op (aucune sonde de compte, aucun `groupadd`/`useradd`, aucun
    restart), sinon chaque heartbeat risquerait d'interrompre une session VNC
    active. Contrepartie assumée : un compte supprimé hors bande après une
    application réussie n'est **pas** recréé tant que la config ne dérive
    pas ; le remap échoue alors explicitement à la prochaine dérive au lieu de
    recréer silencieusement un compte.
  - Une collision uid/gid 1000 (un autre groupe ou compte occupe déjà l'id)
    produit une erreur contextualisée nommant la commande, l'id en cause et
    le contrat de l'image, plutôt qu'un code de retour brut.
  - **Ownership des secrets utilisateur** : sur le rollback, en l'absence de
    compte `<username>` (§3.2), cloud-init écrit `/etc/vdi-env` et
    `/run/secrets/*` en `root:root`. Après le remap, `kasmconfig.Apply`
    chowne `/etc/vdi-env` (s'il existe) et chaque entrée de `/run/secrets/*`
    vers `PosixUID:PosixGID` (les modes `0600`/`0400` posés par cloud-init
    sont conservés) — best-effort sur absence, erreur propagée sinon, avant
    l'écriture du marqueur de hash. Sans cela, `kasm-user` (remappé sur
    l'identité IdP) ne pourrait lire ni les variables d'environnement ni les
    secrets fichiers de l'utilisateur, régression par rapport à la base où
    `runcmd` les chownait à `kasm-user`.

### 3.5 Agent et unités systemd (pile Selkies)

- `selkiesconfig.Config` gagne `Username string` ; `cmd/kube-vdi-agent` le
  remplit depuis `VDI_USERNAME` (déjà lu pour `homeDir`). En pile Selkies,
  `VDI_USERNAME` est obligatoire et aucun fallback `kasm-user` n'est appliqué
  (une session legacy sans compte `<username>` échoue explicitement, voir
  §3.8). Le fallback `kasm-user` reste réservé au chemin KasmVNC et aux
  détecteurs d'activité hors Selkies.
- `selkiesconfig.Apply` :
  - supprime l'appel à `posixuser.RemapUser` ;
  - vérifie via `getent passwd <username>` (seam testable) que uid ==
    `cfg.PosixUID`, gid == `cfg.PosixGID`, home == `cfg.HomeDir` ; en cas
    d'absence ou d'écart, retourne une erreur explicite **sans** écrire
    `selkies.env`, les unités ni le marqueur de hash ;
  - `desiredHash` inclut `Username` (avec uid/gid/home/résolution/master/clipboard).
- `vdi-desktop.service` : `User=<username>` (groupe primaire = groupe
  `<username>`), description `VDI Xfce desktop (<username>)`,
  `RuntimeDirectory=vdi-desktop`, `Environment=XDG_RUNTIME_DIR=/run/vdi-desktop`.
  `vdi-xserver.service` et `selkies.service` restent `User=vdi-selkies`.
- `activity/detectors.go` : `.Xauthority` par défaut =
  `/home/<username>/.Xauthority` et `sudo -u <compte>` pour `tmux`/`screen`.
  `activity.Config` porte deux champs : `Username` (injecté depuis
  `VDI_USERNAME`, fallback `kasm-user`, pilote le `.Xauthority`) et
  `SudoAccount` (le compte sous lequel le desktop tourne réellement ; vide =
  `Username`). En pile KasmVNC le desktop tourne en `kasm-user` alors qu'aucun
  compte `<username>` n'existe sur l'invité : `SudoAccount` y vaut `kasm-user`
  et `Username` reste l'identité du home, sinon le signal « terminal » serait
  silencieusement désactivé.
- `gitcred` et `selkiesconfig` continuent de chowner avec `PosixUID`/`PosixGID` ;
  `/run/vdi` reste possédé par `uid:gid`.

### 3.6 Séparation des secrets (détail des variables)

| Fichier | Owner / mode | Contenu |
|---|---|---|
| `/etc/vdi/agent.env` | `root:root` `0600` | `AGENT_SECRET`, `VDI_VNC_TOKEN`, `VDI_SESSION_NAMESPACE`, `VDI_SESSION_NAME`, `VDI_API_BASE`, `VDI_USER_ID`, `VDI_USERNAME`, `VDI_DESKTOP_STACK`, `HOME_MOUNT_PATH`, et en batch `VDI_BATCH_MODE`, `VDI_BATCH_LOG_PATH` |
| `/etc/vdi-env` | `<username>:<username>` `0600` | `HOME_MOUNT_PATH`, `VDI_USERNAME`, variables d'env des secrets utilisateur (`secret-key-type: env`) |
| `/etc/profile.d/vdi-env.sh` | `root:root` `0644` | le consommateur de `/etc/vdi-env` : il le **parse** (jamais de `source`) sous garde `[ -r /etc/vdi-env ]` **et** d'ownership (`id -u` = `stat -c %u`), pour les shells de login et les bash non-login. Ne référence jamais `agent.env` |
| `/etc/vdi/selkies.env` | `root:root` `0600` | inchangé (master token Selkies, webhook d'audit) |
| `/run/secrets/<nom>` | `<username>:<username>` `0400` | secrets fichiers utilisateur (inchangé, owner dynamique) |

Le groupe s'écrit par **nom** (`<username>:<username>`) et non par gid
numérique : `write_files` le résout via `getgrnam`. Le gid effectif reste
`<gid>` puisque le groupe `<username>` est créé avec ce gid en bootcmd.

L'unité `kube-vdi-agent.service` (desktop et batch : c'est la même, partagée)
lit `EnvironmentFile=/etc/vdi/agent.env` sans `-` ; l'unité de job
`kube-vdi-batch.service` n'en déclare aucune (voir §3.3). Le fichier
`/etc/vdi/` est créé par cloud-init (`0755 root:root`).

### 3.7 Types et frontend

- Ajout de `Username` à `VdiSessionSpec` (Go) ; `make generate-types` met à
  jour `shared.ts` dans `portal-frontend` et `portal-operator`.
- Aucun changement fonctionnel UI dans ce chantier (le champ reste optionnel
  côté affichage).

### 3.8 Migration et compatibilité

- Les sessions existantes gardent leur cloud-init et leur binaire agent
  figés : aucune migration en place. Une session recréée/redémarrée avec le
  nouveau contrôleur reçoit le nouveau cloud-init et le nouveau compte.
- Les homes NFS ne bougent pas : `/users/<username>` est déjà chowné
  `uid:gid` par `EnsureUserHomeDir`.
- Compatibilité de lecture : si une session Selkies ancienne (cloud-init
  sans compte `<username>`, contient encore `kasm-user`) fait tourner le
  nouveau binaire agent, `Apply` échoue en erreur explicite `identity mismatch`
  (fail-safe : la dernière config connue reste appliquée, aucun `usermod`) ;
  la correction passe par un restart/recréation de session.
- Rollback KasmVNC : une session créée avec `VDI_DESKTOP_STACK=kasmvnc` garde
  `kasm-user` (créé dynamiquement par `kasmconfig`, remap inchangé) et les
  unités/config KasmVNC actuelles. Le cloud-init desktop n'y crée **aucun**
  compte ni groupe `<username>` (§3.2), et l'agent y sonde `kasm-user` pour
  l'activité terminale (§3.5) — sans ces deux garde-fous, le rollback
  casserait sur une collision uid/gid 1000 ou gid IdP, ou sur un détecteur
  pointant un compte inexistant.

## 4. Tests et recette

### 4.1 Tests unitaires Go (obligatoires, sans cluster)

- **Validation identité** : noms réservés et uid/gid réservés refusés
  (session + batch, API + contrôleur) ; nom valide accepté ; fallback
  `spec.username` vide.
- **Cloud-init desktop** (`session_controller_test.go`, `guest_identity_test.go`) :
  le YAML contient le `bootcmd` `groupadd --gid <gid> <username>` et
  l'utilisateur `<username>` avec l'uid/home/shell attendus et
  `primary_group: <username>`, `write_files` `/etc/vdi/agent.env`
  `0600 root:root` et `/etc/vdi-env` `0600 <username>:<username>`, aucun
  `kasm-user`, `EnvironmentFile=/etc/vdi/agent.env` (sans `-`) sur le service
  agent, `/run/secrets` possédé par `<username>`.
- **Garde-fou cloud-init** (`cloudinit_schema_test.go`) : le userData desktop,
  batch **et kasmvnc** réellement émis est validé par
  `cloud-init schema --config-file` (test skippé proprement si le binaire est
  absent), et la forme est assertée indépendamment du binaire (aucune section
  `groups`, aucune clé `gid` sur l'utilisateur, `primary_group`, `bootcmd`
  `groupadd --gid`, owner `<user>:<user>`, `defer: true` sur **toutes** les
  entrées owned par l'utilisateur — desktop et batch).
  - Ce que ce garde-fou ne couvre **pas** : `cloud-init schema` valide le
    schéma, pas la sémantique de `owner` — un owner à moitié numérique
    (`brice:1001`) est accepté par le schéma et n'échoue qu'au runtime, dans
    `util.chownbyname`. C'est l'assertion littérale `owner: brice:brice` (et
    l'absence de `owner: brice:1001`) qui protège la régression, et seulement
    pour le username de la fixture.
- **Garde-fou bootcmd** (`bootcmd_exec_test.go`) : le `bootcmd` émis est
  shellifié comme le fait `cc_bootcmd` (en-tête `#!/bin/sh` + entrées
  concaténées) puis **réellement exécuté** avec `/bin/sh` et un `PATH` factice
  qui journalise les appels : `groupadd --gid` doit être atteint même quand le
  bloc DNS sort en `exit 0` (resolvectl absent, ou resolver introuvable), un
  groupe déjà présent doit être un no-op, et un gid divergent doit faire
  échouer le bootcmd avec un message actionnable. `sh -n` valide en plus la
  syntaxe des trois payloads.
- **Cloud-init batch** (`batch_cloudinit_test.go`) : même compte créé, unité
  `runuser -u <username>`, **aucun** `EnvironmentFile` (le job ne doit pas
  voir `AGENT_SECRET`).
- **`selkiesconfig`** : `writeUnits` rend `User=<username>` dans
  `vdi-desktop.service` et `User=vdi-selkies` dans les deux autres ; `Apply`
  échoue sans écrire fichier/unité/hash si `getent` échoue ou diffère
  (uid/gid/home) ; `desiredHash` change quand `Username` change ; chemin
  nominal avec compte conforme écrit tout.
- **`kasmconfig`** : ensure-account crée groupe + compte `kasm-user` si absents,
  no-op si présents ; une collision uid/gid 1000 produit une erreur explicite
  nommant la commande et l'id en cause ; le remap au gid IdP (1001) passe sans
  contender ; tests existants du remap inchangés.
- **Activity** : détecteur utilisateur `<username>` (`XAUTHORITY`),
  `sudo -u <SudoAccount>` et fallback `kasm-user` hors Selkies — argv asserted
  via un seam d'exec, y compris le cas « home `<username>` + desktop
  `kasm-user` » du rollback.
- **Agent** : `loadConfig` exige `VDI_USERNAME` en pile Selkies ; le binaire
  propage `Username` à `selkiesconfig` (asserté via un seam sur `Apply`) et
  `activity`, et `SudoAccount = kasm-user` en pile KasmVNC.
- **Périmètre du compte (C7)** : un test de réconciliation
  (`TestReconcileSession_KasmVNCStackCreatesNoGuestAccount`) assert qu'une
  session `VDI_DESKTOP_STACK=kasmvnc` n'émet ni `users:` ni `groupadd --gid`
  ni aucune entrée owned par `<username>`, tout en conservant le reste du
  bootstrap.
- **`go test ./... -count=1`** PASS et `make generate-types` idempotent ;
  si types touchés `npm run build` dans `portal-frontend` et `portal-operator`.

### 4.2 Recette E2E locale (k3s + VM)

1. Reconstruire l'image de base (`make build-base-image-k3s`) et vérifier
   l'absence de compte `kasm-user` dans l'image (`id kasm-user` échoue),
   `vdi-selkies` en 1500 toujours présent.
2. Créer une session Selkies avec un utilisateur Keycloak à uid 1001
   (ex. `thomas`) : dans la VM, `id` affiche `uid=1001(<username>)`, `whoami`
   et le prompt affichent `<username>` ; `/home/<username>` est le home NFS
   persistant (fichier créé puis recréation de session → présent) ; Xfce et
   console Selkies fonctionnels ; `systemctl show vdi-desktop -p User` vaut
   `<username>`.
3. Cloisonnement : en `<username>`, `cat /etc/vdi/agent.env` et
   `cat /proc/<pid agent>/environ` → Permission denied ; `cat /etc/vdi-env`
   et `ls /run/secrets` → accessibles à l'utilisateur ; en root :
   `stat -c '%a %U:%G' /etc/vdi/agent.env /etc/vdi-env`. Un shell de **login**
   en `<username>` doit exporter les variables de `/etc/vdi-env`
   (`/etc/profile.d/vdi-env.sh`) ; en root, `sh -lc 'echo $API_TOKEN'` doit
   rester vide.
4. Enregistrements : `ls /var/lib/vdi/recordings` en `vdi-selkies` (inchangé,
   refusé à `<username>`).
5. Batch : lancer un `VdiBatchJob` pour le même utilisateur, vérifier que la
   commande s'exécute en `<username>` (écrire `id > /home/<username>/batch-id`
   et lire le fichier NFS), et que le job n'a pas accès à `AGENT_SECRET`
   (`tr '\0' '\n' < /proc/<pid job>/environ | grep -c AGENT_SECRET` → 0 ;
   l'unité `kube-vdi-batch.service` ne déclare aucun `EnvironmentFile`).
6. Rollback : session créée avec `VDI_DESKTOP_STACK=kasmvnc` → compte
   `kasm-user` créé par l'agent, console KasmVNC fonctionnelle, `go test ./...`
   PASS. Vérifier aussi qu'aucun groupe `<username>` n'existe dans la VM
   (`getent group <username>` échoue) — le cloud-init n'en crée aucun sur ce
   stack.

## 5. Risques et parades

| Risque | Parade |
|---|---|
| Collision de nom avec un compte système de l'image | Liste de noms réservés refusée en API/contrôleur + `getent` côté agent (échec explicite, pas d'usermod) |
| Collision d'uid avec `kasm-user` (1000) ou `vdi-selkies` (1500) | `kasm-user` retiré de l'image (créé à la volée par KasmVNC seulement) ; 1500/1600 refusés par validation |
| Entrée `bootcmd` inatteignable (concaténation `cc_bootcmd`) | Création du groupe en **première** entrée + bloc DNS en sous-shell ; test d'exécution `bootcmd_exec_test.go` |
| Dérive du gid du groupe hors bande | Le bootcmd vérifie le gid et échoue explicitement (identité immuable → recréer la VM) ; runbook `docs/deployment/production.md` |
| Ordre cloud-init vs montage NFS | Pas de création de contenu local dans le home ; home NFS chowné par le backend ; vérifié en E2E (fichier persistant) |
| Sessions legacy Selkies avec l'ancien cloud-init | Échec explicite `identity mismatch`, config précédente conservée ; restart/recréation pour converger |
| Régression KasmVNC (rollback) | Aucun compte créé par le cloud-init sur ce stack ; chemin KasmVNC isolé, ensure-account testé, recette E2E §4.2.6 |
| Fuite de `AGENT_SECRET` via `/etc/vdi-env` | Split `agent.env` (root only) / `vdi-env` (utilisateur) ; le consommateur `/etc/profile.d/vdi-env.sh` ne référence que `vdi-env` ; test de cloisonnement E2E |
| Secrets `secret-key-type: env` inertes | `/etc/profile.d/vdi-env.sh` charge `/etc/vdi-env` pour les shells de login de `<username>` (et les bash non-login) |
| Fuite des secrets utilisateur vers root | Le snippet vérifie l'ownership (`id -u` = `stat -c %u`) : root passe `[ -r ]` sur tout, donc un garde de lisibilité seul aurait exporté les secrets dans chaque shell de login root |
