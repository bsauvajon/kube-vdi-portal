# Spec — Bascule Selkies par défaut et retrait de KasmVNC (chantier 4)

> Statut : validé par Brice le 28/12/2026 (brainstorming), prêt pour plan
> d'implémentation. Deux phases : **A** (bascule du défaut, immédiate) et
> **B** (retrait complet de KasmVNC, après les chantiers 1–3).

## 1. Contexte et objectif

Selkies 2.1.0 est validé par la campagne E2E locale (`docs/poc/selkies.md`,
8 critères go). Aujourd'hui `VDI_DESKTOP_STACK` vaut `kasmvnc` par défaut et
seule la valeur exacte `selkies` active Selkies ; KasmVNC reste installé dans
l'image et son code (agent `kasmconfig`/`clipboard`, branches proxy/API,
`resolveKasmConfig`, `posixuser`) est conservé pour le rollback.

**Objectif** : faire de Selkies la pile de bureau unique — d'abord en la
rendant par défaut (phase A), puis en supprimant KasmVNC, le flag et tout le
code/la documentation associés (phase B). Conformément à la décision du
28/12/2026 : bascule immédiate, retrait en fin de séquence (après les
chantiers compte invité, GPO de session et enregistrements).

## 2. Phase A — Bascule Selkies par défaut (maintenant)

Changement borné, sans autre modification fonctionnelle :

- `portal-backend/internal/desktop/stack.go` : la valeur par défaut devient
  `StackSelkies`. Seule la valeur exacte `VDI_DESKTOP_STACK=kasmvnc`
  sélectionne le rollback KasmVNC ; variable absente ou toute autre valeur
  (y compris faute de frappe) → Selkies.
- `portal-backend/internal/desktop/stack_test.go` : tests mis à jour
  (défaut, absence, valeur inconnue → Selkies ; `kasmvnc` → KasmVNC).
- Documentation : `docs/stack/stack.md` (tableau pile de bureau et variable
  d'environnement), `docs/poc/selkies.md` (statut : validé, pile par défaut
  depuis le 28/12/2026 ; le rollback reste `VDI_DESKTOP_STACK=kasmvnc`).
- Manifests : retirer toute valeur `VDI_DESKTOP_STACK=selkies` devenue
  inutile dans `deploy/local-k3s/` le cas échéant.
- Le rollback KasmVNC reste opérationnel tant que la phase B n'est pas faite.

## 3. Phase B — Retrait de KasmVNC (après les chantiers 1–3)

### 3.1 Image de base

- `packer/scripts/provision.sh` : suppression de l'installation du paquet
  KasmVNC (`KASMVNC_DEB_URL`, `kasmvnc.deb`) et de toute référence
  `kasm-user` ; `vdi-selkies` (uid/gid 1500, `ssl-cert`) et Selkies/Xvfb
  inchangés.
- `packer/variables.pkr.hcl` / `packer/base-image.pkr.hcl` : suppression des
  variables KasmVNC (`kasmvnc_deb_url` ou équivalent) et de la description
  « KasmVNC-enabled base image ».
- Paquets : `xserver-xorg-video-dummy` retiré s'il n'est plus requis par
  Xvfb/Xfce (vérifier avant retrait ; sinon conserver). `xfce4`,
  `xfce4-terminal`, `xinit`, `xprintidle`, `nfs-common`, `dbus-x11`,
  `util-linux`, `xvfb`, `python3-venv` restent.
- Nouveau build de l'image de base (`make build-base-image-k3s`) ; l'image
  ne contient plus de paquet KasmVNC ni de compte `kasm-user`.

### 3.2 Backend et agent

- Suppression des paquets et tests :
  - `internal/agent/kasmconfig` (`kasmconfig.go`, `kasmconfig_test.go`) ;
  - `internal/agent/clipboard` (`clipboard.go`, `clipboard_test.go`) ;
  - `internal/agent/posixuser` (`posixuser.go`, `identity.go`, tests) — les
    helpers encore utiles à Selkies (ex. `RunCmd`, `Chown`) sont repliés dans
    `internal/agent/selkiesconfig` ;
  - `internal/desktop` (`stack.go`, `stack_test.go`) et la variable
    `VDI_DESKTOP_STACK` (plus aucune lecture).
- `cmd/kube-vdi-agent/main.go` : une seule pile (Selkies) — suppression des
  branches `stack == desktop.StackSelkies` vs KasmVNC, du bootstrap
  `kasmconfig.Apply`, de `clipboard.Apply`, des fallbacks `VDI_DESKTOP_STACK`
  et des commentaires associés ; `selkiesconfig` et `activity` reçoivent
  toujours `username`/`homeDir`/uid/gid.
- `internal/agent/heartbeat/heartbeat.go` : suppression de `ApplyClipboard` et
  des champs KasmVNC-only (`VncPassword`, résolution conservée pour Selkies) ;
  l'accusé `appliedPolicyHash` passe par le succès de l'`Apply` Selkies.
- `internal/api/agent_handler.go` : suppression de `resolveKasmConfig` et des
  champs de réponse KasmVNC-only (`vncPassword`), conservation des champs
  Selkies (`selkiesMasterToken`, `sessionOptions`, `policyHash`, `posixUid/Gid`,
  `resolution`, `gitAccess`, `events`) ; la réponse ne porte plus que ce qui
  est utile à Selkies.
- `internal/api/session_handler.go` : suppression de la branche KasmVNC de
  `POST /vdi-sessions/:id/vnc-token` (le jeton visuel + `selkiesToken`
  deviennent le seul parcours ; erreur `503 DESKTOP_NOT_READY` inchangée) ;
  `status.desktopStack` continue d'être écrit avec la valeur fixe `selkies`.
- `internal/controllers/session_controller.go` : suppression des références
  `kasm-user` restantes (le compte dynamique du chantier 1 est le seul) ;
  `internal/proxy` : suppression de la branche WebSocket/hijack KasmVNC
  (`websocket_hijack.go` KasmVNC, branches `DesktopStack == kasmvnc`) ; seule
  la branche Selkies (`selkies_proxy.go`) demeure, y compris le tunnel
  cross-cluster existant.
- `internal/api/k8s.go`, `operator_handler.go`, `session_handler.go` : nettoyage
  des commentaires/constantes KasmVNC ; `deploy/crds/vdisessions.yaml` garde
  `status.desktopStack` (valeur `selkies`), pas de changement de schéma.

### 3.3 Frontend et documentation

- `portal-frontend` : le parcours console n'utilise plus que le jeton
  `selkiesToken` (suppression de la branche/URL KasmVNC dans `Dashboard.tsx`,
  commentaires) ; `make generate-types` si types touchés ; build + lint.
- `portal-operator` : aucun changement fonctionnel attendu (vérifier
  build/lint).
- Documentation : `docs/stack/stack.md` (Selkies pile unique, plus de flag),
  `docs/architecture/architecture.md` (KasmVNC → Selkies partout),
  `docs/specs/specs.md` (CAP-4, CAP-5, contraintes), `docs/audit-in-vm.md`
  (plus de jambe KasmVNC/DLP, webhook Selkies seul), `docs/usage/usage.md`
  (si mentions KasmVNC), `docs/observability.md`/`docs/audit.md` si mentions ;
  `docs/poc/selkies.md` est absorbé dans `docs/stack/stack.md` (ou déplacé
  dans un historique daté) ; suppression des références au POC et au flag.

### 3.4 Migration et rollback

- Ordre de déploiement : nouveau build d'image de base → mise à jour des
  `VdiProfile.spec.image` vers la nouvelle image → recréation des sessions.
  Après le rollout du backend Phase B, les sessions encore créées sur
  l'ancienne image KasmVNC ne peuvent plus ouvrir de console : le backend ne
  sert plus que Selkies et ces sessions n'ont pas de Secret `-selkies-master`,
  donc `POST /vdi-sessions/:id/vnc-token` répond `503 DESKTOP_NOT_READY`. Leurs
  VMs restent allumées et les homes NFS intacts, mais elles doivent être
  recréées sur la nouvelle image ; aucune nouvelle session KasmVNC n'est
  possible.
- Après la phase B, **aucun rollback KasmVNC** n'est possible : le paquet
  n'est plus dans l'image et le code a disparu.

## 4. Tests et recette

### 4.1 Phase A

- `go test ./internal/desktop/... -count=1` : défaut Selkies ; valeur
  `kasmvnc` → KasmVNC ; valeur inconnue/absente → Selkies.
- `go test ./... -count=1` PASS (non-régression complète).
- E2E locale : sans variable `VDI_DESKTOP_STACK`, une nouvelle session
  obtient `status.desktopStack=selkies`, le Secret `<session>-selkies-master`
  et une console Selkies fonctionnelle ; avec `VDI_DESKTOP_STACK=kasmvnc`,
  le rollback KasmVNC fonctionne toujours.

### 4.2 Phase B

- `go test ./... -count=1` PASS après suppression des paquets/tests KasmVNC ;
  `go build ./...` OK.
- `make generate-types` idempotent ; `npm run build` + `npm run lint` dans
  `portal-frontend` et `portal-operator` (0 nouvelle erreur).
- E2E locale sur la nouvelle image :
  - image sans paquet KasmVNC (`dpkg -l | grep -i kasm` vide) ni compte
    `kasm-user` (`id kasm-user` échoue) ;
  - session Selkies complète : compte `<username>` du chantier 1, console,
    clipboard GPO (chantier 2), enregistrement + upload/consultation
    (chantier 3) ; `status.desktopStack=selkies` ; aucun Secret/jeton KasmVNC ;
  - batch inchangé (compte `<username>`, `runuser -u <username>`) ;
  - `curl` sur `/vnc/` sans jeton visuel → 401 ; 2e console → 1re coupée.

## 5. Risques et parades

| Risque | Parade |
|---|---|
| Sessions en cours au moment de la bascule A | Le défaut ne change que pour les nouvelles sessions ; les sessions existantes gardent leur `status.desktopStack` |
| Perte du rollback en phase B | Bascule A validée en E2E avant phase B ; phase B exécutée seulement après validation des chantiers 1–3 ; migration image documentée |
| Oubli de branches KasmVNC (code mort) | Recherche exhaustive `grep -ri kasm` dans le dépôt en fin de phase B ; seuls les docs historiques/archives peuvent en garder mention |
| Régression console/proxy | E2E Selkies complète + tests proxy/session_handler mis à jour ; non-régression cross-cluster via tunnel |
| Image de base cassée par le retrait du paquet | Build Packer + contrôle E2E de l'image (Xvfb, Selkies, `vdi-selkies` 1500, `ssl-cert`) |
