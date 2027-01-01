# Guide d'utilisation

## Parcours utilisateur

### 1. Créer une session VDI

1. Connectez-vous au portail (authentification OIDC).
2. Dans l'onglet **Sessions**, cliquez sur *Nouvelle session*.
3. Choisissez un nom de session, un profil d'image de base (ou une image
   personnalisée déjà compilée) et un tier de ressources (taille T-shirt).
4. La VM est provisionnée dans votre namespace dédié ; les logs de
   provisionnement s'affichent dans le dashboard.

> Si vous dépassez les recommandations du tier, une justification est requise
> avant le démarrage.

### 2. Contrôler une session

| Action | Effet |
|---|---|
| **Start** | Démarre la VM (état reflété dans l'UI sous ~2 s) |
| **Stop** | Arrête la VM — vos fichiers dans `/home` sont conservés |
| **Force Stop** | Arrêt immédiat |
| **Restart** | Redémarre la VM |

L'interface applique des mises à jour **optimistes** : l'animation d'état
apparaît immédiatement, sans attendre la boucle KubeVirt.

### 3. Accéder au bureau

Depuis une session active, ouvrez la **console** : le bureau graphique
(Selkies) s'affiche directement dans le navigateur, sans plugin. L'accès est
restreint au propriétaire authentifié de la session (token visuel à usage
unique, puis jeton de session Selkies transmis dans le fragment d'URL).

### 4. Personnaliser son image (build)

1. Onglet **Build**, formulaire de personnalisation.
2. Déclarez une recette : paquets système, bibliothèques, snippets approuvés,
   variables d'environnement non sensibles. Les scripts bruts sont interdits.
3. La compilation tourne en arrière-plan (job Kaniko) ; les logs sont diffusés
   en temps réel. Un artefact versionné est produit, utilisé au prochain boot.

### 5. Lancer un job batch

1. Onglet **Batch jobs**, soumettez une tâche (commande, allocation de
   ressources, image cible).
2. Un VMI headless démarre avec **exactement la même image** que votre session
   interactive et monte le même home : vos fichiers sont identiques.
3. Suivez stdout/stderr directement dans le dashboard, sans ouvrir de bureau.
4. Vous pouvez arrêter votre session interactive sans interrompre les jobs en
   cours.

### 6. Gérer ses fichiers

Le transfert de fichiers (upload/download/parcours) fonctionne même lorsque la
session est arrêtée : un pod éphémère monte votre home sous votre UID/GID,
scanne les uploads (ClamAV) avant de les écrire. Votre home NFS persiste sur
toute la durée de vie du compte.

### 7. Secrets et identifiants Git

- Gérez vos secrets persistants (clé SSH, variables d'environnement) dans le
  **Gestionnaire de Secrets** de l'onglet **Config** — inchangé, ils sont
  projetés dans la VM au démarrage via cloud-init.
- La carte **Accès Git**, juste en dessous, active un identifiant Git
  **temporaire** (CAP-25, HTTPS uniquement pour le moment — voir la limite
  ci-dessous) :
  1. Choisissez une session **démarrée** et cliquez sur **Activer (15 min)**.
  2. Depuis la VM, `git clone`/`git push` en HTTPS fonctionnent sans
     configuration supplémentaire (`git-credential-vdi` est déjà déclaré dans
     `/etc/gitconfig`) : aucun mot de passe à saisir tant que le grant est
     actif.
  3. Le jeton n'est **jamais affiché dans le navigateur** et **jamais écrit
     sur votre home NFS** : il est délivré directement à la VM (mémoire
     volatile, `/run` tmpfs) et expire automatiquement après 15 minutes.
  4. Cliquez sur **Révoquer** pour couper l'accès avant l'expiration ; la
     révocation est effective côté serveur immédiatement, et côté VM sous
     30 s (délai du prochain heartbeat).
  5. Réactiver régénère un nouveau jeton et invalide l'ancien (rotation) —
     inutile d'attendre l'expiration pour changer de jeton.

> **Limite connue :** si votre `~/.gitconfig` personnel (sur le home NFS,
> donc persistant) contient déjà une section `[credential] helper =` (même
> vide), il neutralise le helper système `git-credential-vdi` — c'est la
> cause la plus probable si l'activation ne suffit pas à authentifier vos
> commandes `git`.
>
> **Limite v1 :** seuls les remotes **HTTPS** sont couverts ; le forwarding
> d'agent SSH est prévu pour une v2 ultérieure. Le jeton n'a de valeur que
> face à un remote configuré pour l'interroger (endpoint d'introspection,
> désactivé par défaut) — sans intégration forge configurée côté opérateur,
> l'activation ne donne pas d'accès à un GitHub/GitLab réel.

### 8. Exposer un port applicatif (CAP-14)

Un service HTTP/WebSocket qui écoute dans votre VM sur un port **autorisé**
peut être exposé derrière une URL publique dédiée, sans passer par le bureau :

1. Démarrez votre application dans la VM sur l'un des ports autorisés
   (par défaut : **3000, 8000, 8080, 8888** — la liste est configurée par
   l'administrateur, cf. `PORT_PROXY_ALLOWED_PORTS`). Exemple :
   `python3 -m http.server 8888`.
2. Ouvrez l'accès au port via l'API — `POST /api/v1/vdi-sessions/<id>/port-token`
   avec `{"port": 8888}` (le bouton d'ouverture dans le portail est prévu en
   itération suivante) : le backend génère un **lien d'accès à usage unique**
   (valable 60 s) de la forme `https://<port>-<slug>.<domaine>/`.
3. Ouvrez le lien : il échange le jeton contre un **cookie de session**
   (8 h max, renouvelé par l'activité) puis vous arrive sur la racine de
   l'application. Les WebSockets (ex. serveurs de dev, Jupyter, HMR) sont
   proxifiés de la même façon.

Règles et limites :

- L'accès est **strictement personnel** : le lien/cookie n'est valable que
  pour votre session VDI et votre compte. Une fois le jeton consommé (première
  ouverture du lien), le partager ne donne aucun accès — et le cookie n'est
  jamais envoyé à un autre hôte. **Attention** : dans la fenêtre de validité
  du jeton (60 s), quiconque ouvre le lien d'accès obtient le cookie et donc
  un accès à votre application — ne transmettez le lien qu'au canal que vous
  maîtrisez, et laissez-le expirer s'il a fuité.
- **SSH (port 22) reste interdit**, ainsi que tout port hors liste blanche.
- L'URL s'affiche dans l'historique du navigateur ; le **jeton** est à usage
  unique mais conservez le lien privé tant que l'application est exposée.
  Variante sans jeton dans l'URL (scripts) : envoyer le jeton via l'en-tête
  `Authorization: Bearer <jeton>` sur `POST /__vdi/auth` — la query `token=…`
  est de toute façon masquée (`token=REDACTED`) dans les logs du backend, mais
  les logs de l'ingress voient l'URL d'origine une fois.
- Arrêter la VM ou fermer l'accès (`POST /__vdi/logout` sur l'hôte applicatif)
  révoque immédiatement la session côté backend ; côté VM, la coupure est
  effective au plus tard au prochain cycle de heartbeat (~30 s). Noter
  qu'arrêter la VM **ne révoque pas** la session : le cookie reste valide et
  redevient utilisable au redémarrage (réponses 503 SESSION_NOT_RUNNING
  entre-temps) — seul `POST /__vdi/logout` révoque.

## Bonnes pratiques

- **Sessions inactives** : une session sans activité clavier/souris ni
  utilisation CPU/GPU pendant 2 h est arrêtée automatiquement pour libérer les
  ressources du cluster (fermer l'onglet ne coupe pas la session).
- **Parité desktop/batch** : utilisez la même image personnalisée pour vos
  sessions et vos jobs afin de garantir des versions de paquets identiques.
- **Snippets approuvés** : privilégiez les snippets administrés par la plateforme
  (VdiSnippet) pour les dépendances courantes.

## Console d'administration (opérateur)

La console opérateur (chemin `/operator/`) est réservée aux rôles
administratifs et sert à gérer :

- les images de base et profils de ressources (`VdiProfile`, `VdiSizeProfile`) ;
- les GPO (ex. blocage clipboard, enregistrement des sessions) ;
- les snippets approuvés (`VdiSnippet`) ;
- la consultation des logs de session ;
- les enregistrements de session : liste filtrable (utilisateur, session,
  période), lecture vidéo HTML5 via URL signée et téléchargement — chaque
  accès est journalisé (SNDS §7).

L'accès est contrôlé par allowlist (groupe OIDC, emails ou subjects) et
fail-closed : sans configuration, la console est verrouillée pour tout le monde.
