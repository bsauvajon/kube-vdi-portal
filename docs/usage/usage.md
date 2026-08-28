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
(KasmVNC) s'affiche directement dans le navigateur, sans plugin. L'accès est
restreint au propriétaire authentifié de la session (token visuel à usage
unique, puis cookie de session).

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
- les GPO (ex. blocage clipboard) ;
- les snippets approuvés (`VdiSnippet`) ;
- la consultation des logs de session.

L'accès est contrôlé par allowlist (groupe OIDC, emails ou subjects) et
fail-closed : sans configuration, la console est verrouillée pour tout le monde.
