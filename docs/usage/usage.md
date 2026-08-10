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

- Gérez vos secrets dans l'onglet **Config**.
- Les identifiants Git sont injectés à la session via forwarding d'agent SSH
  en mémoire + tokens OIDC transitoires — aucune clé brute n'est persistée sur
  le stockage partagé.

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
