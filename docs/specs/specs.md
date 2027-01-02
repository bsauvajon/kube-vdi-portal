# Spécifications Kube-VDI

Ce document est le contrat canonique du produit : capacités, contraintes et
non-objectifs. Il condense la SPEC d'origine du projet.

## Pourquoi

Les environnements VDI traditionnels ont un coût opérationnel, une empreinte
ressource et une complexité réseau élevés pour les workloads data science et
développement. En découplant des runtimes OS conteneurisés en lecture seule de
répertoires personnels persistants, le portail élimine l'allocation de stockage
par bloc (PVC) par VM : provisionnement self-service instantané, compilation
asynchrone d'environnements personnalisés, et exécution de jobs batch en
arrière-plan dans des namespaces Kubernetes isolés.

## Capacités (CAP)

| ID | Capacité |
|---|---|
| CAP-1 | L'utilisateur authentifié demande une session VDI (nom, profil d'image de base ou image personnalisée, tier de ressources) → une `VirtualMachine` KubeVirt est créée dans son namespace dédié, logs de provisionnement diffusés au dashboard |
| CAP-2 | Transitions d'état (Start, Stop, Force Stop, Restart) → état reflété dans l'UI sous 2 s |
| CAP-3 | Persistance des fichiers : le home NFS monte sur `/home` dans la VM ; les modifications survivent à l'arrêt/recréation de la VM |
| CAP-4 | Bureau graphique dans le navigateur sans plugin : proxy WebSocket sécurisé navigateur → serveur Selkies de la VM (jeton de session par console dans le fragment d'URL) |
| CAP-5 | Boot automatique vers un bureau prêt à l'emploi (Xvfb + XFCE + Selkies lancés au boot) |
| CAP-6 | Accès visuel restreint au seul propriétaire authentifié (validation du token OIDC par le proxy d'ingress) |
| CAP-7 | Recette déclarative de personnalisation (paquets système, libs, snippets approuvés, variables d'env non sensibles ; scripts bruts interdits) |
| CAP-8 | Compilation d'images personnalisées en arrière-plan sans bloquer la session (job Kaniko asynchrone, logs en temps réel) |
| CAP-9 | Artefact d'image versionné référencé par `VdiCustomImage.status.builtImage`, utilisé au prochain boot |
| CAP-10 | Jobs batch non interactifs : VMI headless réutilisant le même artefact disque que la session, sans VNC |
| CAP-11 | Parité d'environnement : le job batch boote sur la même image et monte le même home NFS, écrit dans `/home` |
| CAP-12 | L'arrêt de la session interactive ne coupe pas les jobs batch en cours (VMI headless continue) |
| CAP-13 | Suivi stdout/stderr des jobs sans bureau : streaming via l'agent invité sur le canal tunnel `DIAL_REQ` |
| CAP-14 | Proxy de port applicatif : URL `https://<port>-<slug>.<domaine>` → HTTP/WebSocket proxifié vers la VM du propriétaire (whitelist de ports, SSRF verrouillé, WS inclus ; voir `docs/usage/usage.md` — « Exposer un port applicatif ») |
| CAP-15 | Isolation par namespace dédié par utilisateur (VM, jobs, sidecars) |
| CAP-16 | Blocage réseau inter-utilisateurs via `NetworkPolicy` ; egress restreint aux dépôts/API autorisés |
| CAP-17 | Télémétrie d'activité et d'utilisation (clavier/souris, CPU/GPU) remontée par un agent in-VM |
| CAP-18 | Arrêt automatique des sessions inactives après 2 h sans entrée ni utilisation, indépendamment de l'état du socket navigateur |
| CAP-19 | Éviction priorisée des sessions en cas de contention cluster (déféré en MVP) |
| CAP-20 | Choix de ressources par profils prédéfinis (tailles T-shirt) avec estimation coût/CO2 et justification obligatoire au-delà des recommandations ; sliders custom désactivés |
| CAP-21 | GPO dynamiques (ex. blocage clipboard) appliqués par l'agent invité : poll heartbeat sortant toutes les 30 s |
| CAP-22 | Transfert de fichiers (upload/download/parcours) du home via pod éphémère impersonnifié (UID/GID utilisateur), même VM arrêtée ; scan antivirus (ClamAV) avant commit |
| CAP-23 | Console d'administration séparée (images de base, profils, GPO, logs) sur un chemin URL et un bundle distincts |
| CAP-24 | Feedback optimiste immédiat de l'UI sur les changements d'état (masque la latence de la boucle KubeVirt) |
| CAP-25 | Injection sécurisée d'identifiants Git (forwarding d'agent SSH en mémoire, tokens OIDC transitoires) sans exposition persistante de clés — **partiel** : remotes HTTPS livrés (Chantier 1), forwarding d'agent SSH et échange OIDC ↔ forge réels reportés en v2 (voir ci-dessous) |

## Contraintes

- **0-PVC sessions actives** : aucun PVC sur les VM de session ; disque
  conteneurisé éphémère pour l'OS, montage NFS pour les répertoires utilisateur.
- **Disque système en lecture seule** (`containerDisk`) : les changements
  système in-VM sont éphémères.
- **Pas d'exposition SSH directe** : tout travail interactif passe par le
  bureau graphique du navigateur ou le proxy de port sécurisé.
- **Namespace dédié** pour toutes les ressources VDI.
- **Exclusions MVP** : audit visuel temps réel (DLP) — le framework GPO est en
  place ; préemption par capacité (CAP-19) ; sidecar de base de données locale.
- **Spike NFS obligatoire** : validation IOPS/scale du NFS sous 50+
  utilisateurs concurrents avant déploiement final.
- **Sécurité Git** : forwarding d'agent SSH court et mapping d'identité OIDC
  dynamique ; jamais de clés brutes en clair dans le NFS partagé. **État
  (Chantier 1, CAP-25) :** livré pour les remotes **HTTPS** uniquement — un
  grant en mémoire (TTL 15 min, un seul grant vivant par session, rotation =
  invalidation), délivré à la VM via le canal heartbeat existant, jamais au
  navigateur, jamais sur le NFS (fichier invité sous tmpfs `/run/vdi`). Le
  **forwarding d'agent SSH** et l'**échange OIDC ↔ forge réel** (le token n'a
  de valeur que face à un remote qui interroge le backend via
  `/api/v1/internal/git-credential/introspect`, désactivé par défaut) restent
  en v2 — voir `docs/architecture/architecture.md`.
- **Tailles restreintes par rôle OIDC** : pas de sliders personnalisés.
- **Agent invité sortant uniquement** : heartbeat sortant (30 s), aucune écoute
  réseau entrante.
- **Accès fichiers impersonnifié** : le backend ne monte jamais les homes
  utilisateur ni ne tourne en root ; transferts via pods éphémères sous
  UID/GID utilisateur, scannés avant commit.
- **UI opérateur isolée** : chemin URL et bundle frontend séparés.
- **UI optimiste** : mises à jour d'état immédiates.
- **Chemin bureau Selkies cross-cluster** (gouverne CAP-4) : si backend et
  cluster de workload ne partagent pas de réseau routable, le proxy Selkies
  route via un tunnel inversé initié par l'agent du cluster de workload
  (ADR-1 à AD-7).
- **Unité d'exécution batch** : VMI headless réutilisant exactement le même
  artefact disque que la session interactive — jamais de chemin de build
  séparé, jamais de `batch/v1 Job`/Pod. Parité d'environnement structurelle.
- **Canal de logs invité** (gouverne CAP-13) : stdout/stderr tirés par le
  backend via `DIAL_REQ` à travers le tunnel workload-agent vers le port
  log-listener de l'agent invité — jamais l'API logs kubelet/Pod (sans
  équivalent VMI). Jambe initiée backend uniquement.

## Non-objectifs

- Support d'OS autres que Linux (Windows, macOS).
- Disques système OS persistants (disque en lecture seule/éphémère).
- Exposition SSH directe vers les réseaux externes.
- Construction d'un hyperviseur maison (API KubeVirt/Kubernetes natives requises).

## Signaux de succès

- Latence de démarrage VDI : boot-à-bureau < 15 s (profils en cache).
- Latence visuelle : réponse clavier/souris Selkies ≥ 4.0/5.0 (pilote).
- Compilation d'image personnalisée (apt + pip) < 5 min.
- Parité d'environnement : 100 % de correspondance des versions de paquets
  entre sessions actives et jobs batch.

### Contre-signaux (à ne pas optimiser)

- Fuite de ressources : les heures CPU/GPU récupérées (arrêt auto d'inactivité)
  doivent représenter ≥ 30 % de la capacité totale.
- Saturation NFS : le débit du stockage partagé ne doit pas dépasser 80 % de la
  capacité réseau sous pic.
