# Runbook de déploiement en production

Ce runbook couvre le déploiement du portail Kube-VDI (backend + frontend) sur un
cluster Kubernetes de production à partir des manifests dans `deploy/production/`.
Il est distinct de la sandbox de démo (`scripts/deploy-demo-sandbox.sh`), qui
exécute le backend comme processus systemd sur une VM k3s unique et ne constitue
pas un chemin de packaging de production.

## Prérequis

- Un cluster Kubernetes (1.28+) avec :
  - **Cilium comme CNI — exigence ferme, non négociable.** `ciliumnetworkpolicy.yaml`
    est intégré directement dans la base `kustomization.yaml` (dans `resources:`, pas
    en overlay), donc `kubectl apply -k deploy/production` échouera avec
    `no matches for kind "CiliumNetworkPolicy"` sur tout cluster n'utilisant pas
    Cilium. La policy utilise `CiliumNetworkPolicy` (`toEntities: kube-apiserver`,
    `toEndpoints: kube-dns`, `toFQDNs` pour le fournisseur OIDC) pour limiter
    l'egress backend/frontend sans coder d'IP/CIDR en dur. Si votre cluster
    utilise un autre CNI, retirez `ciliumnetworkpolicy.yaml` de `kustomization.yaml`
    et substituez une `NetworkPolicy` standard équivalente (avec allowlist egress
    basée sur les IP) avant d'appliquer.
  - KubeVirt installé (provisionnement des VM) — voir [Prérequis KubeVirt](#prérequis-kubevirt) ci-dessous pour la version, le feature gate et les exigences matérielles.
  - Un contrôleur Ingress correspondant au `ingressClassName` que vous configurez.
  - Une `StorageClass` adossée au NFS supportant `ReadWriteMany`, pour les répertoires
    home utilisateur (`NFS_MOUNT_PATH`).
  - Les CRD `vdi.corp.internal/v1alpha1` appliquées (`deploy/crds/`).
- `kubectl`, `kustomize` (>= 5.4), et la possibilité de pousser des images vers un
  registre de conteneurs joignable par le cluster.
- Un fournisseur OIDC (issuer, audience, URL JWKS) pour `OIDCAuthMiddleware`.

## Limites de configuration

Tout ce qu'un opérateur doit régler avant d'appliquer est un placeholder de la
forme `__NOM__` dans `deploy/production/`. N'appliquez pas les manifests sans
substitution.

| Placeholder | Fichier | Rôle |
|---|---|---|
| `__IMAGE_TAG__` (les trois images) | `kustomization.yaml` | Tag d'image backend/frontend/console opérateur à déployer |
| `__FRONTEND_ORIGIN__` | `configmap.yaml` | `PORTAL_ALLOWED_ORIGINS` — doit correspondre à l'origine réelle du frontend, pas `*` |
| `__OIDC_ISSUER__`, `__OIDC_AUDIENCE__`, `__OIDC_JWKS_URL__` | `configmap.yaml` | Paramètres de vérification OIDC |
| `__OIDC_ISSUER_HOST__` | `ciliumnetworkpolicy.yaml` | FQDN (`toFQDNs.matchPattern`) du hôte OIDC/JWKS, pour que le backend puisse y accéder en egress — doit correspondre au hôte de `__OIDC_JWKS_URL__` ci-dessus |
| `VITE_OIDC_AUTHORITY`, `VITE_OIDC_CLIENT_ID`, `VITE_OIDC_REDIRECT_URI`, `VITE_OIDC_SILENT_REDIRECT_URI` | build args `portal-frontend/Dockerfile` | Intégrés dans le bundle frontend au moment du `docker build` (Vite `import.meta.env`) — non modifiables à l'exécution du conteneur, contrairement aux réglages du backend via configmap |
| les mêmes quatre `VITE_OIDC_*` | build args `portal-operator/Dockerfile` | Même mécanisme pour la console opérateur. Ses redirect URIs vivent **sous `/operator/`** (ex. `https://<domaine>/operator/callback` et `/operator/silent-renew`) et doivent être enregistrés comme `redirectURIs` supplémentaires sur le client OIDC |
| `__OPERATOR_GROUP__`, `__OPERATOR_EMAILS__`, `__OPERATOR_SUBJECTS__` | `configmap.yaml` | Qui peut atteindre `/api/v1/operator/*`. Un appelant est opérateur si sa claim `groups` contient `OIDC_OPERATOR_GROUP`, **ou** si son `email` est dans la liste `OPERATOR_EMAILS` séparée par des virgules (insensible à la casse), **ou** si son `sub` est dans `OPERATOR_SUBJECTS`. Les claims de groupe sont le mécanisme de production prévu. **Laisser les trois vides verrouille la console pour tout le monde (fail-closed)** — c'est délibéré, pour qu'un réglage oublié ne puisse pas l'ouvrir. Voir les avertissements ci-dessous |

### Avertissements sur l'allowlist opérateur

- **`OIDC_OPERATOR_GROUP` est un groupe unique, comparé exactement.** Keycloak émet
  des *chemins* de groupe par défaut, donc la claim vaut `/vdi-operators`, pas
  `vdi-operators` — réglez la valeur sur ce que le token porte réellement, ou
  ajoutez un group mapper qui retire le chemin. Une discordance échoue en
  fail-closed (403 pour tout le monde) sans autre diagnostic que le 403.
- **`OPERATOR_EMAILS` exige `email_verified: true` dans le token.** Un IdP qui
  omet la claim, ou la rapporte à false, désactive entièrement l'allowlist email.
  C'est délibéré : sur tout IdP où l'utilisateur peut modifier sa propre adresse,
  matcher un email non vérifié serait une escalade de privilège en self-service.
  Utilisez les claims de groupe en production ; la liste email existe comme
  repli pour les connecteurs IdP qui ne peuvent pas émettre de groupes (ex. le
  connecteur staticPasswords de Dex de la sandbox de démo).
- **Le trafic API de la console est routé vers son propre pod**, via le chemin
  Ingress `/api/v1/operator`. Retirer ce chemin ne casse pas la console (le
  catch-all `/` atteindrait quand même le backend via `portal-frontend`), mais
  réintroduit silencieusement une dépendance au portail utilisateur et rend les
  NetworkPolicies opérateur inutiles.
| `__NFS_STORAGE_CLASS__`, `__NFS_HOME_SIZE__` | `storage.yaml` | Classe/volume de stockage des répertoires home |
| `__DOMAIN__`, `__INGRESS_CLASS__`, `__TLS_SECRET_NAME__` | `ingress.yaml` | Ingress/domaine/TLS |
| `__PORT_PROXY_DOMAIN__`, `__PORT_PROXY_TLS_SECRET_NAME__` | `ingress.yaml`, `configmap.yaml` | Proxy de port applicatif (CAP-14) : domaine wildcard + certificat TLS |
| `__RECORDINGS_S3_ENDPOINT__` | `configmap.yaml` | Endpoint S3-compatible (Ceph RGW) des enregistrements de session, avec schéma (`https://rgw…`) — voir § Enregistrements de session |
| comptes de réplicas | `backend-deployment.yaml`, `frontend-deployment.yaml`, `operator-deployment.yaml` | Dimensionnement des réplicas |

Les secrets (s'il en faut au-delà de l'URL JWKS OIDC, qui est basée sur des clés
publiques et n'est pas un secret) passent par `secret.yaml.example` — copiez-le,
remplissez-le via votre gestionnaire de secrets, et appliquez-le hors bande. Il
n'est volontairement **pas** inclus dans `resources:` de `kustomization.yaml`.

## Enregistrements de session (S3 / Ceph RGW)

Chantier 3 : le backend stocke les segments MP4 des sessions Selkies dans un
bucket S3-compatible contrôlé (Ceph RGW en production, MinIO en local-k3s),
sous `recordings/<namespace>/<session>/<session>-<unix>.mp4`.

1. **Bucket** : créer le bucket `recordings` sur le RGW (en dehors du dépôt),
   avec un compte disposant de `PutObject`, `GetObject`, `HeadObject`,
   `DeleteObject`, `ListBucket` sur ce préfixe. Exemple :
   ```bash
   radosgw-admin bucket create --bucket=recordings
   # ou via un client S3 :
   mc mb --ignore-existing myrgw/recordings
   ```
   **Ne pas poser de lifecycle policy sur ce bucket** : la rétention SNDS §7.2
   est de 180 jours exactement (ni plus, ni moins) et est appliquée par le
   backend (`internal/recordings.Purger`, au démarrage puis toutes les 24 h,
   constante `recordingsRetentionDays = 180`), avec un événement d'audit
   `recording.purge` par suppression. Une lifecycle policy divergerait de cette
   durée.
2. **Configuration** : renseigner `VDI_RECORDINGS_S3_ENDPOINT` dans
   `configmap.yaml` (ex. `https://rgw.corp.internal:7480`, bucket `recordings`,
   région et path-style déjà posés). Renseigner dans le Secret (copie de
   `secret.yaml.example`, appliquée hors bande) :
   - `VDI_RECORDINGS_S3_ACCESS_KEY` / `VDI_RECORDINGS_S3_SECRET_KEY` ;
   - `RECORDINGS_URL_SIGNING_KEY` : clé HMAC partagée entre **tous** les
     réplicas backend (les URL de lecture opérateur sont signées par un
     réplica et vérifiées par n'importe lequel, TTL 300 s). Utiliser une
     valeur aléatoire longue, rotée avec le Secret.
   Si la configuration est absente ou incomplète (placeholder
   `__RECORDINGS_S3_ENDPOINT__` non substitué), l'upload renvoie `503`, une
   erreur est loguée au démarrage, et l'enregistrement local dans la VM
   continue (aucune perte tant que le disque éphémère de la VM tient).
3. **Egress réseau** : la `NetworkPolicy`/`CiliumNetworkPolicy` par défaut
   refuse tout l'egress du pod `portal-backend`. Ajouter une règle d'egress
   vers le RGW (pod/serveur RGW et port 7480 ou 443 selon le déploiement) dans
   l'overlay de production ; sans elle, les uploads et la purge en boucle
   échouent silencieusement en timeout.
4. **Accès opérateur** : la console opérateur (`/operator/`, onglet
   Enregistrements) liste les segments, lit la vidéo via une URL signée
   (300 s) et permet le téléchargement (`Content-Disposition: attachment`).
   Aucun accès n'existe dans le portail utilisateur. Les événements d'audit
   `recording.upload`, `recording.view`, `recording.download` et
   `recording.purge` sont décrits dans `docs/audit.md`.

## Étapes de déploiement

1. Construisez et poussez les images (taguez-les avec votre version de release,
   ex. un SHA git ou un tag semver) :
   ```bash
   docker build -t <registry>/kube-vdi-backend:<tag> portal-backend/
   docker build -t <registry>/kube-vdi-frontend:<tag> portal-frontend/
   docker build -t <registry>/kube-vdi-operator:<tag> portal-operator/
   docker push <registry>/kube-vdi-backend:<tag>
   docker push <registry>/kube-vdi-frontend:<tag>
   docker push <registry>/kube-vdi-operator:<tag>
   ```
2. Réglez les références d'images :
   ```bash
   cd deploy/production
   kustomize edit set image kube-vdi-backend=<registry>/kube-vdi-backend:<tag>
   kustomize edit set image kube-vdi-frontend=<registry>/kube-vdi-frontend:<tag>
   ```
3. Remplacez les valeurs `__PLACEHOLDER__` restantes dans `configmap.yaml`,
   `storage.yaml` et `ingress.yaml` (éditez directement, ou superposez un overlay
   Kustomize sur cette base — ne committez pas de valeurs réelles dans cette base).
4. Validez avant d'appliquer (échoue si un token `__PLACEHOLDER__` n'a pas été substitué) :
   ```bash
   STRICT_NO_PLACEHOLDERS=1 make validate-production-packaging
   ```
5. Appliquez :
   ```bash
   kubectl apply -k deploy/production
   ```
6. Si vous avez transformé `secret.yaml.example` en vrai Secret, appliquez-le à part :
   ```bash
   kubectl apply -f <votre-secret-rempli>.yaml -n kube-vdi
   ```

## Vérification post-déploiement

```bash
# Pods sains et prêts
kubectl -n kube-vdi get pods -l app.kubernetes.io/part-of=kube-vdi

# Les Services ont des endpoints
kubectl -n kube-vdi get endpoints portal-backend portal-frontend

# L'Ingress a une adresse
kubectl -n kube-vdi get ingress portal

# Health check backend (depuis le cluster, ou via l'ingress)
kubectl -n kube-vdi run curl-test --rm -it --image=curlimages/curl --restart=Never \
  -- curl -sf http://portal-backend:8080/api/v1/health

# Frontend joignable via l'ingress
curl -sf -o /dev/null -w '%{http_code}\n' https://<votre-domaine>/
```

Résultat attendu : tous les pods `Running`/`Ready`, les deux Services avec des
endpoints non vides, le health check renvoie `200`, et la racine du frontend
renvoie `200`.

### Compte invité nommé (chantier 1) — dépannage

En pile Selkies (défaut), le compte invité `<username>` est créé par le
cloud-init de la VM, pas par l'image : `bootcmd` crée le groupe primaire
`<username>` avec son gid IdP explicite, puis le module `users_groups` crée le
compte. L'identité est **immuable** pour la durée de vie de la VM : changer
d'uid/gid ou de nom impose de recréer la session, jamais un `usermod` à chaud.

Symptômes côté VM et cause probable :

| Symptôme | Cause | Correction |
|---|---|---|
| `cloud-init status` en `error`, log `kube-vdi: group <username> already exists with gid <n>, expected <m>` | le groupe existe déjà avec un autre gid (dérive hors bande) | recréer la session ; ne pas « réparer » le gid à la main |
| `selkiesconfig: identity mismatch: account "<username>" does not exist` | le `groupadd`/`useradd` du boot n'a pas abouti (bootcmd en échec) | lire `/var/log/cloud-init-output.log`, corriger, recréer la session |
| secrets `secret-key-type: env` invisibles dans un shell | le shell n'est pas un shell de **login** ni un bash interactif | `/etc/profile.d/vdi-env.sh` (sourcé par `/etc/profile` et par le hook `/etc/bash.bashrc`) ne charge `/etc/vdi-env` que pour le compte **propriétaire** du fichier — `sudo -i` / `su -` en root ne chargent rien |
| `echo $API_TOKEN` vide alors que le shell est bien celui de `<username>` | le snippet exige `id -u` = `stat -c %u /etc/vdi-env` ; un `/etc/vdi-env` chowné ailleurs (dérive) n'est plus chargé | recréer la session (l'identité invitée est immuable) |

## DNS et TLS wildcard (CAP-14)

Le proxy de port applicatif expose les applications des VM sous
`https://<port>-<slug>.<domaine>/` (voir `docs/usage/usage.md`). Cela exige
un **wildcard DNS + TLS** sur le domaine du proxy (`PORT_PROXY_DOMAIN`, qui
**peut** être le domaine du portail : portail sur `vdi.corp.internal`, apps
sur `*.vdi.corp.internal` — la règle Ingress exacte l'emporte sur la règle
wildcard).

1. **DNS wildcard** : ajoutez un enregistrement `*.<domaine-du-proxy>` (A/AAAA
   vers l'adresse de l'ingress, ou CNAME vers le host de l'ingress). Un
   wildcard ne couvre **qu'un seul niveau** de label : `8888-<slug>.<domaine>`
   est couvert, `a.b.<domaine>` ne l'est pas (et est refusé par le backend).
2. **Certificat wildcard** : HTTP-01 ne peut pas émettre de wildcard — utilisez
   un `Issuer` **DNS-01** (ex. route53, cloudflare, acme-dns). Exemple avec
   cert-manager :
   ```yaml
   apiVersion: cert-manager.io/v1
   kind: Certificate
   metadata:
     name: portal-wildcard
     namespace: kube-vdi
   spec:
     secretName: __PORT_PROXY_TLS_SECRET_NAME__   # valeur de ingress.yaml
     dnsNames:
       - "*.vdi.corp.internal"
     issuerRef:
       name: letsencrypt-dns01
       kind: ClusterIssuer
   ```
3. **Ingress** : la règle `*.__PORT_PROXY_DOMAIN__` de `deploy/production/
   ingress.yaml` route **tout** le wildcard vers `portal-backend`, qui n'accepte
   que les hosts `<port>-<32 hex>` et renvoie 404 lui-même pour tout autre
   host sous le domaine (le middleware abort en NOT_FOUND sans atteindre le
   routeur du portail) — le wildcard ne peut donc pas servir le frontend, la
   console, `/metrics` ou `/api/v1/internal/*` sous un host contrefait.
   **Feature désactivée (`PORT_PROXY_DOMAIN` vide)** : supprimez le bloc TLS
   `*.__PORT_PROXY_DOMAIN__` ET la règle wildcard d'`ingress.yaml` avant
   application — laissés non substitués, ils rendent un host `*.` invalide qui
   fait rejeter l'Ingress **entier** par l'API server, portail compris.
   Domaine recommandé : un domaine dédié (distinct d'`__DOMAIN__`,
   séparément registrable) est préférable à un sous-domaine du portail — le
   JS applicatif exécuté sous `.<domaine-du-portail>` peut poser des cookies
   `Domain=` visibles par le portail.
4. **Couplage whitelist ↔ NetworkPolicy** : `PORT_PROXY_ALLOWED_PORTS`
   (configmap) et la liste de ports de l'egress `allow-frontend-to-backend`
   (networkpolicy.yaml) doivent rester synchronisés — un port autorisé
   applicativement mais absent de la policy donne un **502 silencieux**.
5. **Vérification post-déploiement** :
   ```bash
   # 401 attendu sans cookie : prouve que le routage wildcard fonctionne ET
   # que l'authentification est fermée
   curl -s -o /dev/null -w '%{http_code}\n' https://8888-<slug>.<domaine>/
   ```
6. **Fallback path-based (non implémenté en v1)** : si le wildcard DNS/TLS est
   impossible, l'alternative documentée est d'exposer les applications sous
   `https://<domaine>/api/v1/vdi-sessions/<id>/port/<port>/…`. Non retenu pour
   la v1 : les applications supposent la racine (URLs absolues, cookies,
   WebSockets), une réécriture de chemin casse silencieusement — le coût
   d'implémentation et de support n'est pas justifié tant que le wildcard est
   disponible. Décision à reconsidérer si le wildcard s'avère indisponible.

## Migration depuis KasmVNC (Phase B)

Le backend Phase B ne sert plus que la console Selkies. Une session encore
créée sur l'ancienne image KasmVNC n'a pas de Secret `-selkies-master` :
`POST /api/v1/vdi-sessions/<name>/vnc-token` renvoie `503 DESKTOP_NOT_READY` et
sa console est perdue dès le rollout backend (la VM reste allumée, le home NFS
est intact). Aucune nouvelle session KasmVNC n'est possible.

Ordre de migration après (ou concomitamment à) le déploiement du backend Phase B :

1. Construire et pousser la nouvelle image de base sans KasmVNC
   (`make build-base-image-k3s`).
2. Mettre à jour `VdiProfile.spec.image` de chaque profil vers cette image.
3. Recréer les sessions existantes (arrêt/suppression puis création) pour
   qu'elles démarrent sur la nouvelle image, créent leur compte `<username>` et
   leur Secret `<session>-selkies-master`.

> [!WARNING]
> Après Phase B, **aucun rollback KasmVNC n'est possible** (paquet retiré de
> l'image, code KasmVNC supprimé du backend, de l'agent et du proxy). Le
> rollback des Deployments décrit ci-dessous ne restaure pas KasmVNC : prévoyez
> la recréation des sessions sur l'image Selkies.

## Rollback

```bash
kubectl -n kube-vdi rollout undo deployment/portal-backend
kubectl -n kube-vdi rollout undo deployment/portal-frontend
```

Les deux Deployments sont sans état (l'état des sessions vit dans les CRD, pas
dans les pods), donc le rollback est sûr à tout moment et ne nécessite pas de
vider les sessions au préalable. Ce rollback ne concerne que les Deployments
applicatifs : il ne restaure ni l'image de base ni KasmVNC (impossible après
Phase B, voir « Migration depuis KasmVNC »).

## Garde-fou CI

Chaque push/PR exécute le job `packaging-validation` (`.github/workflows/ci.yml`),
qui rend `deploy/production/` avec `kustomize` puis valide le schéma de la sortie
avec `kubeconform`. Voir la section « Required status checks » du README pour la
configuration de protection de branche qui rend ce check bloquant.

## Observabilité NFS (contre-signal SPEC)

Le contre-signal SPEC « saturation NFS ≤ 80 % de la capacité réseau sous
pic » n'est pas mesuré par le backend applicatif (décision D4 de l'issue #8,
voir `docs/observability.md`) : il se mesure au niveau infrastructure, sur le
nœud qui porte le serveur NFS, via `node_exporter` (collecte `node_network_*`
de l'interface NFS et `node_filesystem_*` du stockage) agrégé par
`kube-prometheus`.

Règle d'alerte recommandée (PromQL, seuil 80 % du débit réseau NFS) :

```yaml
# PrometheusRule (kube-prometheus), exemple : interface eth0 côté serveur NFS
groups:
  - name: nfs-saturation
    rules:
      - alert: NFSBandwidthSaturationHigh
        expr: >
          rate(node_network_receive_bytes_total{job="node-exporter", instance=~".*nfs.*"}[5m])
          / (node_network_speed_bytes{job="node-exporter", instance=~".*nfs.*"} * 1000)
          > 0.8
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "Saturation NFS > 80 % ({{ $value | humanizePercentage }})"
```

> [!NOTE]
> Ajustez le sélecteur `instance` à votre topologie réelle (nœud NFS dédié,
> interface, capacité nominale). En l'absence d'un `node_exporter` déployé,
> le seuil n'est pas évalué : ajoutez aussi une alerte
> `up{job="node-exporter"} == 0` pour ne pas perdre ce signal silencieusement.

## Prérequis KubeVirt

KubeVirt est une infrastructure à portée cluster (DaemonSet privilégié
`virt-handler`, CR `KubeVirt` unique au cluster, accès `/dev/kvm` au niveau des
nœuds). En production, il est installé et maintenu par les opérateurs de la
plateforme, hors bande du portail kube-vdi — `deploy/production/` ne livre ni ne
patche volontairement les manifests KubeVirt.

Avant de déployer kube-vdi sur un cluster de production, les opérateurs doivent
satisfaire :

1. **Opérateur KubeVirt v1.8.4 installé** (ou un équivalent v1.8.x
   compatible-vérifié). C'est la version sur laquelle les contrôleurs
   session/batch de ce codebase sont écrits et testés.
2. **Feature gate `EnableVirtioFsStorageVolumes` activé** sur la CR `KubeVirt`
   (`spec.configuration.developerConfiguration.featureGates`). Ce gate est requis
   pour le montage du home en virtiofs (`session_controller.go`, partage PVC virtiofs).

   > [!WARNING]
   > Appliquer un patch `--type merge` sur le tableau JSON `featureGates`
   > remplace/écrase complètement le tableau au lieu d'y ajouter. Si le cluster a
   > d'autres feature gates KubeVirt actifs, un patch merge les désactivera. Vous
   > devez fusionner `EnableVirtioFsStorageVolumes` avec votre liste existante,
   > ou utiliser un patch JSON pour ajouter au tableau.

   *Exemple d'ajout à `featureGates` via patch JSON (sûr si le tableau existe déjà) :*
   ```bash
   kubectl patch kubevirt kubevirt -n kubevirt --type='json' \
     -p '[{"op": "add", "path": "/spec/configuration/developerConfiguration/featureGates/-", "value": "EnableVirtioFsStorageVolumes"}]'
   ```

   *Exemple d'écrasement/définition de la liste via patch merge (incluez les autres gates actifs) :*
   ```bash
   kubectl patch kubevirt kubevirt -n kubevirt --type merge \
     -p '{"spec":{"configuration":{"developerConfiguration":{"featureGates":["EnableVirtioFsStorageVolumes", "LiveMigration", "GPU"]}}}}'
   ```

   > [!IMPORTANT]
   > Le feature gate `EnableVirtioFsStorageVolumes` est une fonctionnalité
   > **Alpha** dans KubeVirt v1.8.4 et n'est **pas activé par défaut**. Exécuter
   > des fonctionnalités Alpha de KubeVirt en production introduit des risques de
   > stabilité et de compatibilité. Testez les montées de version dans un
   > environnement de staging.

3. **Les nœuds offrant la capacité VDI exposent `/dev/kvm`** — ou le cluster
   tourne en connaissance de cause sur le repli d'émulation logicielle lente
   (`useEmulation: true` sur la CR `KubeVirt`).

## Journalisation & SIEM — SNDS §7 (socle)

Voir `docs/audit.md` pour le détail complet (schéma, variables `AUDIT_*`, runbook). Ce § résume les prérequis infra à régler côté cluster avant `kubectl apply -k deploy/production`.

### Horodatage NTP (7.4)

Tous les nœuds Debian du cluster doivent pointer la **même source NTP** :

- `systemd-timesyncd` (`/etc/systemd/timesyncd.conf` → `NTP=ntp.infra.corp.internal`) : vérifier `timedatectl status` → `System clock synchronized: yes`, `timedatectl timesync-status` (offset < 100 ms).
- ou `chrony` (`/etc/chrony/chrony.conf` → `pool ntp.infra.corp.internal iburst`) : `chronyc sources -v` / `chronyc tracking` (offset < 100 ms).

Archiver les captures de chaque nœud. Alerte recommandée : `node_timex_sync_status != 1` via `node_exporter`.

### Collecte SIEM

Le backend émet les journaux `audit` et `export` en JSON Lines sur `stdout` par défaut (`AUDIT_LOG_PATH=""`, `AUDIT_EXPORT_PATH=""` — 12-factor). La collecte K8s existante (Fluent Bit DaemonSet le plus courant, sinon Vector/Promtail) doit :

1. Parser JSON Lines (`Time_Key timestamp`, `Time_Format %Y-%m-%dT%H:%M:%S.%N%z` — nanos Go RFC3339Nano, cf. `deploy/production/fluentbit-config.yaml`).
2. Distinguer les flux par `RewriteTag` sur `$type` → `es.audit` / `es.export`.
3. Forwarder vers deux index ELK séparés : `kube-vdi-audit-*` et `kube-vdi-export-*`, plus un index de repli `kube-vdi-app-*` pour les lignes backend non-audit (logs Go/Gin, panics — indispensable §7.5/incident, sinon perdues).

Un exemple est fourni dans `deploy/production/fluentbit-config.yaml` (ConfigMap `fluent-bit-audit-config`) — adapter `Host`/`Port` à l'ELK réel et l'inclure dans `kustomization.yaml` (déjà référencé, à activer selon la stack). Si le SIEM est hors cluster, ajouter son FQDN en egress dans `ciliumnetworkpolicy.yaml` (`toFQDNs`).

Vérification : `curl POST /api/v1/vdi-sessions` doit apparaître dans Kibana `kube-vdi-audit-*` en < 1 min ; `GET /transfers/:id/download` dans `kube-vdi-export-*`.

### Rétention 6 mois (7.2)

ILM Elasticsearch 180 j sur les deux index (voir `docs/audit.md` § Rétention) :

```json
PUT _ilm/policy/kube-vdi-audit {"policy":{"phases":{"hot":{"actions":{}},"delete":{"min_age":"180d","actions":{"delete":{}}}}}}
PUT _ilm/policy/kube-vdi-export {"policy":{"phases":{"hot":{"actions":{}},"delete":{"min_age":"180d","actions":{"delete":{}}}}}}
```

Preuve : `GET _ilm/policy/kube-vdi-*` + `GET _cat/indices/kube-vdi-*?v` + screenshot Kibana. Pas de conservation 6 mois en local (stdout éphémère).

### Intégrité

Posture par défaut : délégation au SIEM (WORM, horodatage ingestion indépendant, RBAC). Faire signer l'attestation de l'exploitant SIEM (template dans `docs/audit.md` § Intégrité) avant mise en production. Sans attestation, prévoir le chaînage local (`audit_chain.go`).

**Note de compatibilité :** KubeVirt v1.8 (GA 2026-03-25) est construit/testé
contre Kubernetes v1.35 plus les deux versions mineures précédentes. Le
`client-go`/`apimachinery` de ce dépôt sont épinglés en v0.36.2 (~Kubernetes 1.36)
— une version mineure au-delà de la fenêtre de compatibilité déclarée de
KubeVirt. C'est un décalage accepté et surveillé (un écart d'une version mineure
est courant), pas un oubli ; à revérifier à chaque montée de version de KubeVirt
ou de client-go.
