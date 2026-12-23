# Traçabilité in-VM — SNDS §7 phase 2

Sous-chantier de l'Epic SNDS §7 (issue #23), en complément du journal
backend (phase 1). **Le journal backend reste la preuve** (hors de portée
d'une VM compromise) ; les sources in-VM décrites ici sont des **indices**
riches mais contournables si l'attaquant obtient root dans la VM.

Principe : l'agent invité (`kube-vdi-agent`, root) collecte des
**métadonnées uniquement** et les remonte via la jambe sortante existante
(body du `POST /api/v1/internal/agent/heartbeat`, 30 s). **Aucune écoute
réseau entrante non-loopback n'est ajoutée dans la VM** (contrainte SPEC).
Seule exception, sur la pile `selkies` : le récepteur webhook d'audit Selkies,
lié strictement à `127.0.0.1:19001` (loopback uniquement, voir D4) ; les piles
`kasmvnc` et batch n'ajoutent aucune écoute.

## Ce qui est tracé

| Source | Event `type` | Contenu | Fiabilité |
|---|---|---|---|
| Log DLP KasmVNC (stack kasmvnc, `data_loss_prevention.logging.level: "info"`) | `clipboard` | `direction` (`in`/`out`), `bytes` (sortie), `mimes` (entrée) | Opposable à kasm-user non-root ; jamais de contenu |
| Webhook audit Selkies (stack selkies) | `clipboard` | `direction` (`in`/`out`), `bytes`, `mimeType` (métadonnée, jamais le contenu) | Opposable à kasm-user non-root ; jamais de contenu |
| Webhook audit Selkies (stack selkies) | `recording` | `action` (`start`/`stop`), `filename` (basename), `bytes` (taille à `stop`), `durationSeconds` | Opposable à kasm-user non-root ; jamais le contenu de l'enregistrement |
| auditd `execve` (`/var/log/audit/audit.log`, clé `vdi-exec`) | `exec` | `binary`, `argv` (tronqué 512), `uid`, `cwd` | Opposable à kasm-user non-root ; collecté sur les deux piles (KasmVNC et Selkies) |
| `~/.bash_history` de kasm-user (fallback si auditd absent) | `shell_fallback` (`source: bash_history`) | `command` (tronqué 512) | Indicatif seulement (contournable) ; collecté sur les deux piles |
| Pipeline CAP-22 (`internal/api/file_handler.go`, décisions opérateur) | ligne `transfer_audit` | `transfer_action` (`upload`/`download`/`review`), `result`, `caseId`, `filename` (basename), `sizeBytes`, `verdict`/motif, `reviewer` | Backend : preuve |

D1 (clipboard) : le niveau `info` loggue direction + taille ; `verbose`
logguerait contenu + frappes clavier (URL-encodés) et **ne doit jamais
être activé** — l'agent ignore de toute façon toute ligne non-métadonnée,
et le type d'event n'a aucun champ contenu (garde-fou compilation + test).
Pas de point bloquant DPO : seul le niveau `info` est déployé.

Event `recording` (Selkies) : émis au démarrage (`action: "start"`) et à
l'arrêt (`action: "stop"`) d'un enregistrement de session ; porte
uniquement le **basename** du fichier (`filename`, normalisé serveur via
`filepath.Base`), la taille en octets (`bytes`, au `stop`) et la durée
(`durationSeconds`, 0 à 7 jours). **Jamais de contenu d'enregistrement**
— le champ n'existe pas dans le type wire. `mimeType` (clipboard Selkies,
≤ 128 caractères) est une métadonnée de type MIME, jamais le presse-papiers.
Tous ces événements restent soumis à la validation backend : `action` ∈
{`start`,`stop`}, basename non vide ≤ 512, `bytes` ≥ 0, `durationSeconds`
∈ [0, 7 j], identité injectée serveur, drop + compteur sinon (le heartbeat
n'échoue jamais). Caveat : au SIGTERM final de l'agent, le récepteur webhook
et le heartbeat s'arrêtent sur le même contexte, si bien que le `stop` émis
à l'arrêt de la session n'est pas délivré ; seuls les arrêts/redémarrages
de Selkies survenus agent vivant (par ex. redémarrage pour changement GPO)
produisent des événements `recording.stop`/`recording.start` observables
(voir `docs/poc/selkies.md`).

D2 (commandes) : modèle de privilèges vérifié — l'agent tourne en root
sur les deux piles (`kasmconfig.go` / `selkiesconfig.go`), l'utilisateur
desktop `kasm-user` est uid/gid 1000 (non-root, `packer/scripts/provision.sh`,
défaut `resolveKasmConfig`). Sur la pile Selkies, Xvfb et Selkies tournent
sous le compte technique `vdi-selkies` (uid/gid 1500) : `/etc/vdi/selkies.env`
est en 0600 root et les enregistrements dans `/var/lib/vdi/recordings` en
0700 `vdi-selkies`, hors de portée de `kasm-user`. auditd voit donc tout
`execve` de kasm-user ; l'historique shell n'est qu'un dégradé documenté.

D4 (transport) : `internal/agent/audit/` (collecte) → `Buffer` borné
(500, drop-oldest + compteur) → `EventsSource` du heartbeat → validation
stricte backend (`internal/api/audit_events.go` : whitelist de types,
100 events/POST max, champs 512 car., `ts` ±24 h, identité
namespace/session/userId **injectée serveur**, jamais crue du guest) →
`in_vm_event` sur stdout. Le heartbeat ne peut jamais échouer à cause des
traces (décodage tolérant, envoi best-effort).

En pile Selkies, le collecteur commun continue de fournir `exec` et
`shell_fallback` (sa jambe clipboard KasmVNC ne trouve pas de log DLP et ne
produit rien) ; le récepteur webhook loopback de l'agent
(`internal/agent/selkiesconfig/webhook.go`, `127.0.0.1:19001`, `POST /audit`,
bearer HMAC dérivé du jeton maître, corps ≤ 64 KiB, réponse 204) mappe
`clipboard.send`/`clipboard.receive` (direction `out`/`in`, `bytes`,
`mimeType`) et `recording.start`/`recording.stop` (basename, `bytes`,
`durationSeconds`) vers le **même** buffer, sans double comptage. Les
événements `file.*`/`print.*`/`session.*` sont ignorés (transferts de fichiers
Selkies désactivés : `SELKIES_FILE_TRANSFERS=none`).

Limites des enregistrements : les fichiers restent locaux dans
`/var/lib/vdi/recordings` (0700 `vdi-selkies`) ; le POC n'implémente ni export
vers un stockage contrôlé, ni rétention 6 mois, ni lecture depuis le portail.
Le contenu de l'enregistrement n'entre jamais dans les événements d'audit
(seuls le basename, la taille et la durée transitent) ; comme toute source
in-VM, il reste lisible par root dans la VM.

## Format SIEM (JSONL sur stdout)

```json
{"level":"INFO","msg":"in_vm_event","namespace":"vdi-abc","session":"sess-1","userId":"user-1","type":"clipboard","ts":"2026-09-06T...Z","direction":"out","bytes":482,"mimes":0,"mimeType":"text/plain","action":"","filename":"","durationSeconds":0,"binary":"","argv":"","uid":0,"cwd":"","command":"","source":""}
{"level":"INFO","msg":"in_vm_event","namespace":"vdi-abc","session":"sess-1","userId":"user-1","type":"recording","ts":"2026-09-06T...Z","direction":"","bytes":2048,"mimes":0,"mimeType":"","action":"stop","filename":"sess-1-1.mp4","durationSeconds":9.5,"binary":"","argv":"","uid":0,"cwd":"","command":"","source":""}
{"level":"INFO","msg":"transfer_audit","userId":"user-1","namespace":"vdi-abc","transfer_action":"upload","caseId":"<uuid>","filename":"report.pdf","sizeBytes":1234,"result":"approved","reviewer":"","detail":""}
```

Exemples de requêtes (Loki/Jq) :

```bash
# Copies sortantes par utilisateur (egress clipboard)
jq 'select(.msg=="in_vm_event" and .type=="clipboard" and .direction=="out") | {userId, bytes, ts}'

# Exécutions sudo invitées
jq 'select(.msg=="in_vm_event" and .type=="exec" and .binary=="sudo")'

# Transferts refusés (malware / opérateur)
jq 'select(.msg=="transfer_audit" and .result=="rejected")'
```

## Contournabilité (à reprendre dans l'AARR)

- Un root dans la VM peut falsifier/couper toutes ces sources : ce sont
  des **indices**, la **preuve** reste le journal backend/SIEM.
- `shell_fallback` est contournable sans root (`HISTFILE=`, autre shell,
  espace préfixe) : chaque event porte sa `source`, le SIEM ne doit
  jamais le traiter comme opposable.
- `clipboard`/`exec`/`recording` sont opposables à kasm-user **non-root**
  uniquement. Le webhook Selkies (stack `selkies`) est la source équivalente
  au log DLP KasmVNC (stack `kasmvnc`) selon l'image du profil.
- Le guest ne peut pas forger `userId`/`sessionId` (écrasés serveur,
  testé) mais peut inonder : bornes + drop + compteur `dropped`.
- Côté backend, le `userId` propriétaire (lecture VdiSession) n'est résolu
  que si le heartbeat contient effectivement des events candidats — un
  heartbeat vide ne coûte aucune lecture API.
- Champs texte bornés à 512 octets avec troncature rune-safe (pas d'UTF-8
  invalide dans la ligne SIEM) ; corps heartbeat plafonné à 64 KiB
  (garde-fou mémoire, pas dimensionné pour un batch complet forgé —
  voir commentaire dans `agent_handler.go`).

## Prérequis image

```bash
# Règle auditd (au build de l'image, sinon seuls clipboard + shell remontent)
auditctl -a always,exit -F arch=b64 -S execve -k vdi-exec
# Vérification manuelle sur VM : en kasm-user, `ls`, puis `ausearch -k vdi-exec`
```

Kill criteria (issue) : si l'utilisateur devenait root sans mitigation →
D2 réduit à l'historique shell, assumé « indice » ; si une version
KasmVNC renomme les clés DLP → retirer le bloc (le collecteur dégrade en
silence, jamais d'échec), documenter ici ; si le format du webhook audit
Selkies change (types d'événements, noms de champs) → le collecteur
dégrade en silence (drop + compteur, jamais d'échec heartbeat) et ce
document doit être mis à jour.
