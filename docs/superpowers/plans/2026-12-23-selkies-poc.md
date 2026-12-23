# POC Selkies (remplacement de KasmVNC) — Plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Valider Selkies 2.1.0 comme substitut de KasmVNC dans une VM KubeVirt : console HTML5, jetons de session émis par le backend, politique clipboard GPO + audit metadata-only, enregistrement de session côté serveur — sans casser l'architecture existante (KubeVirt, NFS, agent sortant, tunnel).

**Architecture:** Stack sélectionnée par `VDI_DESKTOP_STACK` (défaut `kasmvnc`, POC = `selkies`) lue par le backend. En mode `selkies`, l'image installe Selkies dans un venv et un compte `vdi-selkies` distinct de `kasm-user` ; l'agent (`kube-vdi-agent`, root) reste seul propriétaire de la config invité (AD-4) et écrit unités systemd + `selkies.env` ; le backend émet un secret maître par session (Secret K8s, livré par heartbeat) et provoque les jetons de session via l'API opérateur Selkies (`POST /api/tokens`) ; le proxy du portail relaie HTTP/WebSocket en conservant le préfixe `/api/v1/vdi-sessions/<id>/vnc` (option `--subfolder` de Selkies) ; les événements d'audit Selkies (webhook loopback) rejoignent le canal heartbeat existant (`in_vm_event`) ; l'agent démarre/arrête l'enregistrement via `POST/DELETE /api/recording` vers `/var/lib/vdi/recordings`.

**Tech Stack:** Go 1.26 / Gin / gorilla-websocket (backend, agent), Selkies 2.1.0 (Rust, MPL-2.0) + Xvfb + Xfce + systemd (invité), Packer/QEMU (image), React 19 / Vite 8 (portail).

**Spec:** cadrage validé en session du 2026-12-23 (reproduit en § Cadrage ci-dessous) — pas de spec formelle séparée (POC sous spike).

## Cadrage

Contraintes retenues (issues de `docs/specs/specs.md`, `docs/audit-in-vm.md`, `docs/audit.md`) :

- **Bureau HTML5 sans plugin**, proxy WebSocket sécurisé navigateur → invité (CAP-4), tunnel cross-cluster (AD-1..AD-7), latence perçue ≥ 4.0/5.0.
- **Contrôle E/S** : clipboard piloté par GPO dynamique (`VdiProfileSpec.ClipboardEnabled`, CAP-21), audit clipboard **metadata-only** (direction, taille, mime — jamais le contenu, D1), fichiers uniquement via CAP-22 (donc transferts Selkies **désactivés**), pas d'impression/micro/webcam.
- **Enregistrement de sessions** : natif côté serveur (KasmVNC OSS ne l'a pas), exploitable pour la rétention 6 mois SNDS §7.2.
- **Invariants** : pas de PVC, disque système RO, `kasm-user` non-root frontière d'audit, agent invité sans écoute réseau entrante (AD-2), agent seul propriétaire de la config invité (AD-4), jamais de secret dans `status`.

Hors POC (documenté comme limites) : export des enregistrements vers un stockage contrôlé + rétention 6 mois, watermark/censure de zone/rate-limit clavier (perdus avec KasmVNC), lecture des enregistrements dans le portail, suppression de KasmVNC (rollback par flag), multi-onglets simultanés.

## Global Constraints

- Défaut prod : `VDI_DESKTOP_STACK` non défini → `kasmvnc`, aucun comportement existant ne change (tous les tests Go existants passent sans modification fonctionnelle).
- Selkies épinglé à **2.1.0** (`packer/variables.pkr.hcl`, variable `selkies_version`).
- Le secret maître Selkies n'apparaît **jamais** dans les argv (`ExecStart`), `status.*`, les logs, ni un fichier lisible par `kasm-user` ; il transite par le heartbeat et `selkies.env` (0600 root, lu par systemd).
- L'agent n'ouvre qu'**une** écoute : `127.0.0.1:19001` (récepteur webhook audit Selkies), jamais sur une interface réseau (exception locale à AD-2).
- Aucun contenu clipboard/fichier dans les événements d'audit : uniquement métadonnées (`direction`, `bytes`, `mimeType`, `action`, `filename` basename, `durationS`).
- Enregistrements dans `/var/lib/vdi/recordings` (0700 `vdi-selkies`), hors home NFS ; `kasm-user` ne peut ni les lire ni les supprimer.
- Réseau VM : Selkies écoute HTTPS sur `:6901` (certificat snakeoil déjà présent via `ssl-cert`), comme KasmVNC ; le proxy conserve `InsecureSkipVerify` (trust réseau/NetworkPolicy existant).
- `kasmvncconfig`/`kasmvnc.service` intacts dans l'image et le code (rollback).

## Review Focus

- `kasm-user` (non-root) tente de lire le secret maître, `selkies.env`, la table de jetons ou les enregistrements → doit échouer (tests Tasks 4, 11 et contrôle Task 12).
- Changement GPO clipboard pendant un enregistrement : `selkies.service` redémarre → nouveau segment enregistré + événements `recording.stop/start` dans l'audit, pas de trou silencieux (Tasks 4, 11, 12).
- `/vnc-token` appelé avant que Selkies réponde, ou 2e ouverture de console : 503 sans jeton visuel enregistré ; la nouvelle table de jetons remplace l'ancienne (1re console déconnectée, comportement documenté) (Task 8).
- Cross-cluster : les appels backend→VM (jetons) et le proxy WS passent par le tunnel uniquement quand `CROSS_CLUSTER_MODE=true`, sinon dial direct (Tasks 8, 9).
- Jeton de session Selkies uniquement dans le **fragment** URL (`#token=`), jamais dans la query ni les logs ; le jeton visuel du portail reste en query (usage unique) (Tasks 8, 10).

---

### Task 1: Image de base — Xvfb + Selkies 2.1.0 + compte `vdi-selkies`

**Files:**
- Modify: `packer/variables.pkr.hcl` (ajout `selkies_version`)
- Modify: `packer/base-image.pkr.hcl:49` (`environment_vars`)
- Modify: `packer/scripts/provision.sh` (bloc après `kasm-user`, ligne 35)

**Interfaces:**
- Consumes: rien.
- Produces: binaire `/opt/selkies/venv/bin/selkies`, user/groupe `vdi-selkies` (uid/gid 1500), `/var/lib/vdi/recordings` (0700 `vdi-selkies`), paquet `xvfb`. KasmVNC reste installé.

- [ ] **Step 1: Ajouter la variable Packer**

Dans `packer/variables.pkr.hcl` :

```hcl
variable "selkies_version" {
  type    = string
  default = "2.1.0"
}
```

Dans `packer/base-image.pkr.hcl` :

```hcl
  environment_vars  = [
    "KASMVNC_DEB_URL=${var.kasmvnc_deb_url}",
    "SELKIES_VERSION=${var.selkies_version}",
  ]
```

- [ ] **Step 2: Étendre `packer/scripts/provision.sh`**

Ajouter après le bloc KasmVNC (fin de fichier) :

```bash
# POC Selkies : serveur de streaming + Xvfb ; KasmVNC reste installé pour
# le rollback (VDI_DESKTOP_STACK=kasmvnc).
apt-get install -y xvfb python3-venv python3-pip
getent group vdi-selkies >/dev/null || groupadd --gid 1500 vdi-selkies
getent passwd vdi-selkies >/dev/null || useradd --uid 1500 --gid 1500 \
  --no-create-home --home-dir /var/lib/vdi --shell /usr/sbin/nologin vdi-selkies
install -d -m 0755 -o root -g root /var/lib/vdi
install -d -m 0700 -o vdi-selkies -g vdi-selkies /var/lib/vdi/recordings \
  /var/lib/vdi/recordings
python3 -m venv /opt/selkies/venv
/opt/selkies/venv/bin/pip install --no-cache-dir "selkies==${SELKIES_VERSION}"
```

- [ ] **Step 3: Vérifier la syntaxe**

Run: `bash -n packer/scripts/provision.sh`
Expected: exit 0.

- [ ] **Step 4: Vérifier dans une VM construite (fait en Task 12)**

Run (dans la VM) : `id vdi-selkies && /opt/selkies/venv/bin/selkies --version && test -x /usr/bin/Xvfb && stat -c '%a %U' /var/lib/vdi/recordings`
Expected: `uid=1500(vdi-selkies) gid=1500(vdi-selkies)`, version `2.1.0`, `700 vdi-selkies`.

- [ ] **Step 5: Commit**

```bash
git add packer/variables.pkr.hcl packer/base-image.pkr.hcl packer/scripts/provision.sh
git commit -m "feat(poc): install Selkies 2.1.0 and Xvfb in base image"
```

---

### Task 2: Paquet partagé `internal/desktop` (sélection de stack)

**Files:**
- Create: `portal-backend/internal/desktop/stack.go`
- Test: `portal-backend/internal/desktop/stack_test.go`

**Interfaces:**
- Produces: `desktop.StackKasmVNC`, `desktop.StackSelkies`, `desktop.Current() string` — consommé par `internal/api`, `internal/controllers`, `internal/proxy`, `cmd/kube-vdi-agent`.

- [ ] **Step 1: Écrire le test qui échoue**

```go
package desktop

import "testing"

func TestCurrent_DefaultsToKasmVNC(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	if got := Current(); got != StackKasmVNC {
		t.Fatalf("Current() = %q, want %q", got, StackKasmVNC)
	}
}

func TestCurrent_UnknownValueFallsBackToKasmVNC(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkiez")
	if got := Current(); got != StackKasmVNC {
		t.Fatalf("Current() = %q, want %q", got, StackKasmVNC)
	}
}

func TestCurrent_Selkies(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	if got := Current(); got != StackSelkies {
		t.Fatalf("Current() = %q, want %q", got, StackSelkies)
	}
}
```

- [ ] **Step 2: Lancer le test pour le voir échouer**

Run: `cd portal-backend && go test ./internal/desktop/ -run TestCurrent -v`
Expected: FAIL (`undefined: Current`, etc.).

- [ ] **Step 3: Implémenter**

```go
// Package desktop centralise la sélection de la pile de bureau invitée
// (KasmVNC historique ou Selkies POC) lue depuis VDI_DESKTOP_STACK.
package desktop

import "os"

const (
	StackKasmVNC = "kasmvnc"
	StackSelkies = "selkies"
)

// Current retourne la pile sélectionnée. Toute valeur autre que "selkies"
// retombe sur kasmvnc : une variable absente ou mal orthographiée ne doit
// jamais couper l'accès console en production.
func Current() string {
	if os.Getenv("VDI_DESKTOP_STACK") == StackSelkies {
		return StackSelkies
	}
	return StackKasmVNC
}
```

- [ ] **Step 4: Lancer le test**

Run: `cd portal-backend && go test ./internal/desktop/ -v`
Expected: PASS (3 tests).

- [ ] **Step 5: Commit**

```bash
git add portal-backend/internal/desktop/
git commit -m "feat(poc): add desktop stack selector (kasmvnc|selkies)"
```

---

### Task 3: Client API Selkies (`internal/desktop/selkies`)

**Files:**
- Create: `portal-backend/internal/desktop/selkies/client.go`
- Test: `portal-backend/internal/desktop/selkies/client_test.go`

**Interfaces:**
- Produces: `selkies.Client{Origin, Subfolder, MasterToken, HTTP}` et méthodes `SetTokens(ctx, map[string]Token) error`, `Health(ctx) error`, `RecordingActive(ctx) (bool, error)`, `StartRecording(ctx, absPath string) error`, `StopRecording(ctx) error` ; `selkies.Token{Role string; Slot []int}`. Utilisé par `internal/api` (Task 8) et `cmd/kube-vdi-agent` (Task 11).

- [ ] **Step 1: Écrire les tests**

```go
package selkies

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &Client{
		Origin:      srv.URL,
		Subfolder:   "/api/v1/vdi-sessions/s1/vnc",
		MasterToken: "master-xyz",
		HTTP:        srv.Client(),
	}, srv
}

func TestSetTokens_PostsTableUnderSubfolderWithBearer(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	})
	c.HTTP.Timeout = 2 * time.Second
	err := c.SetTokens(context.Background(), map[string]Token{"tok-1": {Role: "controller"}})
	if err != nil {
		t.Fatalf("SetTokens: %v", err)
	}
	if gotPath != "/api/v1/vdi-sessions/s1/vnc/api/tokens" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer master-xyz" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	var table map[string]Token
	if err := json.Unmarshal([]byte(gotBody), &table); err != nil || table["tok-1"].Role != "controller" {
		t.Errorf("body = %q (err %v)", gotBody, err)
	}
}

func TestSetTokens_Non2xxIsError(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	})
	if err := c.SetTokens(context.Background(), map[string]Token{}); err == nil {
		t.Fatal("expected error on 401")
	}
}

func TestRecordingLifecycle(t *testing.T) {
	var calls []string
	var recPath string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/vdi-sessions/s1/vnc/api/recording":
			_, _ = w.Write([]byte(`{"active":false}`))
		case r.Method == http.MethodPost:
			var body struct{ Path string `json:"path"` }
			_ = json.NewDecoder(r.Body).Decode(&body)
			recPath = body.Path
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})
	active, err := c.RecordingActive(context.Background())
	if err != nil || active {
		t.Fatalf("RecordingActive = %v, %v", active, err)
	}
	if err := c.StartRecording(context.Background(), "/var/lib/vdi/recordings/s1-1.mp4"); err != nil {
		t.Fatalf("StartRecording: %v", err)
	}
	if err := c.StopRecording(context.Background()); err != nil {
		t.Fatalf("StopRecording: %v", err)
	}
	if recPath != "/var/lib/vdi/recordings/s1-1.mp4" {
		t.Errorf("recording path = %q", recPath)
	}
	if len(calls) != 3 {
		t.Errorf("calls = %v", calls)
	}
}
```

- [ ] **Step 2: Lancer pour échouer**

Run: `cd portal-backend && go test ./internal/desktop/selkies/ -v`
Expected: FAIL (package/type absent).

- [ ] **Step 3: Implémenter `client.go`**

```go
// Package selkies est le client HTTP de l'API opérateur du serveur Selkies
// (mode "secure" : en-tête Authorization: Bearer <master token>).
package selkies

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type Token struct {
	Role string `json:"role"` // "controller" | "viewer"
	Slot []int  `json:"slot"` // nil : pas de gamepad dans le POC
}

type Client struct {
	Origin      string // https://<ip>:6901 (backend) ou https://127.0.0.1:6901 (agent)
	Subfolder   string // /api/v1/vdi-sessions/<name>/vnc
	MasterToken string
	HTTP        *http.Client
}

func (c *Client) url(path string) string {
	return strings.TrimSuffix(c.Origin, "/") + strings.TrimSuffix(c.Subfolder, "/") + path
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.MasterToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := out
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return nil, fmt.Errorf("selkies %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return out, nil
}

// SetTokens remplace la table des jetons de session du serveur.
func (c *Client) SetTokens(ctx context.Context, tokens map[string]Token) error {
	b, err := json.Marshal(tokens)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/api/tokens", b)
	return err
}

// Health vérifie que le serveur répond (route ouverte /api/health).
func (c *Client) Health(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/api/health", nil)
	return err
}

// RecordingActive indique si un enregistrement est en cours.
func (c *Client) RecordingActive(ctx context.Context) (bool, error) {
	out, err := c.do(ctx, http.MethodGet, "/api/recording", nil)
	if err != nil {
		return false, err
	}
	var st struct {
		Active bool `json:"active"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return false, fmt.Errorf("selkies recording status: %w", err)
	}
	return st.Active, nil
}

// StartRecording démarre un enregistrement vers un chemin absolu .mp4.
func (c *Client) StartRecording(ctx context.Context, absPath string) error {
	b, err := json.Marshal(map[string]string{"path": absPath})
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/api/recording", b)
	return err
}

// StopRecording arrête l'enregistrement courant (et finalise les fichiers).
func (c *Client) StopRecording(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/recording", nil)
	return err
}
```

- [ ] **Step 4: Lancer les tests**

Run: `cd portal-backend && go test ./internal/desktop/selkies/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add portal-backend/internal/desktop/selkies/
git commit -m "feat(poc): add Selkies operator API client"
```

---

### Task 4: Agent — `internal/agent/selkiesconfig` (config + unités systemd) et câblage heartbeat

**Files:**
- Create: `portal-backend/internal/agent/selkiesconfig/selkiesconfig.go`
- Create: `portal-backend/internal/agent/selkiesconfig/selkiesconfig_test.go`
- Modify: `portal-backend/internal/agent/heartbeat/heartbeat.go` (`KasmConfig` + `heartbeatResponse` + `sendHeartbeat`)
- Modify: `portal-backend/cmd/kube-vdi-agent/main.go` (`Config.Stack`, branche `selkies`)

**Interfaces:**
- Consumes: `heartbeat.KasmConfig` étendu (`SelkiesMasterToken string`, `ClipboardEnabled bool`) ; `audit.InVmEvent` (Task 5).
- Produces: `selkiesconfig.Config{PosixUID, PosixGID, Resolution, MasterToken, ClipboardEnabled, Subfolder, HomeDir, SessionName}` et `selkiesconfig.Apply(cfg) error` ; `selkiesconfig.AuditToken(master) string`. Écrit `/etc/vdi/selkies.env`, `/etc/vdi/selkies.applied.hash`, unités `vdi-xserver.service`, `vdi-desktop.service`, `selkies.service`.

- [ ] **Step 1: Étendre le heartbeat (payload + réponse)**

Dans `internal/agent/heartbeat/heartbeat.go` :

```go
type KasmConfig struct {
	PosixUID          int64
	PosixGID          int64
	VncPassword       string
	Resolution        string
	SelkiesMasterToken string
	ClipboardEnabled   bool
}
```

Dans `heartbeatResponse.Data` ajouter `SelkiesMasterToken string json:"selkiesMasterToken"` ; dans `sendHeartbeat`, après décodage, affecter `kasmConfig.ClipboardEnabled = data.ClipboardEnabled` et `kasmConfig.SelkiesMasterToken = data.SelkiesMasterToken`. Mettre à jour les tests existants de `heartbeat` si le littéral `KasmConfig` est comparé (ajouter les zéros).

- [ ] **Step 2: Écrire les tests `selkiesconfig_test.go` (échouent d'abord)**

Stubber comme `kasmconfig_test.go` : `unitDir`, `envPath`, `hashPath`, `runCmd`, `chown`.

```go
func TestApply_WritesEnvAndUnits_NoMasterInArgv(t *testing.T) {
	dir := t.TempDir()
	stubPaths(t, dir) // unitPath, envPath, hashPath sous dir ; runCmd no-op ; chown no-op
	err := Apply(Config{
		PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080",
		MasterToken: "master-secret-123", ClipboardEnabled: true,
		Subfolder: "/api/v1/vdi-sessions/s1/vnc", HomeDir: filepath.Join(dir, "home"),
		SessionName: "s1",
	})
	if err != nil { t.Fatalf("Apply: %v", err) }
	env := string(mustRead(t, envPath))
	for _, want := range []string{
		"SELKIES_MASTER_TOKEN=master-secret-123",
		"SELKIES_HTTPS_PORT=6901",
		"SELKIES_SUBFOLDER=/api/v1/vdi-sessions/s1/vnc",
		"SELKIES_ENABLE_CLIPBOARD=true",
		"SELKIES_FILE_TRANSFERS=none",
		"SELKIES_PRINTING_ENABLED=false",
		"SELKIES_AUDIT_WEBHOOK_URL=http://127.0.0.1:19001/audit",
		"SELKIES_ENABLE_BASIC_AUTH=false",
	} {
		if !strings.Contains(env, want) { t.Errorf("env missing %q", want) }
	}
	unit := string(mustRead(t, unitPath))
	if strings.Contains(unit, "master-secret-123") { t.Error("master token must not be in ExecStart") }
	if !strings.Contains(unit, "EnvironmentFile=/etc/vdi/selkies.env") { t.Error("unit must use EnvironmentFile") }
	if !strings.Contains(unit, "User=vdi-selkies") { t.Error("selkies must not run as kasm-user") }
	if fi, _ := os.Stat(envPath); fi.Mode().Perm() != 0o600 { t.Errorf("env mode = %v", fi.Mode()) }
}

func TestApply_ClipboardToggleChangesHashAndFlag(t *testing.T) {
	dir := t.TempDir(); stubPaths(t, dir)
	base := Config{PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080", MasterToken: "m", Subfolder: "/s", HomeDir: filepath.Join(dir, "home"), SessionName: "s1"}
	if err := Apply(base); err != nil { t.Fatal(err) }
	if err := Apply(base); err != nil { t.Fatal(err) } // idempotent, pas de restart
	base.ClipboardEnabled = true
	if err := Apply(base); err != nil { t.Fatal(err) }
	if !strings.Contains(string(mustRead(t, envPath)), "SELKIES_ENABLE_CLIPBOARD=true") { t.Error("flag not updated") }
}

func TestAuditToken_Deterministic(t *testing.T) {
	if AuditToken("m") != AuditToken("m") || AuditToken("m") == AuditToken("n") { t.Fatal("AuditToken must be deterministic HMAC") }
}
```

- [ ] **Step 3: Implémenter `selkiesconfig.go`**

Points imposés (pas de shell string, argv/env slices, patterns de `kasmconfig.go`) :

- Variables de paquet surchargeables par les tests (comme `kasmconfig.go`) : `envPath = "/etc/vdi/selkies.env"`, `hashPath = "/etc/vdi/selkies.applied.hash"`, `xserverUnitPath = "/etc/systemd/system/vdi-xserver.service"`, `desktopUnitPath = "/etc/systemd/system/vdi-desktop.service"`, `unitPath = "/etc/systemd/system/selkies.service"`, `runCmd`, `chown`.

```go
type Config struct {
	PosixUID         int64
	PosixGID         int64
	Resolution       string
	MasterToken      string
	ClipboardEnabled bool
	Subfolder        string
	HomeDir          string
	SessionName      string
}

func AuditToken(master string) string {
	m := hmac.New(sha256.New, []byte(master))
	m.Write([]byte("selkies-audit-webhook"))
	return hex.EncodeToString(m.Sum(nil))
}
```

`Apply(cfg)` : valide (uid/gid > 0, MasterToken non vide, Subfolder et Resolution préfixés `/` et `WxH`, HomeDir non vide, SessionName nom DNS valide) ; hash SHA-256 de tous les champs → si égal au marqueur `/etc/vdi/selkies.applied.hash`, return nil ; sinon :
1. remap `kasm-user` (uid/gid/home) + chown home (reprendre `remapUser`/chown de `kasmconfig` ; extraire ces helpers dans un petit paquet `internal/agent/posixuser` utilisé par les deux, sans changer le comportement de `kasmconfig`).
2. écrit `/etc/vdi/selkies.env` (0600 root, atomique) — contenu exact :

```
DISPLAY=:1
XDG_RUNTIME_DIR=/run/vdi-selkies
SELKIES_MASTER_TOKEN=<MasterToken>
SELKIES_PUBLIC=true
SELKIES_HTTPS_PORT=6901
SELKIES_ENABLE_BASIC_AUTH=false
SELKIES_SUBFOLDER=<Subfolder>
SELKIES_MODE=websockets
SELKIES_ENABLE_RESIZE=false
SELKIES_ENABLE_CLIPBOARD=<true|false>
SELKIES_ENABLE_BINARY_CLIPBOARD=false
SELKIES_FILE_TRANSFERS=none
SELKIES_PRINTING_ENABLED=false
SELKIES_MICROPHONE_ENABLED=false
SELKIES_WEBCAM_ENABLED=false
SELKIES_AUDIO_ENABLED=false
SELKIES_AUDIT_WEBHOOK_URL=http://127.0.0.1:19001/audit
SELKIES_AUDIT_WEBHOOK_TOKEN=<AuditToken(MasterToken)>
```

3. écrit les unités (0644) :

```ini
# /etc/systemd/system/vdi-xserver.service
[Unit]
Description=VDI X server (Xvfb :1)
After=network.target

[Service]
Type=simple
User=vdi-selkies
RuntimeDirectory=vdi-selkies
RuntimeDirectoryMode=0755
ExecStart=/usr/bin/Xvfb :1 -screen 0 1920x1080x24 -ac -nolisten tcp
Restart=always

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/vdi-desktop.service
[Unit]
Description=VDI Xfce desktop (kasm-user)
After=vdi-xserver.service
Requires=vdi-xserver.service

[Service]
Type=simple
User=kasm-user
Environment=DISPLAY=:1
Environment=XDG_RUNTIME_DIR=/run/kasm-desktop
RuntimeDirectory=kasm-desktop
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/startxfce4
Restart=always

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/selkies.service
[Unit]
Description=Selkies streaming server
After=vdi-xserver.service vdi-desktop.service
Requires=vdi-xserver.service

[Service]
Type=simple
User=vdi-selkies
EnvironmentFile=/etc/vdi/selkies.env
ExecStart=/opt/selkies/venv/bin/selkies
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
```

4. `systemctl daemon-reload` ; `systemctl enable --now vdi-xserver vdi-desktop` ; `systemctl restart selkies` ; écrit le marqueur (0600 root). En cas d'échec avant le marqueur, le prochain heartbeat retente.

Le `Resolution` fixe la taille Xvfb (`WxHx24`, segmenter sur `x` comme `kasmconfig.parseResolution`).

- [ ] **Step 4: Câbler `cmd/kube-vdi-agent/main.go`**

Dans `loadConfig()` : lire `stack := os.Getenv("VDI_DESKTOP_STACK")` (défaut `desktop.StackKasmVNC`), l'exposer dans `Config.Stack`. Dans la branche `!batchMode` quand `stack == desktop.StackSelkies` :

```go
subfolder := "/api/v1/vdi-sessions/" + name + "/vnc"
cfg.Heartbeat.ApplyClipboard = nil // la politique passe par ApplyKasmConfig (hash unique)
cfg.Heartbeat.ApplyKasmConfig = func(kc heartbeat.KasmConfig) error {
	// compléter les zéros comme la branche KasmVNC (uid/gid/résolution bootstrap)
	return selkiesconfig.Apply(selkiesconfig.Config{
		PosixUID: kc.PosixUID, PosixGID: kc.PosixGID, Resolution: kc.Resolution,
		MasterToken: kc.SelkiesMasterToken, ClipboardEnabled: kc.ClipboardEnabled,
		Subfolder: subfolder, HomeDir: homeDir, SessionName: name,
	})
}
cfg.BootstrapKasmConfig = &heartbeat.KasmConfig{PosixUID: 1000, PosixGID: 1000, Resolution: defaultKasmResolution}
```

Bootstrap : aucun secret en cloud-init. `BootstrapKasmConfig` n'a pas de `SelkiesMasterToken` au démarrage ; dans `run(ctx, cfg)`, n'appeler le bootstrap que si `cfg.Stack != desktop.StackSelkies` (en selkies, la première application a lieu au premier heartbeat réussi qui fournit `SelkiesMasterToken`).

- [ ] **Step 5: Lancer les tests**

Run: `cd portal-backend && go test ./internal/agent/... ./cmd/kube-vdi-agent/ -v`
Expected: PASS (nouveaux tests + existants ; `kasmconfig` inchangé fonctionnellement).

- [ ] **Step 6: Commit**

```bash
git add portal-backend/internal/agent/selkiesconfig portal-backend/internal/agent/posixuser portal-backend/internal/agent/kasmconfig portal-backend/internal/agent/heartbeat portal-backend/cmd/kube-vdi-agent
git commit -m "feat(poc): agent applies Selkies config, units and clipboard policy"
```

---

### Task 5: Agent — récepteur webhook audit Selkies + mapping `InVmEvent`

**Files:**
- Create: `portal-backend/internal/agent/selkiesconfig/webhook.go`
- Create: `portal-backend/internal/agent/selkiesconfig/webhook_test.go`
- Modify: `portal-backend/internal/agent/audit/types.go` (+ `types_test.go`)
- Modify: `portal-backend/cmd/kube-vdi-agent/main.go` (goroutine récepteur + `EventsSource`)

**Interfaces:**
- Consumes: `audit.Buffer`, `audit.InVmEvent`, `selkiesconfig.AuditToken`.
- Produces: `selkiesconfig.MapWebhookEvent(raw []byte, now time.Time) (audit.InVmEvent, bool)` ; `selkiesconfig.Receiver{Addr, TokenSource, Buffer}` avec `Serve(ctx) error` ; types `audit.EventRecording = "recording"` ; champs `MimeType`, `Action`, `Filename`, `DurationS` sur `audit.InVmEvent`.

- [ ] **Step 1: Étendre `audit.InVmEvent` (test d'abord dans `types_test.go`)**

Ajouter au test existant de troncature un cas :

```go
func TestTruncateFields_NewSelkiesFields(t *testing.T) {
	long := strings.Repeat("a", MaxFieldLen+10)
	e := InVmEvent{Type: EventRecording, Action: "stop", Filename: long, DurationS: 12.5, MimeType: "text/plain"}
	got := e.TruncateFields()
	if len(got.Filename) != MaxFieldLen { t.Fatalf("filename len = %d", len(got.Filename)) }
	if got.DurationS != 12.5 || got.MimeType != "text/plain" { t.Fatal("fields lost") }
}
```

Puis dans `types.go` :

```go
const EventRecording = "recording"

type InVmEvent struct {
	Type string    `json:"type"`
	Ts   time.Time `json:"ts"`

	// Clipboard (EventClipboard) — direction "out" = invité→client, "in" = client→invité.
	Direction string  `json:"direction,omitempty"`
	Bytes     int64   `json:"bytes,omitempty"`
	Mimes     int     `json:"mimes,omitempty"`
	MimeType  string  `json:"mimeType,omitempty"` // Selkies : mime_type du webhook (métadonnée, jamais le contenu)

	// Recording (EventRecording, Selkies).
	Action    string  `json:"action,omitempty"`    // "start" | "stop"
	Filename  string  `json:"filename,omitempty"`  // basename
	DurationS float64 `json:"durationSeconds,omitempty"`

	// Exec / shell_fallback inchangés.
	Binary  string `json:"binary,omitempty"`
	Argv    string `json:"argv,omitempty"`
	UID     int64  `json:"uid,omitempty"`
	CWD     string `json:"cwd,omitempty"`
	Command string `json:"command,omitempty"`
	Source  string `json:"source,omitempty"`
}
```

`TruncateFields` tronque aussi `MimeType`, `Action`, `Filename`.

- [ ] **Step 2: Écrire `webhook_test.go` (échoue)**

```go
func TestMapWebhookEvent_ClipboardSend(t *testing.T) {
	raw := []byte(`{"event":"clipboard.send","mime_type":"text/plain","size_bytes":42,"ts":"2026-12-23T10:00:00.000Z"}`)
	ev, ok := MapWebhookEvent(raw, time.Now())
	if !ok { t.Fatal("expected event") }
	if ev.Type != audit.EventClipboard || ev.Direction != "out" || ev.Bytes != 42 || ev.MimeType != "text/plain" {
		t.Fatalf("got %+v", ev)
	}
	if ev.Ts.UTC().Format(time.RFC3339) != "2026-12-23T10:00:00Z" { t.Errorf("ts = %v", ev.Ts) }
}

func TestMapWebhookEvent_ClipboardReceive(t *testing.T) {
	ev, ok := MapWebhookEvent([]byte(`{"event":"clipboard.receive","mime_type":"image/png","size_bytes":1000,"multipart":true}`), time.Now())
	if !ok || ev.Direction != "in" || ev.Bytes != 1000 || ev.MimeType != "image/png" { t.Fatalf("got %+v ok=%v", ev, ok) }
}

func TestMapWebhookEvent_RecordingStop(t *testing.T) {
	ev, ok := MapWebhookEvent([]byte(`{"event":"recording.stop","filename":"/var/lib/vdi/recordings/s1-1.mp4","size_bytes":2048,"duration_s":9.5}`), time.Now())
	if !ok || ev.Type != audit.EventRecording || ev.Action != "stop" || ev.Filename != "s1-1.mp4" || ev.DurationS != 9.5 || ev.Bytes != 2048 {
		t.Fatalf("got %+v ok=%v", ev, ok)
	}
}

func TestMapWebhookEvent_IgnoresFileAndUnknown(t *testing.T) {
	for _, raw := range []string{`{"event":"file.download","filename":"a","size_bytes":1}`, `{"event":"session.connect","role":"controller"}`, `not json`} {
		if _, ok := MapWebhookEvent([]byte(raw), time.Now()); ok { t.Errorf("expected ignore for %s", raw) }
	}
}

func TestReceiver_RequiresBearerAndBuffers(t *testing.T) {
	buf := &audit.Buffer{}
	r := &Receiver{Addr: "127.0.0.1:0", TokenSource: func() string { return "audit-tok" }, Buffer: buf}
	srv := httptest.NewServer(r.handler())
	defer srv.Close()
	resp, _ := http.Post(srv.URL+"/audit", "application/json", strings.NewReader(`{"event":"clipboard.send","size_bytes":1}`))
	if resp.StatusCode != http.StatusUnauthorized { t.Fatalf("status = %d", resp.StatusCode) }
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/audit", strings.NewReader(`{"event":"clipboard.send","mime_type":"text/plain","size_bytes":7}`))
	req.Header.Set("Authorization", "Bearer audit-tok")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusNoContent { t.Fatalf("status = %d", resp.StatusCode) }
	if got := buf.Drain(); len(got) != 1 || got[0].Bytes != 7 { t.Fatalf("buffer = %+v", got) }
}
```

- [ ] **Step 3: Implémenter `webhook.go`**

```go
type webhookEvent struct {
	Event     string  `json:"event"`
	Ts        string  `json:"ts"`
	MimeType  string  `json:"mime_type"`
	SizeBytes int64   `json:"size_bytes"`
	Filename  string  `json:"filename"`
	DurationS float64 `json:"duration_s"`
}

func MapWebhookEvent(raw []byte, now time.Time) (audit.InVmEvent, bool) {
	var w webhookEvent
	if err := json.Unmarshal(raw, &w); err != nil || w.Event == "" {
		return audit.InVmEvent{}, false
	}
	ts := now
	if t, err := time.Parse(time.RFC3339Nano, w.Ts); err == nil {
		ts = t
	}
	switch w.Event {
	case "clipboard.send":
		return audit.InVmEvent{Type: audit.EventClipboard, Ts: ts, Direction: "out", Bytes: w.SizeBytes, MimeType: w.MimeType}, true
	case "clipboard.receive":
		return audit.InVmEvent{Type: audit.EventClipboard, Ts: ts, Direction: "in", Bytes: w.SizeBytes, MimeType: w.MimeType}, true
	case "recording.start":
		return audit.InVmEvent{Type: audit.EventRecording, Ts: ts, Action: "start", Filename: filepath.Base(w.Filename)}, true
	case "recording.stop":
		return audit.InVmEvent{Type: audit.EventRecording, Ts: ts, Action: "stop", Filename: filepath.Base(w.Filename), Bytes: w.SizeBytes, DurationS: w.DurationS}, true
	default:
		return audit.InVmEvent{}, false
	}
}
```

`Receiver.Serve(ctx)` : `http.Server` sur `Addr` (`127.0.0.1:19001`), `handler()` sert uniquement `POST /audit` : vérifie `Authorization` en temps constant (`subtle.ConstantTimeCompare` sur `"Bearer "+TokenSource()`, refus si la valeur est vide), lit le corps limité à 64 KiB, mappe, ajoute au `Buffer`, répond **204** (même si l'événement est ignoré), 401 sinon, 400 JSON invalide, 405 méthode. `Shutdown` sur `ctx.Done()`. Exposer `handler()` pour le test.

- [ ] **Step 4: Câbler dans `cmd/kube-vdi-agent/main.go`**

Pour `stack == selkies` : créer un `audit.Buffer` dédié, lancer `go receiver.Serve(ctx)` (goroutine indépendante, comme `logstream`), et brancher `cfg.Heartbeat.EventsSource` sur ce buffer **à la place** du `audit.Collector` KasmVNC (pas de tail de log DLP). `Receiver.TokenSource func() string` retourne `selkiesconfig.AuditToken(selkiesconfig.CurrentMasterToken())` (variable de paquet mise à jour par `Apply`), vérifiée en temps constant à chaque requête.

- [ ] **Step 5: Lancer les tests**

Run: `cd portal-backend && go test ./internal/agent/... ./cmd/kube-vdi-agent/ -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add portal-backend/internal/agent/audit portal-backend/internal/agent/selkiesconfig portal-backend/cmd/kube-vdi-agent
git commit -m "feat(poc): ingest Selkies audit webhook into heartbeat trace events"
```

---

### Task 6: Backend — validation des événements Selkies

**Files:**
- Modify: `portal-backend/internal/api/audit_events.go`
- Test: `portal-backend/internal/api/audit_events_test.go`
- Modify: `docs/audit-in-vm.md` (table des sources + types)

**Interfaces:**
- Consumes: charge utile heartbeat `events` (champs JSON `mimeType`, `action`, `filename`, `durationSeconds`).
- Produces: `ValidatedInVmEvent` étendu ; types acceptés `clipboard`, `recording` ; `logInVmEvent` émet `mimeType`, `action`, `filename`, `durationSeconds` en plus des clés existantes.

- [ ] **Step 1: Tests (échouent)**

```go
func TestValidateInVmEvents_SelkiesClipboardWithMime(t *testing.T) {
	raw := json.RawMessage(`[{"type":"clipboard","ts":"2026-12-23T10:00:00Z","direction":"out","bytes":42,"mimeType":"text/plain"}]`)
	valid, dropped := ValidateInVmEvents(raw, "vdi-x", "s1", "u1", time.Date(2026, 12, 23, 10, 0, 1, 0, time.UTC))
	if dropped != 0 || len(valid) != 1 || valid[0].MimeType != "text/plain" || valid[0].Bytes != 42 {
		t.Fatalf("valid=%+v dropped=%d", valid, dropped)
	}
}

func TestValidateInVmEvents_Recording(t *testing.T) {
	raw := json.RawMessage(`[{"type":"recording","ts":"2026-12-23T10:00:00Z","action":"stop","filename":"../../etc/s1-1.mp4","bytes":2048,"durationSeconds":9.5}]`)
	valid, dropped := ValidateInVmEvents(raw, "vdi-x", "s1", "u1", time.Date(2026, 12, 23, 10, 0, 1, 0, time.UTC))
	if dropped != 0 || len(valid) != 1 { t.Fatalf("valid=%+v dropped=%d", valid, dropped) }
	if valid[0].Filename != "s1-1.mp4" { t.Errorf("filename = %q, want basename", valid[0].Filename) }
	if valid[0].Action != "stop" || valid[0].DurationS != 9.5 { t.Errorf("got %+v", valid[0]) }
}

func TestValidateInVmEvents_RejectsBadRecordingAndMime(t *testing.T) {
	raw := json.RawMessage(`[{"type":"recording","action":"delete","filename":"x"},{"type":"clipboard","direction":"out","bytes":1,"mimeType":"` + strings.Repeat("a", 200) + `"},{"type":"clipboard","direction":"sideways","bytes":1}]`)
	valid, dropped := ValidateInVmEvents(raw, "vdi-x", "s1", "u1", time.Now())
	if len(valid) != 0 || dropped != 3 { t.Fatalf("valid=%+v dropped=%d", valid, dropped) }
}
```

- [ ] **Step 2: Implémenter dans `audit_events.go`**

Ajouter `inVmEventRecording = "recording"`, constantes `maxInVmMimeLen = 128`, `maxInVmDurationS = 7 * 24 * 3600`. Ajouter les champs à `rawInVmEvent` et `ValidatedInVmEvent` (`MimeType string`, `Action string`, `Filename string`, `DurationS float64` — tags JSON identiques à `audit.InVmEvent` : `mimeType`, `action`, `filename`, `durationSeconds`). Dans `sanitizeInVmEvent` :
- cas `clipboard` : règles existantes + `len(r.MimeType) <= maxInVmMimeLen` (sinon rejet) ;
- cas `recording` : `Action` ∈ {`start`, `stop`} ; `r.Filename = filepath.Base(strings.TrimSpace(r.Filename))` non vide et ≤ `maxInVmFieldLen` ; `DurationS >= 0 && <= maxInVmDurationS` ; `Bytes >= 0` ; identité serveur injectée comme pour les autres.
`logInVmEvent` : ajouter `"mimeType", v.MimeType`, `"action", v.Action`, `"filename", v.Filename`, `"durationSeconds", v.DurationS`.

- [ ] **Step 3: Mettre à jour `docs/audit-in-vm.md`**

Remplacer la ligne de source « Log DLP KasmVNC » par deux lignes : « Log DLP KasmVNC (stack kasmvnc) » et « Webhook audit Selkies (stack selkies) » ; documenter `EventRecording` (jamais de contenu, `filename` basename) et le champ `mimeType`; conserver les kill criteria.

- [ ] **Step 4: Lancer les tests**

Run: `cd portal-backend && go test ./internal/api/ -run TestValidateInVmEvents -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add portal-backend/internal/api/audit_events.go portal-backend/internal/api/audit_events_test.go docs/audit-in-vm.md
git commit -m "feat(poc): validate Selkies clipboard/recording trace events"
```

---

### Task 7: Backend — Secret maître Selkies, cloud-init, heartbeat, `status.desktopStack`

**Files:**
- Modify: `portal-backend/pkg/apis/vdi/v1alpha1/types.go` (`VdiSessionStatus.DesktopStack`)
- Modify: `portal-backend/internal/controllers/vmi.go` (nouveau `ensureSelkiesMasterSecretFor`)
- Modify: `portal-backend/internal/controllers/session_controller.go` (env cloud-init, status, appel secret)
- Modify: `portal-backend/internal/api/agent_handler.go` (`resolveSelkiesMasterToken`, réponse heartbeat)
- Modify: `portal-backend/internal/api/session_handler.go` (mode mock : `desktopStack`, `selkiesMasterToken`)
- Tests: `session_handler_test.go`, `agent_handler_test.go`, tests contrôleurs existants

**Interfaces:**
- Consumes: `desktop.Current()` (Task 2).
- Produces: Secret `<session>-selkies-master` (clé `masterToken`, label `vdi.corp.internal/secret-type: selkies-master`, ownerRef VdiSession) ; variable cloud-init `VDI_DESKTOP_STACK="selkies"` ; `status.desktopStack` ; réponse heartbeat `selkiesMasterToken` + `desktopStack` ; helper `resolveSelkiesMasterToken(ctx, namespace, name) (string, error)` dans `internal/api`.

- [ ] **Step 1: Types CRD**

Dans `types.go`, ajouter à `VdiSessionStatus` :

```go
	// DesktopStack identifie la pile de bureau invité de la session
	// ("kasmvnc" ou "selkies") ; le proxy et l'API l'utilisent pour choisir
	// le protocole de console (Task 8/9).
	DesktopStack string `json:"desktopStack,omitempty"`
```

- [ ] **Step 2: Secret maître (contrôleurs)**

Dans `vmi.go`, copier le motif de `ensureAgentCredentialSecretFor` :

```go
const SelkiesMasterSecretSuffix = "-selkies-master"

// ensureSelkiesMasterSecretFor crée (une fois) le secret maître Selkies de la
// session. Jamais dans status : seuls le backend et l'agent (heartbeat) le lisent.
func ensureSelkiesMasterSecretFor(ctx context.Context, client dynamic.Interface, namespace, name string, ownerRef metav1.OwnerReference) (string, error)
```

Nom `name + SelkiesMasterSecretSuffix`, label `vdi.corp.internal/secret-type: selkies-master` (jamais `user-secret`, sinon il serait réinjecté via la boucle des secrets utilisateur), `stringData.value` (même clé `value` que `SecretValue` pour réutiliser `SecretValue(*existing)`), type `Opaque`.

- [ ] **Step 3: Session controller**

Dans `ReconcileSession`, avant la génération du cloud-init : si `desktop.Current() == desktop.StackSelkies` alors `if _, err := c.ensureSelkiesMasterSecret(ctx, namespace, name, ownerRef); err != nil { return fmt.Errorf(...) }`. Ajouter dans `envLines` (sous `!batchMode`, à côté de `AGENT_SECRET`), toujours : `fmt.Sprintf("VDI_DESKTOP_STACK=%q", desktop.Current())`. Écrire `status.desktopStack` avec la même mécanique que `vncPort`/`status` (autour des lignes 617-683) : `unstructured.SetNestedField(session.Object, desktop.Current(), "status", "desktopStack")` (y compris en `Stopped`, ou retiré comme `vncPort` — suivre le traitement de `vncToken`).

- [ ] **Step 4: Handler heartbeat**

Dans `agent_handler.go` :

```go
// resolveSelkiesMasterToken lit le secret maître de la session (live : Secret
// <name>-selkies-master ; mock : store.sessions[key]["selkiesMasterToken"]).
func resolveSelkiesMasterToken(ctx context.Context, namespace, name string) (string, error)
```

Dans `HandleAgentHeartbeat` (branche batch : renvoyer chaîne vide sans erreur, comme `resolveKasmConfig`), ajouter à la réponse :

```go
"desktopStack":       desktop.Current(),
"selkiesMasterToken": selkiesMasterToken, // vide quand stack != selkies ; clé toujours présente
```

Ne jamais logger la valeur. `Cache-Control: no-store` déjà en place.

- [ ] **Step 5: Mode mock**

Dans `session_handler.go` (création de session, ~lignes 700 et 840) et `agent_handler.resolveSelkiesMasterToken` mock : poser `sess["desktopStack"] = desktop.Current()` et, si selkies, `sess["selkiesMasterToken"] = "mock-selkies-master-" + uuid` ; le heartbeat mock renvoie ce champ.

- [ ] **Step 6: Tests**

- Contrôleur : avec `t.Setenv("VDI_DESKTOP_STACK","selkies")`, le cloud-init contient `VDI_DESKTOP_STACK="selkies"` et le Secret `-selkies-master` existe (fake dynamic client) ; sans la variable, aucun Secret `-selkies-master` et ligne `VDI_DESKTOP_STACK="kasmvnc"`.
- `agent_handler_test.go` : réponse heartbeat selkies contient `selkiesMasterToken` non vide et `desktopStack:"selkies"` ; en kasmvnc, la clé est vide et `vncPassword` inchangé.
- `session_handler_test.go` : statut mock contient `desktopStack`.

Run: `cd portal-backend && go test ./internal/controllers/ ./internal/api/ -v`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add portal-backend/pkg/apis/vdi/v1alpha1/types.go portal-backend/internal/controllers portal-backend/internal/api/agent_handler.go portal-backend/internal/api/session_handler.go portal-backend/internal/api/*_test.go
git commit -m "feat(poc): per-session Selkies master secret, stack status and heartbeat delivery"
```

---

### Task 8: Backend — provisioning du jeton de session Selkies dans `/vnc-token`

**Files:**
- Modify: `portal-backend/internal/api/session_handler.go` (`GenerateVncSessionToken`, branche live + mock)
- Create: `portal-backend/internal/api/selkies_client.go`
- Create: `portal-backend/internal/proxy/selkies_transport.go` (`NewTunnelTransport`)
- Tests: `session_handler_test.go`, `selkies_client_test.go`

**Interfaces:**
- Consumes: `selkies.Client` (Task 3), `resolveSelkiesMasterToken` (Task 7), `proxy.NewTunnelTransport(timeout)` (nouveau), `CrossClusterModeEnabled()` (existant).
- Produces: `newSelkiesClient(ip string, port int64, masterToken string, subfolder string) *selkies.Client` ; réponse JSON de `POST /vdi-sessions/:id/vnc-token` : `{"data":{"token":"<jeton visuel>","selkiesToken":"<jeton de session>"}}` (champ `selkiesToken` absent en kasmvnc) ; erreur 503 `{"error":{"code":"DESKTOP_NOT_READY",...}}`.

- [ ] **Step 1: Transport tunnel exporté**

Dans `internal/proxy/selkies_transport.go` :

```go
// NewTunnelTransport retourne un transport HTTP qui diale chaque connexion via
// le tunnel workload-agent (DialSession), comme la branche cross-cluster de
// HijackVncConnection. TLS non vérifié (certificat auto-signé de l'invité).
func NewTunnelTransport(timeout time.Duration) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			stream, err := DialSession(newTunnelSessionID(host), host, port)
			if err != nil {
				return nil, err
			}
			return tunnelNetConn{stream}, nil
		},
	}
}
```

(`tunnelNetConn` et `newTunnelSessionID` existent déjà dans le paquet `proxy`.)

- [ ] **Step 2: `selkies_client.go`**

```go
func newSelkiesClient(ip string, port int64, masterToken, subfolder string) *selkies.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // trust réseau/NetworkPolicy, comme KasmVNC
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	if CrossClusterModeEnabled() {
		tr = proxy.NewTunnelTransport(5 * time.Second)
	}
	return &selkies.Client{
		Origin:      fmt.Sprintf("https://%s:%d", ip, port),
		Subfolder:   subfolder,
		MasterToken: masterToken,
		HTTP:        &http.Client{Timeout: 10 * time.Second, Transport: tr},
	}
}

func selkiesSubfolder(name string) string {
	return "/api/v1/vdi-sessions/" + url.PathEscape(name) + "/vnc"
}
```

- [ ] **Step 3: `GenerateVncSessionToken` — branche Selkies (test d'abord)**

Dans `session_handler_test.go`, avec un serveur `httptest.NewTLSServer` qui joue `/api/tokens` (vérifie `Authorization: Bearer <master>` et le corps), et une VdiSession en mode mock/live :

```go
func TestGenerateVncSessionToken_SelkiesProvisionsSessionToken(t *testing.T) {
	// mock mode + VDI_DESKTOP_STACK=selkies : le handler renvoie un selkiesToken
	// et le jeton visuel reste enregistré (ValidateVisualTokenNoConsume OK).
}
```

et un test unitaire de `newSelkiesClient` vérifiant `Origin`, `Subfolder`, `MasterToken`.

- [ ] **Step 4: Implémentation**

Dans la branche live, après la vérification de statut `Running`, lire `desktopStack` depuis `session.Object` (`status.desktopStack`, défaut `desktop.StackKasmVNC`). Si `selkies` :

```go
ip, _, _ := unstructured.NestedString(session.Object, "status", "ip")
port, _, _ := unstructured.NestedInt64(session.Object, "status", "vncPort")
master, err := resolveSelkiesMasterToken(ctx, namespace, name)
if err != nil || ip == "" || port == 0 || master == "" {
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "DESKTOP_NOT_READY", "message": "Le bureau Selkies de la session n'est pas prêt."}})
	return
}
b := make([]byte, 16)
if _, err := rand.Read(b); err != nil { /* 500 comme aujourd'hui */ }
selTok := hex.EncodeToString(b)
if err := newSelkiesClient(ip, port, master, selkiesSubfolder(name)).SetTokens(ctx, map[string]selkies.Token{selTok: {Role: "controller"}}); err != nil {
	slog.Error("selkies token provisioning failed", "namespace", namespace, "session", name, "error", err)
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "DESKTOP_NOT_READY", "message": "Le bureau Selkies de la session n'est pas prêt."}})
	return
}
```

Puis enregistrer le jeton visuel comme aujourd'hui et renvoyer `{"data":{"token": token, "selkiesToken": selTok}}` (n'insérer `selkiesToken` que dans ce cas). Ne pas appeler `SetTokens` avec un tableau vide (cela déconnecterait une console active) avant d'avoir un jeton à installer : la table contient toujours exactement le jeton courant (l'ouverture d'une deuxième console remplace le jeton → la première est déconnectée, comportement attendu et documenté).

Branche mock : si `desktop.Current() == desktop.StackSelkies`, générer un `selkiesToken` hexadécimal et le renvoyer avec le jeton visuel (aucun appel réseau).

- [ ] **Step 5: Tests**

Run: `cd portal-backend && go test ./internal/api/ -run TestGenerateVncSessionToken -v && go test ./internal/proxy/ -v`
Expected: PASS (cas kasmvnc inchangés).

- [ ] **Step 6: Commit**

```bash
git add portal-backend/internal/api/session_handler.go portal-backend/internal/api/selkies_client.go portal-backend/internal/api/session_handler_test.go portal-backend/internal/api/selkies_client_test.go portal-backend/internal/proxy/selkies_transport.go
git commit -m "feat(poc): provision Selkies session tokens from /vnc-token"
```

---

### Task 9: Proxy — branche Selkies (HTTP + WebSocket, sous-chemin et sous-protocole)

**Files:**
- Modify: `portal-backend/internal/proxy/session_resolve.go` (`sessionTarget.DesktopStack`)
- Modify: `portal-backend/internal/proxy/websocket_hijack.go` (dispatch avant le contrôle `VncToken`)
- Create: `portal-backend/internal/proxy/selkies_proxy.go`
- Test: `portal-backend/internal/proxy/selkies_proxy_test.go`

**Interfaces:**
- Consumes: `sessionTarget{Namespace, Name, IP, VncPort, VncToken, DesktopStack}`, `desktop.StackSelkies`, `DialSession`.
- Produces: `hijackSelkiesConnection(c *gin.Context, target sessionTarget)` ; comportement : le chemin **complet** (`/api/v1/vdi-sessions/<id>/vnc/...`) est transmis tel quel (Selkies `--subfolder`), aucun en-tête `Authorization`/`Origin`/`Referer` vers l'invité, `Cookie` conservé, `Sec-WebSocket-Protocol` relayé après sélection par l'amont.

- [ ] **Step 1: Résolution**

Dans `session_resolve.go`, ajouter `DesktopStack string` à `sessionTarget`, le remplir en live (`status.desktopStack`) et en mock (`sess["desktopStack"]`), défaut `desktop.StackKasmVNC`. Test dans `session_resolve_test.go`.

- [ ] **Step 2: Écrire les tests proxy (échouent)**

```go
func TestSelkiesProxy_HTTPKeepsFullPathAndStripsAuth(t *testing.T) {
	var gotPath, gotAuth, gotCookie, gotReferer string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotCookie, gotReferer = r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("Cookie"), r.Header.Get("Referer")
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	// câbler SetDynamicClient avec une VdiSession de test (status.running, ip=127.0.0.1,
	// vncPort=port du serveur, desktopStack=selkies) + connexion HTTP générique.
	// Requête : GET /api/v1/vdi-sessions/s1/vnc/api/files/?x=1 avec Cookie: selkies_token=abc et Authorization: Bearer portal-jwt
	// Assertions : gotPath == "/api/v1/vdi-sessions/s1/vnc/api/files/?x=1",
	// gotAuth == "", gotCookie contient "selkies_token=abc", gotReferer == ""
}

func TestSelkiesProxy_WebSocketRelaysSelectedSubprotocol(t *testing.T) {
	// Amont httptest WS : CheckOrigin true, Subprotocols []string{"selkies","selkies.token.tok"},
	// sélectionne "selkies" (le premier de la liste cliente), renvoie un écho.
	// Client gorilla diale le handler Gin (HijackVncConnection) avec
	// Subprotocols []string{"selkies","selkies.token.tok"}. Vérifie :
	// resp.Header.Get("Sec-WebSocket-Protocol") == "selkies", écho OK, aucun Authorization reçu en amont.
}

func TestSelkiesProxy_DoesNotRequireVncToken(t *testing.T) {
	// VdiSession selkies avec status.vncToken vide : la requête HTTP n'est pas
	// refusée en 503 VNC_TOKEN_NOT_FOUND (contrairement à kasmvnc).
}
```

- [ ] **Step 3: Implémenter `selkies_proxy.go` et le dispatch**

Dans `HijackVncConnection`, juste après la résolution de `target` et avant le contrôle `target.VncToken == ""` :

```go
if target.DesktopStack == desktop.StackSelkies {
	hijackSelkiesConnection(c, target)
	return
}
```

`hijackSelkiesConnection` (valide `IP`/port 1..65535, jamais `VncToken`) :
- `httputil.NewSingleHostReverseProxy` ; transport = `sharedVncTransport` ou `NewTunnelTransport` si cross-cluster ; `c.Request.Host = target.Host` ; `Del("Authorization")`, `Del("Referer")`, `Del("Origin")`, `Del("Accept-Encoding")` (évite que le proxy décompresse/altère les réponses WebCodecs/JSON) ; **ne pas** réécrire `URL.Path` (chemin complet conservé) ; `ErrorHandler` → 502 JSON `{"error":{"code":"DESKTOP_NOT_READY"}}` ; `proxy.ServeHTTP(selkiesResponseWriter{c.Writer}, c.Request)` avec `type selkiesResponseWriter struct{ http.ResponseWriter }` déclaré au niveau paquet dans `selkies_proxy.go`.
- **WebSocket** : dans cet ordre —
  1. construire le dialer amont : `websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, HandshakeTimeout: 5*time.Second}` ; si cross-cluster : `NetDialContext` → `DialSession(newTunnelSessionID(target.Name), target.IP, int(target.VncPort))` → `tunnelNetConn{stream}` (même motif que le code KasmVNC).
  2. en-têtes amont : recopier `Sec-WebSocket-Protocol` de la requête cliente (via `websocket.Subprotocols(c.Request)`), **aucun** `Authorization`/`Origin`/`Referer`.
  3. `wsTarget, resp, err := dialer.Dial(fmt.Sprintf("wss://%s:%d%s", target.IP, target.VncPort, c.Request.URL.RequestURI()), headers)` ; en échec → répondre 502 JSON avant tout upgrade (pas de `Upgrade`).
  4. `defer wsTarget.Close()` ; `selected := wsTarget.Subprotocol()`.
  5. upgrader côté navigateur : copie de `upgrader` avec `Subprotocols: nil`, `Upgrade(c.Writer, c.Request, http.Header{"Sec-WebSocket-Protocol": {selected}})` si `selected != ""`, sinon `Upgrade(c.Writer, c.Request, nil)`.
  6. boucle bidirectionnelle identique à l'existant (deadlines 10 s, `closeOnce`, `wg`).

- [ ] **Step 4: Lancer les tests**

Run: `cd portal-backend && go test ./internal/proxy/ -v`
Expected: PASS (nouveaux tests + `websocket_hijack_test.go` KasmVNC inchangé).

- [ ] **Step 5: Commit**

```bash
git add portal-backend/internal/proxy/session_resolve.go portal-backend/internal/proxy/session_resolve_test.go portal-backend/internal/proxy/websocket_hijack.go portal-backend/internal/proxy/selkies_proxy.go portal-backend/internal/proxy/selkies_proxy_test.go
git commit -m "feat(poc): Selkies-aware console proxy (full path, subprotocol relay)"
```

---

### Task 10: Portail — ouverture de la console Selkies

**Files:**
- Modify: `portal-frontend/src/views/Dashboard.tsx:1849-1875`

**Interfaces:**
- Consumes: réponse `POST /api/v1/vdi-sessions/:name/vnc-token` (`data.token`, `data.selkiesToken`).
- Produces: URL console `"/api/v1/vdi-sessions/<name>/vnc/?token=<visuel calé en query>#token=<selkiesToken en fragment>"` ; chemin KasmVNC inchangé.

- [ ] **Step 1: Modifier le handler d'ouverture**

```ts
const res = await response.json();
const token = res.data?.token;
const selkiesToken = res.data?.selkiesToken;
if (token && selkiesToken) {
  // Jeton visuel du portail en query (usage unique), jeton de session
  // Selkies en fragment : jamais envoyé au serveur ni journalisé.
  window.open(
    `/api/v1/vdi-sessions/${name}/vnc/?token=${encodeURIComponent(token)}#token=${encodeURIComponent(selkiesToken)}`,
    '_blank'
  );
} else if (token) {
  const vncPath = encodeURIComponent(`api/v1/vdi-sessions/${name}/vnc/websockify`);
  window.open(`/api/v1/vdi-sessions/${name}/vnc/?token=${token}&path=${vncPath}`, '_blank');
}
```

- [ ] **Step 2: Vérifier**

Run: `cd portal-frontend && npm run build && npm run lint`
Expected: build OK, lint sans nouvelle erreur.

- [ ] **Step 3: Commit**

```bash
git add portal-frontend/src/views/Dashboard.tsx
git commit -m "feat(poc): open Selkies console with fragment session token"
```

---

### Task 11: Agent — superviseur d'enregistrement de session

**Files:**
- Create: `portal-backend/internal/agent/selkiesconfig/recording.go`
- Create: `portal-backend/internal/agent/selkiesconfig/recording_test.go`
- Modify: `portal-backend/cmd/kube-vdi-agent/main.go` (goroutine `Recorder.Run` quand `stack == selkies`)

**Interfaces:**
- Consumes: `selkies.Client` (Task 3), `selkiesconfig.Apply` (crée `/var/lib/vdi/recordings`).
- Produces: `selkiesconfig.Recorder{Client *selkies.Client, Dir string, Session string, Interval time.Duration}` avec `Run(ctx) error` : garantit qu'un enregistrement est actif tant que la session tourne ; arrête proprement sur SIGTERM (`DELETE /api/recording`).

- [ ] **Step 1: Écrire le test (échoue)**

```go
func TestRecorder_StartsWhenInactiveAndStopsOnCancel(t *testing.T) {
	var mu sync.Mutex
	var starts, stops []string
	active := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock(); defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			fmt.Fprintf(w, `{"active":%t}`, active)
		case http.MethodPost:
			var b struct{ Path string `json:"path"` }
			_ = json.NewDecoder(r.Body).Decode(&b)
			starts = append(starts, b.Path); active = true
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			stops = append(stops, "stop"); active = false
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	rc := &Recorder{
		Client:   &selkies.Client{Origin: srv.URL, Subfolder: "/api/v1/vdi-sessions/s1/vnc", MasterToken: "m", HTTP: srv.Client()},
		Dir:      t.TempDir(), Session: "s1", Interval: 10 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rc.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock(); n := len(starts); mu.Unlock()
		if n >= 1 { break }
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	if len(starts) == 0 || !strings.HasPrefix(starts[0], rc.Dir) || !strings.HasSuffix(starts[0], ".mp4") {
		t.Fatalf("starts = %v", starts)
	}
	mu.Unlock()
	cancel()
	if err := <-done; err != nil { t.Fatalf("Run: %v", err) }
	mu.Lock()
	if len(stops) != 1 { t.Fatalf("stops = %v", stops) }
	mu.Unlock()
}
```

- [ ] **Step 2: Implémenter `recording.go`**

```go
type Recorder struct {
	Client   *selkies.Client
	Dir      string        // /var/lib/vdi/recordings
	Session  string        // VDI_SESSION_NAME
	Interval time.Duration // défaut 2s
}

// Run boucle jusqu'à ctx.Done : si le serveur répond et qu'aucun
// enregistrement n'est actif (démarrage, redémarrage sur changement GPO,
// crash), en démarre un nouveau fichier horodaté ; à l'arrêt, ferme
// l'enregistrement en cours (fMP4 : chaque segment est lisible dès sa 1re
// frame, même après coupure brutale).
func (r *Recorder) Run(ctx context.Context) error {
	interval := r.Interval
	if interval == 0 { interval = 2 * time.Second }
	tick := func() {
		hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
		defer hcancel()
		if err := r.Client.Health(hctx); err != nil { return }
		active, err := r.Client.RecordingActive(hctx)
		if err != nil || active { return }
		path := filepath.Join(r.Dir, fmt.Sprintf("%s-%d.mp4", r.Session, time.Now().Unix()))
		if err := r.Client.StartRecording(hctx, path); err != nil {
			slog.Error("selkies recording start failed", "path", path, "error", err)
			return
		}
		slog.Info("selkies recording started", "path", path)
	}
	tick()
	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := r.Client.StopRecording(sctx); err != nil {
				slog.Warn("selkies recording stop failed", "error", err)
			}
			cancel()
			return nil
		case <-time.After(interval):
			tick()
		}
	}
}
```

- [ ] **Step 3: Câbler `main.go`**

Dans `run(ctx, cfg)`, branche `!batchMode && cfg.Stack == desktop.StackSelkies` : lancer le `Recorder` depuis le callback `ApplyKasmConfig`, au premier `Apply` réussi, une seule fois via `sync.Once` :

```go
var recorderOnce sync.Once
apply := func(kc heartbeat.KasmConfig) error {
	if err := selkiesconfig.Apply(/* ... */); err != nil { return err }
	recorderOnce.Do(func() {
		rc := &selkiesconfig.Recorder{
			Client: &selkies.Client{
				Origin: "https://127.0.0.1:6901", Subfolder: subfolder,
				MasterToken: kc.SelkiesMasterToken,
				HTTP: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}},
			},
			Dir: "/var/lib/vdi/recordings", Session: name,
		}
		go func() { _ = rc.Run(ctx) }()
	})
	return nil
}
```

Le `ctx` du closure est celui de `run` (annulé sur SIGTERM → `StopRecording`).

- [ ] **Step 4: Lancer les tests**

Run: `cd portal-backend && go test ./internal/agent/selkiesconfig/ ./cmd/kube-vdi-agent/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add portal-backend/internal/agent/selkiesconfig/recording.go portal-backend/internal/agent/selkiesconfig/recording_test.go portal-backend/cmd/kube-vdi-agent/main.go
git commit -m "feat(poc): agent records Selkies sessions to vdi-selkies-only directory"
```

---

### Task 12: Docs + exécution du POC et critères go/no-go

**Files:**
- Create: `docs/poc/selkies.md` (rapport de POC, tableau à mesurer)
- Modify: `docs/stack/stack.md` (ligne Virtualisation : mention POC Selkies derrière `VDI_DESKTOP_STACK`)
- Modify: `docs/audit-in-vm.md` (renvoi vers les événements Selkies, limites)

**Interfaces:**
- Consumes: tout ce qui précède.
- Produces: rapport signé avec verdict go/no-go.

- [ ] **Step 1: Rédiger le rapport et le tableau de mesures**

`docs/poc/selkies.md` doit contenir : architecture POC (unités, ports, flux jetons/audit/enregistrement), limites connues (pas d'export des enregistrements, pas de watermark/censure/rate-limit, 1 console par session, GPO clipboard = restart Selkies + reconnexion, cross-cluster inchangé si testé), puis le tableau :

| Critère | Méthode | Seuil go | Mesure | Verdict |
|---|---|---|---|---|
| Console HTML5 | ouvrir console via portail, taper, copier-coller dans Firefox/Chromium | bureau interactif, pas de plugin | | |
| Latence perçue | même VM/hôte, KasmVNC vs Selkies, 3 testeurs | ≥ 4.0/5.0 (SPEC) | | |
| Clipboard OFF | `VdiProfile` clipboardEnabled=false → attendre ≤ 2 heartbeats (60 s) ; copier dans l'invité, coller navigateur, et inverse | aucun transfert ; desktop xfce non redémarré ; console reconnexion OK | | |
| Audit clipboard | copier 50 octets texte invité→client et client→invité | 2 lignes `in_vm_event` `type=clipboard` `direction=out/in` `bytes` `mimeType`, **aucun contenu** | | |
| Enregistrement | session 2 min, fichier dans `/var/lib/vdi/recordings` | fMP4 lisible (ffprobe), événements `recording.start/stop`, taille cohérente | | |
| Cloisonnement | en `kasm-user` : `cat /etc/vdi/selkies.env`, `ls /var/lib/vdi/recordings`, `cat /proc/<pid selkies>/environ` | Permission denied partout | | |
| Jeton console | ouvrir `/vnc` sans jeton visuel ; 2e ouverture de console | 401 portail ; 1re console déconnectée | | |
| Cross-cluster (si cluster dispo) | `CROSS_CLUSTER_MODE=true`, `/vnc-token` + console | 200 + flux OK via tunnel | | |
| Repli KasmVNC | `VDI_DESKTOP_STACK` non défini | parcours KasmVNC inchangé, tests Go existants verts | | |

- [ ] **Step 2: Construire et déployer sur la stack locale**

Run: `make build-base-image-k3s` puis `make local-up-k3s` (ou stack déjà en place), déployer le backend avec `VDI_DESKTOP_STACK=selkies` (env du déploiement local-k3s), créer une session desktop, exécuter le tableau.

- [ ] **Step 3: Vérifier la non-régression Go/TS**

Run: `cd portal-backend && go test ./... && cd ../portal-frontend && npm run build && npm run lint`
Expected: PASS ; aucun test existant modifié dans son intention (seules extensions/additions).

- [ ] **Step 4: Verdict**

Renseigner le tableau, cocher go si tous les critères au seuil, sinon no-go argumenté ; commit :

```bash
git add docs/poc/selkies.md docs/stack/stack.md docs/audit-in-vm.md
git commit -m "docs(poc): Selkies POC report and go/no-go criteria"
```
