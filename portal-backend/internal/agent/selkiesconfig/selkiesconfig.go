// Package selkiesconfig applies the guest agent's Selkies desktop config
// (AD-4): the /etc/vdi/selkies.env environment file, and the three systemd
// units (vdi-xserver.service, vdi-desktop.service, selkies.service) are
// delivered over the existing heartbeat leg and applied here, idempotently and
// only when the config hash drifts. The master token is written only to
// selkies.env (0600 root) and read through the unit's EnvironmentFile - never
// on an ExecStart command line (argv is world-readable via /proc).
//
// Chantier 1: the guest account is created by cloud-init at boot under the
// real login name (Username); Apply verifies (never remaps) that identity and
// runs the desktop unit as that account.
package selkiesconfig

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Config is the desired Selkies desktop state for this VM. PosixUID/PosixGID,
// Resolution, MasterToken and the session options (ClipboardEnabled,
// PrintingEnabled, MicrophoneEnabled, WebcamEnabled, AudioEnabled) come off
// the heartbeat response; Username, Subfolder, HomeDir and SessionName are
// derived once at agent startup (cmd/kube-vdi-agent).
type Config struct {
	PosixUID          int64
	PosixGID          int64
	Username          string
	Resolution        string
	MasterToken       string
	ClipboardEnabled  bool
	PrintingEnabled   bool
	MicrophoneEnabled bool
	WebcamEnabled     bool
	AudioEnabled      bool
	Subfolder         string
	HomeDir           string
	SessionName       string
}

// Overridable by tests (unexported package vars, not consts) so tests never
// touch the real /etc.
var (
	envPath         = "/etc/vdi/selkies.env"
	hashPath        = "/etc/vdi/selkies.applied.hash"
	xserverUnitPath = "/etc/systemd/system/vdi-xserver.service"
	desktopUnitPath = "/etc/systemd/system/vdi-desktop.service"
	unitPath        = "/etc/systemd/system/selkies.service"
)

// runCmd executes name with args (never a shell string - argv slices avoid
// injection by construction). A package var so tests can stub it out; no real
// systemd is available in CI.
var runCmd = func(name string, args ...string) error {
	//nolint:gosec // G204: name/args are argv slices from this package's own fixed call sites (systemctl), never a shell string built from untrusted input
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, out)
	}
	return nil
}

// chown is os.Chown behind a package var so tests (running unprivileged) can
// stub it out - only root can chown to an arbitrary uid/gid.
var chown = os.Chown

// dnsLabel matches a DNS-1123 label (SessionName is a Kubernetes resource
// name fragment; bounding it also keeps log/unit context predictable).
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// currentMaster holds the most recently applied master token so the audit
// webhook receiver can derive the expected bearer token per request. Updated
// by Apply; never logged.
var (
	currentMasterMu sync.RWMutex
	currentMaster   string
)

// CurrentMasterToken returns the master token most recently applied by Apply,
// or "" before the first application.
func CurrentMasterToken() string {
	currentMasterMu.RLock()
	defer currentMasterMu.RUnlock()
	return currentMaster
}

func setCurrentMasterToken(token string) {
	currentMasterMu.Lock()
	currentMaster = token
	currentMasterMu.Unlock()
}

// AuditToken derives the deterministic webhook bearer token from the Selkies
// master token (HMAC-SHA256), so the in-VM audit webhook can authenticate
// events without the master token itself ever being shared with it.
func AuditToken(master string) string {
	m := hmac.New(sha256.New, []byte(master))
	m.Write([]byte("selkies-audit-webhook"))
	return hex.EncodeToString(m.Sum(nil))
}

// StopRecordingBeforeRestart est appelé par Apply avant le redémarrage de
// selkies, uniquement quand la config change. L'agent y branche l'API Selkies
// locale (DELETE /api/recording) pour que le segment courant soit finalisé et
// que recording.stop soit émis par Selkies. No-op par défaut (tests, ou avant
// branchement par l'agent).
var StopRecordingBeforeRestart = func(cfg Config) error { return nil }

// Apply reconciles the guest's Selkies config to cfg, only writing anything
// or restarting services when cfg differs (by hash) from what was last
// successfully applied - an idempotent heartbeat must not interrupt an active
// desktop session. The hash marker is written only after every step below
// succeeds, so a failure partway through leaves the previous marker in place
// and the next heartbeat retries.
func Apply(cfg Config) error {
	if err := validate(cfg); err != nil {
		return err
	}
	setCurrentMasterToken(cfg.MasterToken)

	desired := desiredHash(cfg)
	if current, err := os.ReadFile(hashPath); err == nil && string(current) == desired {
		return nil
	}

	// Chantier 1: the guest account is immutable at boot - verify it matches
	// the expected identity exactly instead of remapping it. A missing or
	// divergent account fails here without writing selkies.env, the units or
	// the hash marker, so the last good config stays applied (fail-safe, no
	// usermod).
	if err := verifyIdentity(cfg); err != nil {
		return fmt.Errorf("selkiesconfig: identity mismatch: %w", err)
	}
	if err := chown(cfg.HomeDir, int(cfg.PosixUID), int(cfg.PosixGID)); err != nil {
		return fmt.Errorf("selkiesconfig: home dir ownership: %w", err)
	}
	if err := writeAtomic(envPath, []byte(renderEnv(cfg)), 0o600); err != nil {
		return fmt.Errorf("selkiesconfig: env: %w", err)
	}
	if err := writeUnits(cfg); err != nil {
		return fmt.Errorf("selkiesconfig: units: %w", err)
	}
	// Hook fourni par l'agent (client API Selkies local) : demander l'arrêt
	// de l'enregistrement AVANT de redémarrer selkies pour que le serveur
	// finalise le segment et émette recording.stop (agent vivant → webhook
	// livré). Meilleur effort : un échec (serveur pas encore prêt au premier
	// Apply) ne doit pas empêcher l'application de la config.
	if err := StopRecordingBeforeRestart(cfg); err != nil {
		slog.Debug("selkies pre-restart recording stop failed", "error", err)
	}
	if err := restartServices(); err != nil {
		return fmt.Errorf("selkiesconfig: restart: %w", err)
	}

	return writeAtomic(hashPath, []byte(desired), 0o600)
}

// identityInfo returns a POSIX account's uid, primary gid and home directory
// from getent passwd, or ok=false when the account does not exist. A package
// var so tests can stub it - the real getent is never available in CI.
var identityInfo = func(username string) (uid, gid int64, home string, ok bool) {
	//nolint:gosec // G204: username is the session's own guest account name, already validated fail-closed (^[a-z][a-z0-9_-]{0,31}$, no reserved names) by security.ValidateGuestIdentity in the controller; argv slice, never a shell string
	out, err := exec.Command("getent", "passwd", username).Output()
	if err != nil {
		return 0, 0, "", false
	}
	fields := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(fields) < 7 {
		return 0, 0, "", false
	}
	u, err1 := strconv.ParseInt(fields[2], 10, 64)
	g, err2 := strconv.ParseInt(fields[3], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, "", false
	}
	return u, g, fields[5], true
}

// verifyIdentity checks that the <username> account already has exactly the
// uid/gid/home the config demands. Chantier 1 replaces the old RemapUser: the
// account is created by cloud-init at boot, and the agent only ever verifies
// it (changing identity means recreating the VM, not usermod at runtime).
func verifyIdentity(cfg Config) error {
	uid, gid, home, ok := identityInfo(cfg.Username)
	if !ok {
		return fmt.Errorf("account %q does not exist", cfg.Username)
	}
	if uid != cfg.PosixUID || gid != cfg.PosixGID || home != cfg.HomeDir {
		return fmt.Errorf("account %q has uid=%d gid=%d home=%q, want uid=%d gid=%d home=%q",
			cfg.Username, uid, gid, home, cfg.PosixUID, cfg.PosixGID, cfg.HomeDir)
	}
	return nil
}

func validate(cfg Config) error {
	if cfg.PosixUID <= 0 || cfg.PosixGID <= 0 {
		return fmt.Errorf("selkiesconfig: refusing non-positive posixUid/posixGid %d/%d", cfg.PosixUID, cfg.PosixGID)
	}
	if strings.TrimSpace(cfg.MasterToken) == "" {
		return fmt.Errorf("selkiesconfig: MasterToken is required")
	}
	if strings.ContainsAny(cfg.MasterToken, "\r\n\x00") {
		return fmt.Errorf("selkiesconfig: MasterToken must not contain newlines or NUL")
	}
	if !strings.HasPrefix(cfg.Subfolder, "/") {
		return fmt.Errorf("selkiesconfig: Subfolder %q must start with /", cfg.Subfolder)
	}
	if strings.ContainsAny(cfg.Subfolder, "\r\n\x00") {
		return fmt.Errorf("selkiesconfig: Subfolder must not contain newlines or NUL")
	}
	if strings.TrimSpace(cfg.Resolution) == "" {
		return fmt.Errorf("selkiesconfig: Resolution is required")
	}
	if _, _, err := parseResolution(cfg.Resolution); err != nil {
		return err
	}
	if cfg.HomeDir == "" {
		return fmt.Errorf("selkiesconfig: HomeDir is required")
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return fmt.Errorf("selkiesconfig: Username is required")
	}
	if !dnsLabel.MatchString(cfg.SessionName) {
		return fmt.Errorf("selkiesconfig: SessionName %q is not a valid DNS label", cfg.SessionName)
	}
	return nil
}

func desiredHash(cfg Config) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%s:%s:%t:%t:%t:%t:%t:%s:%s:%s:%s",
		cfg.PosixUID, cfg.PosixGID, cfg.Resolution, cfg.MasterToken,
		cfg.ClipboardEnabled, cfg.PrintingEnabled, cfg.MicrophoneEnabled, cfg.WebcamEnabled, cfg.AudioEnabled,
		cfg.Subfolder, cfg.HomeDir, cfg.SessionName, cfg.Username)))
	return hex.EncodeToString(sum[:])
}

// parseResolution parses the heartbeat's "WIDTHxHEIGHT" resolution string
// into the integer width/height the Xvfb screen consumes.
func parseResolution(resolution string) (width, height int, err error) {
	w, h, ok := strings.Cut(resolution, "x")
	if !ok {
		return 0, 0, fmt.Errorf("selkiesconfig: invalid resolution %q, want WIDTHxHEIGHT", resolution)
	}
	width, err = strconv.Atoi(w)
	if err != nil || width <= 0 {
		return 0, 0, fmt.Errorf("selkiesconfig: invalid resolution width %q", w)
	}
	height, err = strconv.Atoi(h)
	if err != nil || height <= 0 {
		return 0, 0, fmt.Errorf("selkiesconfig: invalid resolution height %q", h)
	}
	return width, height, nil
}

// renderEnv builds selkies.env verbatim (order fixed for byte-stable output).
// The master token lives only here; selkies.service reads it via
// EnvironmentFile, never via ExecStart.
func renderEnv(cfg Config) string {
	lines := []string{
		"DISPLAY=:1",
		"XDG_RUNTIME_DIR=/run/vdi-selkies",
		"SELKIES_MASTER_TOKEN=" + cfg.MasterToken,
		"SELKIES_PUBLIC=true",
		// Selkies 2.1.0 n'a pas de réglage "https_port" : l'écoute HTTPS
		// s'obtient par enable_https (défauts snakeoil/ssl-cert) et le port par
		// "port" (SELKIES_PORT). SELKIES_HTTPS_PORT était ignoré et le serveur
		// écoutait en HTTP 8080, d'où un refus de connexion du backend sur 6901.
		"SELKIES_PORT=6901",
		"SELKIES_ENABLE_HTTPS=true",
		"SELKIES_ENABLE_BASIC_AUTH=false",
		"SELKIES_SUBFOLDER=" + cfg.Subfolder,
		"SELKIES_MODE=websockets",
		"SELKIES_ENABLE_RESIZE=false",
		fmt.Sprintf("SELKIES_ENABLE_CLIPBOARD=%t", cfg.ClipboardEnabled),
		"SELKIES_ENABLE_BINARY_CLIPBOARD=false",
		"SELKIES_FILE_TRANSFERS=none",
		// Répertoire file-manager de Selkies = répertoire des enregistrements
		// (0700 vdi-selkies, hors home NFS). L'API /api/recording n'accepte que
		// des noms relatifs à ce répertoire ; sans ce réglage, le défaut
		// ~/Desktop (/var/lib/vdi/Desktop, HOME non créé) est inscriptible ni
		// par vdi-selkies et placerait les enregistrements dans le home.
		"SELKIES_FILE_MANAGER_PATH=/var/lib/vdi/recordings",
		fmt.Sprintf("SELKIES_PRINTING_ENABLED=%t", cfg.PrintingEnabled),
		fmt.Sprintf("SELKIES_MICROPHONE_ENABLED=%t", cfg.MicrophoneEnabled),
		fmt.Sprintf("SELKIES_WEBCAM_ENABLED=%t", cfg.WebcamEnabled),
		fmt.Sprintf("SELKIES_AUDIO_ENABLED=%t", cfg.AudioEnabled),
		"SELKIES_AUDIT_WEBHOOK_URL=http://127.0.0.1:19001/audit",
		"SELKIES_AUDIT_WEBHOOK_TOKEN=" + AuditToken(cfg.MasterToken),
	}
	return strings.Join(lines, "\n") + "\n"
}

func writeUnits(cfg Config) error {
	xserver := fmt.Sprintf(`[Unit]
Description=VDI X server (Xvfb :1)
After=network.target

[Service]
Type=simple
User=vdi-selkies
RuntimeDirectory=vdi-selkies
RuntimeDirectoryMode=0755
ExecStart=/usr/bin/Xvfb :1 -screen 0 %sx24 -ac -nolisten tcp
Restart=always

[Install]
WantedBy=multi-user.target
`, cfg.Resolution)

	// Chantier 1: the desktop runs as the real <username> account (its primary
	// group is the same-name <username> group cloud-init created), never a
	// shared technical account. RuntimeDirectory=vdi-desktop gives it its own
	// XDG_RUNTIME_DIR under /run/vdi-desktop.
	desktop := fmt.Sprintf(`[Unit]
Description=VDI Xfce desktop (%s)
After=vdi-xserver.service
Requires=vdi-xserver.service

[Service]
Type=simple
User=%s
Environment=DISPLAY=:1
Environment=XDG_RUNTIME_DIR=/run/vdi-desktop
RuntimeDirectory=vdi-desktop
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/startxfce4
Restart=always

[Install]
WantedBy=multi-user.target
`, cfg.Username, cfg.Username)

	const selkies = `[Unit]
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
`

	units := []struct {
		path    string
		content string
	}{
		{xserverUnitPath, xserver},
		{desktopUnitPath, desktop},
		{unitPath, selkies},
	}
	for _, u := range units {
		if err := os.WriteFile(u.path, []byte(u.content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func restartServices() error {
	if err := runCmd("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := runCmd("systemctl", "enable", "--now", "vdi-xserver", "vdi-desktop"); err != nil {
		return err
	}
	return runCmd("systemctl", "restart", "selkies")
}

// writeAtomic writes content to path via temp-file-then-rename, root-owned -
// used only for the agent's own bookkeeping (the hash marker and selkies.env).
func writeAtomic(path string, content []byte, perm os.FileMode) error {
	//nolint:gosec // G301: /etc/vdi is world-traversable by design; the secret-bearing files themselves are 0600
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	if _, err := tmp.Write(content); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
