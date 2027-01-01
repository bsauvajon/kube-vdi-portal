// Package kasmconfig applies the guest agent's continuously-reconciled
// KasmVNC identity/credential/unit config (AD-4, Story 9.3): the UID/GID
// remap, VNC password, and the kasmvnc.service unit itself are all delivered
// over the existing heartbeat leg and applied here, instead of a one-shot
// cloud-init runcmd that could never reach an already-running session.
//
// This ports the logic that used to live in the image's
// configure-kasmvnc.sh + kasmvnc.service (scripts/build-base-image.sh) and
// session_controller.go's cloud-init runcmd, unchanged in KasmVNC mechanics
// (kasmvncserver's $HOME/.vnc config dir for kasmvnc.yaml/xstartup, but
// $HOME/.kasmpasswd - not .vnc/passwd - for the write-access password file;
// kasmvncpasswd's positional password_file argument; the
// interactive-wizard-hang failure mode if any of these is missing or has no
// write-access user) - only the delivery mechanism changes, and every exec
// call uses argv slices, never a shell string.
package kasmconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"kube-vdi/backend/internal/agent/posixuser"
)

// Config is the desired KasmVNC state for this VM. PosixUID/PosixGID,
// VncPassword, and Resolution come verbatim off the heartbeat response
// (api.KasmConfig); HomeDir is not part of that payload - it's derived once
// at agent startup from VDI_USER_ID (cmd/kube-vdi-agent), matching
// session_controller.go's own "/home/<user>" construction, since KasmVNC's
// config must live in the NFS-mounted home, not kasm-user's local default.
type Config struct {
	PosixUID    int64
	PosixGID    int64
	VncPassword string
	Resolution  string
	HomeDir     string
}

// Overridable by tests (unexported package vars, not consts) so tests never
// touch the real /etc.
var (
	unitPath          = "/etc/systemd/system/kasmvnc.service"
	appliedHashPath   = "/etc/kasmvnc/applied-config.hash"
	systemKasmVncYAML = "/etc/kasmvnc/kasmvnc.yaml"
	// userEnvPath / secretsDir are the user-facing secret files cloud-init
	// writes. Overridable so tests never touch the real /etc or /run.
	userEnvPath = "/etc/vdi-env"
	secretsDir  = "/run/secrets"
)

// chown is os.Chown behind a package var so tests (running unprivileged) can
// stub it out - only root can chown to an arbitrary uid/gid.
var chown = posixuser.Chown

// runCmd executes name with args (never a shell string - argv slices avoid
// injection by construction). A package var so tests can stub it out; no
// real systemd/usermod/kasmvncpasswd is available in CI. Defaults to the
// shared posixuser runner.
var runCmd = posixuser.RunCmd

// kasmUserExists/kasmGroupExists are package vars (test seams): the base image
// no longer ships kasm-user (chantier 1 removed provision.sh's useradd), so the
// KasmVNC rollback path creates the account on the fly before remapping it.
// Overridable so tests never shell out to the real getent.
var (
	kasmUserExists  = func() bool { return exec.Command("getent", "passwd", "kasm-user").Run() == nil }
	kasmGroupExists = func() bool { return exec.Command("getent", "group", "kasm-user").Run() == nil }
)

// Apply reconciles the guest's KasmVNC config to cfg (AC4), only writing
// anything or restarting the service when cfg differs (by hash) from what
// was last successfully applied (AC5) - an idempotent heartbeat must not
// interrupt an active VNC session. The hash marker is written only after
// every step below succeeds, so a failure partway through leaves the
// previous marker in place and the next heartbeat cycle retries the same
// drift rather than treating it as applied.
func Apply(cfg Config) error {
	if cfg.PosixUID <= 0 || cfg.PosixGID <= 0 {
		return fmt.Errorf("kasmconfig: refusing non-positive posixUid/posixGid %d/%d", cfg.PosixUID, cfg.PosixGID)
	}
	if cfg.HomeDir == "" {
		return fmt.Errorf("kasmconfig: HomeDir is required")
	}
	if strings.TrimSpace(cfg.Resolution) == "" {
		return fmt.Errorf("kasmconfig: Resolution is required")
	}

	desired := desiredHash(cfg)
	if current, err := os.ReadFile(appliedHashPath); err == nil && string(current) == desired {
		return nil
	}

	// Chantier 1: provision.sh no longer creates kasm-user, so the KasmVNC
	// rollback path recreates the account idempotently before remapping it.
	//
	// Ordering (chantier 1 review M4, arbitrated): ensureAccount stays AFTER
	// the hash short-circuit on purpose. An already-applied config must stay a
	// true no-op - no account probing, no groupadd/useradd, no service
	// restart - otherwise every heartbeat would risk interrupting a live VNC
	// session. The accepted trade-off is that an account deleted out-of-band
	// after a successful apply is NOT recreated until the config drifts again;
	// in that case remapUser fails loudly on the next drift rather than
	// silently re-adding an account.
	//
	// Chantier 1 re-review (C7): this leg is the ONLY creator of an account
	// on the KasmVNC stack. buildCloudInitUserData now gates the named guest
	// account on the Selkies stack, so nothing here can collide with a
	// cloud-init-created group at gid 1000 (local fallback) or at the IdP
	// gid (which used to break both `groupadd -g 1000 kasm-user` and
	// `groupmod -g <gid> kasm-user`).
	if err := ensureAccount(); err != nil {
		return fmt.Errorf("kasmconfig: ensure account: %w", err)
	}

	if err := remapUser(cfg.PosixUID, cfg.PosixGID, cfg.HomeDir); err != nil {
		return fmt.Errorf("kasmconfig: remap: %w", err)
	}
	// session_controller.go's initUserHomeDir creates the NFS-backed home dir
	// as portal-backend's own (non-root, no CAP_CHOWN) uid - chownRecursive
	// silently no-ops there, so the dir stays owned by that uid and kasm-user
	// can't even traverse into it. Fix it up here instead: this agent runs as
	// root, and the export has no_root_squash, so it can chown across NFS.
	if err := chown(cfg.HomeDir, int(cfg.PosixUID), int(cfg.PosixGID)); err != nil {
		return fmt.Errorf("kasmconfig: home dir ownership: %w", err)
	}
	// Chantier 1 re-review (I5): on the KasmVNC rollback stack cloud-init
	// creates no <username> account (C7), so its write_files entries for
	// /etc/vdi-env and /run/secrets/* fall back to root:root - unreadable by
	// the KasmVNC desktop, which runs as kasm-user now remapped to
	// PosixUID:PosixGID above. Hand them back to that identity so the
	// rollback keeps the user's env vars and file secrets (pre-chantier
	// cloud-init chowned them to kasm-user via runcmd).
	if err := chownUserSecrets(int(cfg.PosixUID), int(cfg.PosixGID)); err != nil {
		return fmt.Errorf("kasmconfig: user secrets ownership: %w", err)
	}
	if err := writeVncDir(cfg); err != nil {
		return fmt.Errorf("kasmconfig: .vnc setup: %w", err)
	}
	if err := writeUnit(); err != nil {
		return fmt.Errorf("kasmconfig: unit: %w", err)
	}
	if err := restartService(); err != nil {
		return fmt.Errorf("kasmconfig: restart: %w", err)
	}

	return writeAtomic(appliedHashPath, []byte(desired), 0o600)
}

// chownUserSecrets chowns the user-facing secret files (/etc/vdi-env when
// present, and every entry of /run/secrets) to uid:gid. Best-effort on
// absence: a session with no env/file secrets has neither path, and that is
// not an error. Modes stay whatever cloud-init wrote (0600 / 0400).
func chownUserSecrets(uid, gid int) error {
	if err := chownIfExists(userEnvPath, uid, gid); err != nil {
		return err
	}
	entries, err := os.ReadDir(secretsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if err := chownIfExists(filepath.Join(secretsDir, entry.Name()), uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func chownIfExists(path string, uid, gid int) error {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return chown(path, uid, gid)
}

func desiredHash(cfg Config) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%s:%s:%s", cfg.PosixUID, cfg.PosixGID, cfg.VncPassword, cfg.Resolution, cfg.HomeDir)))
	return hex.EncodeToString(sum[:])
}

// remapUser ports session_controller.go's removed cloud-init runcmd steps
// (Decision 2A) verbatim via the shared posixuser helper: kill anything
// holding the old uid/gid open, then remap kasm-user's group and user
// (including its $HOME, so KasmVNC's config dir resolves into the NFS-mounted
// home, not the local default).
func remapUser(uid, gid int64, home string) error {
	return posixuser.RemapUser(runCmd, uid, gid, home)
}

// ensureAccount creates the kasm-user group + account when the base image no
// longer ships it (chantier 1 removed provision.sh's useradd -m kasm-user).
// Idempotent: a present account is a no-op. Only the KasmVNC stack reaches
// this path; the Selkies stack creates its <username> account via cloud-init's
// users module instead.
//
// uid/gid 1000 are pinned because the KasmVNC units and the remap that
// follows assume them. A gid-1000 collision (another group already holding
// it) is not expected on an image built by provision.sh, so groupadd's raw
// exit status is contextualized rather than handled: the operator needs to
// know the image is off-contract, not just that a command failed.
func ensureAccount() error {
	if kasmUserExists() {
		return nil
	}
	if !kasmGroupExists() {
		if err := runCmd("groupadd", "-g", "1000", "kasm-user"); err != nil {
			return fmt.Errorf("groupadd -g 1000 kasm-user: %w (gid 1000 is probably already taken by another group - the base image must not ship any account or group at uid/gid 1000)", err)
		}
	}
	if err := runCmd("useradd", "-m", "-s", "/bin/bash", "-u", "1000", "-g", "1000", "-d", "/home/kasm-user", "kasm-user"); err != nil {
		return fmt.Errorf("useradd -u 1000 -g 1000 kasm-user: %w (uid 1000 is probably already taken - the base image must not ship any account at uid/gid 1000)", err)
	}
	// ssl-cert membership mirrors provision.sh's removed usermod -aG.
	if err := runCmd("usermod", "-aG", "ssl-cert", "kasm-user"); err != nil {
		return fmt.Errorf("usermod -aG ssl-cert kasm-user: %w (the base image must ship the ssl-cert group)", err)
	}
	return nil
}

// writeVncDir ports configure-kasmvnc.sh's file setup into Go. kasmvncserver
// hardcodes its config dir to $HOME/.vnc (not .kasmvnc) for kasmvnc.yaml and
// xstartup, but reads its write-access password file from $HOME/.kasmpasswd,
// one level up (see writePassword) - either one missing/wrong falls back to
// an interactive TextUI wizard that hangs forever with no tty. Unlike the
// bash version (which ran as kasm-user via the unit's User= directive), this
// runs as root (kube-vdi-agent.service has no User=), so every created path
// is chowned to the target uid/gid explicitly.
func writeVncDir(cfg Config) error {
	uid, gid := int(cfg.PosixUID), int(cfg.PosixGID)

	vncDir := filepath.Join(cfg.HomeDir, ".vnc")
	if err := os.MkdirAll(vncDir, 0o700); err != nil {
		return err
	}
	if err := chown(vncDir, uid, gid); err != nil {
		return err
	}

	yamlPath := filepath.Join(vncDir, "kasmvnc.yaml")
	yamlContent, err := renderKasmVncYAML(cfg)
	if err != nil {
		return err
	}
	if err := writeOwnedFile(yamlPath, yamlContent, 0o600, uid, gid); err != nil {
		return err
	}

	if err := writePassword(cfg.HomeDir, cfg.VncPassword, uid, gid); err != nil {
		return err
	}

	xstartupPath := filepath.Join(vncDir, "xstartup")
	//nolint:gosec // G302: xstartup must be executable by kasm-user, matching the removed chmod +x in configure-kasmvnc.sh
	if err := writeOwnedFile(xstartupPath, []byte("#!/bin/sh\nstartxfce4\n"), 0o755, uid, gid); err != nil {
		return err
	}

	// select-de.sh unconditionally re-runs its interactive desktop-environment
	// wizard on every kasmvncserver start unless this marker exists - it never
	// checks whether xstartup is already valid. With no tty, that wizard hangs
	// forever, just like the write-access wizard writePassword avoids above.
	deSelectedPath := filepath.Join(vncDir, ".de-was-selected")
	if err := writeOwnedFile(deSelectedPath, []byte{}, 0o600, uid, gid); err != nil {
		return err
	}

	return nil
}

// renderKasmVncYAML appends a desktop.resolution block sized from cfg.Resolution
// (WIDTHxHEIGHT) to the system template. desktop.resolution is a mapping of
// width/height integers, not a "WxH" scalar - kasmvncserver's config parser
// treats a scalar there as an unsupported key and exits shortly after logging
// "Unsupported config keys found: desktop.resolution", which crash-loops the
// unit (Restart=always) without ever binding port 6901.
//
// It also pins network.udp.public_ip to a fixed address instead of the
// template's default "auto": with "auto" (or the key absent), Xvnc probes
// several public STUN servers to self-discover its public IP before it ever
// binds the display, which takes 70s+ when (as in this sandboxed cluster
// network) none of them are reachable. kasmvncserver's own wrapper only
// waits 3s (WaitForXvncToRespond) before deciding Xvnc failed to start and
// aborting - the abandoned Xvnc keeps running in the background holding the
// display's lock file, so every restart claims the next display number and
// never converges. The UDP relay this IP is used for isn't reachable by our
// browser/WebSocket-only access path anyway, so the exact value doesn't
// matter as long as it isn't "auto".
func renderKasmVncYAML(cfg Config) ([]byte, error) {
	width, height, err := parseResolution(cfg.Resolution)
	if err != nil {
		return nil, err
	}
	block := []string{
		"desktop:",
		"  resolution:",
		fmt.Sprintf("    width: %d", width),
		fmt.Sprintf("    height: %d", height),
		"network:",
		"  udp:",
		`    public_ip: "127.0.0.1"`,
	}

	content, err := os.ReadFile(systemKasmVncYAML)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			block = ensureDLPLogging(block)
			return []byte(strings.Join(block, "\n") + "\n"), nil
		}
		return nil, err
	}

	lines := strings.Split(string(content), "\n")
	if len(lines) > 0 && lines[len(lines)-1] != "" {
		lines = append(lines, "")
	}
	lines = append(lines, block...)
	return []byte(strings.Join(ensureDLPLogging(lines), "\n")), nil
}

// ensureDLPLogging enforces data_loss_prevention.logging.level "info"
// (SNDS §7 phase 2, D1): "info" logs DLP action metadata (clipboard
// direction + size), while "verbose" would log clipboard content and
// keystrokes and must never be enabled (it would breach the metadata-only
// guarantee and need a DPO ruling). Merging into an existing
// data_loss_prevention section avoids duplicate top-level YAML keys, which
// kasmvncserver's config parser rejects.
func ensureDLPLogging(lines []string) []string {
	const dlpKey = "data_loss_prevention:"
	section := -1
	for i, l := range lines {
		if l == dlpKey {
			section = i
			break
		}
	}
	if section < 0 {
		return append(lines, dlpKey, "  logging:", `    level: "info"`)
	}
	end := len(lines)
	for i := section + 1; i < len(lines); i++ {
		if lines[i] != "" && !strings.HasPrefix(lines[i], " ") && !strings.HasPrefix(lines[i], "#") {
			end = i
			break
		}
	}
	// First pass: a logging: subsection already exists — enforce the level.
	for i := section + 1; i < end; i++ {
		if lines[i] != "  logging:" {
			continue
		}
		for j := i + 1; j < end; j++ {
			if strings.HasPrefix(lines[j], "    level:") {
				lines[j] = `    level: "info"`
				return lines
			}
			if strings.HasPrefix(lines[j], "  ") && !strings.HasPrefix(lines[j], "   ") {
				break
			}
		}
		lines = append(lines[:i+1], append([]string{`    level: "info"`}, lines[i+1:]...)...)
		return lines
	}
	// Second pass: no logging: subsection — insert one right after the
	// section header to keep the section tidy.
	return append(lines[:section+1], append([]string{"  logging:", `    level: "info"`}, lines[section+1:]...)...)
}

// parseResolution parses the heartbeat's "WIDTHxHEIGHT" resolution string
// into the integer width/height desktop.resolution actually expects.
func parseResolution(resolution string) (width, height int, err error) {
	w, h, ok := strings.Cut(resolution, "x")
	if !ok {
		return 0, 0, fmt.Errorf("kasmconfig: invalid resolution %q, want WIDTHxHEIGHT", resolution)
	}
	width, err = strconv.Atoi(w)
	if err != nil {
		return 0, 0, fmt.Errorf("kasmconfig: invalid resolution width %q: %w", w, err)
	}
	height, err = strconv.Atoi(h)
	if err != nil {
		return 0, 0, fmt.Errorf("kasmconfig: invalid resolution height %q: %w", h, err)
	}
	return width, height, nil
}

// writePassword targets $HOME/.kasmpasswd, kasmvncserver's hardcoded default
// for server.advanced.kasm_password_file (NOT $HOME/.vnc/passwd - that path
// is never consulted for write-access users). Without a valid write-access
// entry there, kasmvncserver falls back to its interactive TextUI wizard,
// which hangs forever with no tty. password_file is a positional argument
// (no -f flag) and -w grants write/control access.
func writePassword(homeDir, password string, uid, gid int) error {
	passwdPath := filepath.Join(homeDir, ".kasmpasswd")

	tmp := passwdPath + ".tmp"
	if err := runKasmvncpasswd(tmp, password); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := chown(tmp, uid, gid); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, passwdPath)
}

// runKasmvncpasswd invokes kasmvncpasswd to (re)create tmp, a package var so
// tests can stub the real binary out.
var runKasmvncpasswd = func(tmp, password string) error {
	//nolint:gosec // G204: tmp is this package's own temp-file path (os.CreateTemp-derived), not attacker-controlled; the password is passed via Stdin, never as an argv/shell token
	cmd := exec.Command("kasmvncpasswd", "-u", "kasm-user", "-w", tmp)
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("kasmvncpasswd: %w: %s", err, out)
	}
	return nil
}

// writeOwnedFile writes content to path via a temp-file-then-rename (atomic,
// matching internal/agent/clipboard's precedent), chowned to uid/gid so
// kasm-user (not root) owns the result.
func writeOwnedFile(path string, content []byte, perm os.FileMode, uid, gid int) error {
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
	if err := chown(tmpName, uid, gid); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// writeAtomic writes content to path via temp-file-then-rename, root-owned -
// used only for the agent's own bookkeeping (the hash marker), never for
// guest-user-facing config (writeOwnedFile handles that, with a chown).
func writeAtomic(path string, content []byte, perm os.FileMode) error {
	//nolint:gosec // G301: /etc/kasmvnc, world-traversable by design (matches clipboard.go's ConfigPath dir)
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

// writeUnit writes kasmvnc.service (AD-4/AC7): Type=forking/Restart=always/
// User=kasm-user stay as originally ported from the image build script -
// only who writes the file changes, from the image to the agent.
// ExecStart's flags, however, are NOT ported unchanged: kasmvncserver
// (KasmVNC::CliOption's @supportedOptions) only recognizes -interface and
// -websocketPort on its command line - -bg, -http-port and -ssl aren't
// registered options at all. Unrecognized args fall through verbatim to the
// underlying Xvnc invocation, which rejects them ("Unrecognized option:
// -bg") and exits, so kasmvncserver "starts", fails, and gets restarted by
// Restart=always in a tight loop, never binding 6901. HTTP+WS already share
// -websocketPort (one port for both), and SSL/the snakeoil cert are on by
// default without any CLI flag (network.ssl.require_ssl in kasmvnc.yaml).
//
// No PIDFile: kasmvncserver writes its pid file under $HOME/.vnc, which is
// NFS-mounted here - systemd's own poll for that file after the Type=forking
// parent exits is subject to NFS attribute-cache staleness, which delayed
// visibility long enough to blow past TimeoutStartSec and made Restart=always
// flap repeatedly (worse than the brief, self-converging double-start seen
// without a PIDFile at all, from systemd's ordinary cgroup-based PID guess).
func writeUnit() error {
	const unit = `[Unit]
Description=KasmVNC Remote Desktop Service
After=network.target

[Service]
Type=forking
User=kasm-user
UMask=0002
WorkingDirectory=/tmp
ExecStart=/usr/bin/kasmvncserver -interface 0.0.0.0 -websocketPort 6901
Restart=always
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
`
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	return runCmd("systemctl", "daemon-reload")
}

func restartService() error {
	return runCmd("systemctl", "restart", "kasmvnc")
}
