package kasmconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withTestPaths redirects every package-level path/exec seam into t.TempDir()
// so tests never touch the real /etc or invoke real systemd/usermod/kasmvncpasswd.
func withTestPaths(t *testing.T) (homeDir string, calls *[]string) {
	t.Helper()

	tmp := t.TempDir()
	origUnitPath, origHashPath, origYAMLPath := unitPath, appliedHashPath, systemKasmVncYAML
	origUserEnvPath, origSecretsDir := userEnvPath, secretsDir
	origRunCmd, origPasswd, origChown := runCmd, runKasmvncpasswd, chown
	origUserExists, origGroupExists := kasmUserExists, kasmGroupExists

	unitPath = filepath.Join(tmp, "kasmvnc.service")
	appliedHashPath = filepath.Join(tmp, "applied-config.hash")
	systemKasmVncYAML = filepath.Join(tmp, "system-kasmvnc.yaml") // absent by default
	userEnvPath = filepath.Join(tmp, "vdi-env")                   // absent by default
	secretsDir = filepath.Join(tmp, "secrets")                    // absent by default
	if err := os.WriteFile(systemKasmVncYAML, []byte("desktop:\n  resolution: \"1280x720\"\n"), 0o644); err != nil {
		t.Fatalf("failed to seed system kasmvnc yaml: %v", err)
	}

	// Default: kasm-user already exists, so the remap-only tests stay
	// unchanged by chantier 1's ensure-account step.
	kasmUserExists = func() bool { return true }
	kasmGroupExists = func() bool { return true }

	var recorded []string
	runCmd = func(name string, args ...string) error {
		recorded = append(recorded, name+" "+strings.Join(args, " "))
		return nil
	}
	runKasmvncpasswd = func(tmp, password string) error {
		recorded = append(recorded, "kasmvncpasswd "+tmp)
		return os.WriteFile(tmp, []byte("kasm-user:dummy-hash:rw"), 0o600)
	}
	// The test process isn't root, so it can't chown to an arbitrary uid/gid.
	// Record the chown calls (path, uid, gid) alongside the exec calls so
	// tests can assert ownership without touching real files.
	chown = func(path string, uid, gid int) error {
		recorded = append(recorded, fmt.Sprintf("chown %s %d %d", path, uid, gid))
		return nil
	}

	t.Cleanup(func() {
		unitPath, appliedHashPath, systemKasmVncYAML = origUnitPath, origHashPath, origYAMLPath
		userEnvPath, secretsDir = origUserEnvPath, origSecretsDir
		runCmd, runKasmvncpasswd, chown = origRunCmd, origPasswd, origChown
		kasmUserExists, kasmGroupExists = origUserExists, origGroupExists
	})

	home := filepath.Join(t.TempDir(), "home", "brice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("failed to create home dir: %v", err)
	}
	return home, &recorded
}

func testConfig(home string) Config {
	return Config{
		PosixUID:    2000,
		PosixGID:    2000,
		VncPassword: "s3cret",
		Resolution:  "1920x1080",
		HomeDir:     home,
	}
}

// TestApply_FullSequenceOnDrift covers AC4: on a config the agent hasn't
// applied yet, Apply performs the remap, writes the .vnc files, writes/reloads
// the unit, restarts kasmvnc, and only then records the hash marker.
func TestApply_FullSequenceOnDrift(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	joined := strings.Join(*calls, "\n")
	for _, want := range []string{"groupmod -g 2000 kasm-user", "usermod -u 2000 -g 2000 -d " + home + " kasm-user", "systemctl daemon-reload", "systemctl restart kasmvnc"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected call %q, got calls:\n%s", want, joined)
		}
	}

	vncDir := filepath.Join(home, ".vnc")
	passwdPath := filepath.Join(home, ".kasmpasswd")
	if _, err := os.Stat(passwdPath); err != nil {
		t.Errorf("expected passwd file to exist: %v", err)
	}
	passwdContent, err := os.ReadFile(passwdPath)
	if err != nil || string(passwdContent) != "kasm-user:dummy-hash:rw" {
		t.Errorf("unexpected passwd content: %q, err=%v", passwdContent, err)
	}
	yamlContent, err := os.ReadFile(filepath.Join(vncDir, "kasmvnc.yaml"))
	if err != nil || !strings.Contains(string(yamlContent), "width: 1920") || !strings.Contains(string(yamlContent), "height: 1080") || !strings.Contains(string(yamlContent), `public_ip: "127.0.0.1"`) {
		t.Errorf("unexpected kasmvnc.yaml content: %q, err=%v", yamlContent, err)
	}
	if _, err := os.Stat(filepath.Join(vncDir, "xstartup")); err != nil {
		t.Errorf("expected xstartup file to exist: %v", err)
	}
	xstartup, err := os.ReadFile(filepath.Join(vncDir, "xstartup"))
	if err != nil || string(xstartup) != "#!/bin/sh\nstartxfce4\n" {
		t.Errorf("unexpected xstartup content: %q, err=%v", xstartup, err)
	}
	if _, err := os.Stat(filepath.Join(vncDir, ".de-was-selected")); err != nil {
		t.Errorf("expected .de-was-selected marker to exist: %v", err)
	}
	if _, err := os.Stat(unitPath); err != nil {
		t.Errorf("expected unit file to exist: %v", err)
	}
	if _, err := os.Stat(appliedHashPath); err != nil {
		t.Errorf("expected hash marker to be written after a successful apply: %v", err)
	}
}

// TestApply_NoopWhenHashUnchanged covers AC5: a config identical (by hash) to
// what was last applied makes no filesystem writes and issues no commands -
// an idempotent heartbeat must not restart/interrupt an active VNC session.
func TestApply_NoopWhenHashUnchanged(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)

	if err := os.MkdirAll(filepath.Dir(appliedHashPath), 0o755); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := os.WriteFile(appliedHashPath, []byte(desiredHash(cfg)), 0o600); err != nil {
		t.Fatalf("setup: %v", err)
	}

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if len(*calls) != 0 {
		t.Errorf("expected no commands on a no-op apply, got: %v", *calls)
	}
	if _, err := os.Stat(filepath.Join(home, ".vnc")); !os.IsNotExist(err) {
		t.Errorf("expected no .vnc dir to be created on a no-op apply, stat err=%v", err)
	}
}

func TestApply_RewritesPasswordAndResolutionOnDrift(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)

	vncDir := filepath.Join(home, ".vnc")
	passwdPath := filepath.Join(home, ".kasmpasswd")
	if err := os.MkdirAll(vncDir, 0o700); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := os.WriteFile(passwdPath, []byte("old-passwd"), 0o600); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vncDir, "kasmvnc.yaml"), []byte("desktop:\n  resolution: \"1280x720\"\n"), 0o600); err != nil {
		t.Fatalf("setup: %v", err)
	}

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	passwdContent, err := os.ReadFile(passwdPath)
	if err != nil || string(passwdContent) != "kasm-user:dummy-hash:rw" {
		t.Fatalf("expected passwd to be rewritten, got %q err=%v", passwdContent, err)
	}
	yamlContent, err := os.ReadFile(filepath.Join(vncDir, "kasmvnc.yaml"))
	if err != nil || !strings.Contains(string(yamlContent), "width: 1920") || !strings.Contains(string(yamlContent), "height: 1080") || !strings.Contains(string(yamlContent), `public_ip: "127.0.0.1"`) {
		t.Fatalf("expected kasmvnc.yaml to be updated with new resolution, got %q err=%v", yamlContent, err)
	}
	if len(*calls) == 0 {
		t.Fatalf("expected apply sequence commands on drift")
	}
}

// TestApply_PartialFailureLeavesMarkerUnwritten covers AC4's "only after
// every step succeeds": if the restart step fails, the hash marker is not
// written, so the next heartbeat retries the same drift instead of treating
// it as applied.
func TestApply_PartialFailureLeavesMarkerUnwritten(t *testing.T) {
	home, _ := withTestPaths(t)
	cfg := testConfig(home)

	runCmd = func(name string, args ...string) error {
		if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
			return errRestartFailed
		}
		return nil
	}

	if err := Apply(cfg); err == nil {
		t.Fatalf("expected Apply to fail when the restart step fails")
	}

	if _, err := os.Stat(appliedHashPath); !os.IsNotExist(err) {
		t.Errorf("expected no hash marker to be written after a partial failure, stat err=%v", err)
	}
}

// TestApply_RejectsNonPositiveUidGid covers the security-sensitive-input note
// in the story's Dev Notes: posixUid/posixGid come from an authenticated but
// still network-delivered channel and must be bounded before reaching exec.
func TestApply_RejectsNonPositiveUidGid(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)
	cfg.PosixUID = 0

	if err := Apply(cfg); err == nil {
		t.Fatalf("expected Apply to reject a non-positive posixUid")
	}
	if len(*calls) != 0 {
		t.Errorf("expected no commands to run when posixUid is rejected, got: %v", *calls)
	}
}

func TestApply_RequiresHomeDir(t *testing.T) {
	_, calls := withTestPaths(t)
	cfg := testConfig("")

	if err := Apply(cfg); err == nil {
		t.Fatalf("expected Apply to require a non-empty HomeDir")
	}
	if len(*calls) != 0 {
		t.Errorf("expected no commands to run when HomeDir is missing, got: %v", *calls)
	}
}

func TestApply_RequiresResolution(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)
	cfg.Resolution = ""

	if err := Apply(cfg); err == nil {
		t.Fatalf("expected Apply to require a non-empty Resolution")
	}
	if len(*calls) != 0 {
		t.Errorf("expected no commands to run when Resolution is missing, got: %v", *calls)
	}
}

func TestApply_RejectsMalformedResolution(t *testing.T) {
	home, _ := withTestPaths(t)
	cfg := testConfig(home)
	cfg.Resolution = "1920"

	if err := Apply(cfg); err == nil {
		t.Fatalf("expected Apply to reject a resolution missing the WIDTHxHEIGHT separator")
	}
	if _, err := os.Stat(appliedHashPath); !os.IsNotExist(err) {
		t.Errorf("expected no hash marker to be written when Resolution is malformed, stat err=%v", err)
	}
}

// TestApply_ChownsUserSecrets covers re-review I5: on the KasmVNC rollback
// stack cloud-init writes /etc/vdi-env and /run/secrets/* as root:root
// (no <username> account), while the desktop runs as kasm-user remapped to
// PosixUID:PosixGID. Apply must chown those files to that identity so the
// user's env vars and file secrets stay readable.
func TestApply_ChownsUserSecrets(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)

	if err := os.WriteFile(userEnvPath, []byte("API_TOKEN=\"x\"\n"), 0o600); err != nil {
		t.Fatalf("seed %s: %v", userEnvPath, err)
	}
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatalf("seed secrets dir: %v", err)
	}
	secretPath := filepath.Join(secretsDir, "git-ssh-key")
	if err := os.WriteFile(secretPath, []byte("ssh-rsa data"), 0o400); err != nil {
		t.Fatalf("seed secret: %v", err)
	}

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	joined := strings.Join(*calls, "\n")
	for _, want := range []string{
		fmt.Sprintf("chown %s %d %d", userEnvPath, cfg.PosixUID, cfg.PosixGID),
		fmt.Sprintf("chown %s %d %d", secretPath, cfg.PosixUID, cfg.PosixGID),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected chown %q, got:\n%s", want, joined)
		}
	}
}

// TestApply_MissingUserSecretsIsNotAnError: a session with no env or file
// secrets has neither /etc/vdi-env nor /run/secrets - that must not fail the
// apply nor emit a chown for the absent paths.
func TestApply_MissingUserSecretsIsNotAnError(t *testing.T) {
	home, calls := withTestPaths(t)
	cfg := testConfig(home)

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply must tolerate absent user secret paths: %v", err)
	}
	joined := strings.Join(*calls, "\n")
	if strings.Contains(joined, "chown "+userEnvPath) || strings.Contains(joined, "chown "+secretsDir) {
		t.Errorf("expected no chown for absent secret paths, got:\n%s", joined)
	}
	if _, err := os.Stat(appliedHashPath); err != nil {
		t.Errorf("expected the hash marker after a successful apply: %v", err)
	}
}

// TestApply_UserSecretsChownFailurePropagates: an unwritable secret path must
// fail the apply (marker left unwritten) rather than silently leaving the
// secrets root-owned.
func TestApply_UserSecretsChownFailurePropagates(t *testing.T) {
	home, _ := withTestPaths(t)
	cfg := testConfig(home)

	if err := os.WriteFile(userEnvPath, []byte("API_TOKEN=\"x\"\n"), 0o600); err != nil {
		t.Fatalf("seed %s: %v", userEnvPath, err)
	}
	chown = func(path string, uid, gid int) error {
		if path == userEnvPath {
			return errors.New("chown denied")
		}
		return nil
	}

	if err := Apply(cfg); err == nil {
		t.Fatalf("expected Apply to fail when chowning /etc/vdi-env fails")
	}
	if _, err := os.Stat(appliedHashPath); !os.IsNotExist(err) {
		t.Errorf("expected no hash marker after a failed secret chown, stat err=%v", err)
	}
}

var errRestartFailed = errors.New("systemctl restart kasmvnc failed")

// --- SNDS §7 phase 2 (#23): DLP logging activation ---

func TestEnsureDLPLogging_AppendsWhenAbsent(t *testing.T) {
	lines := []string{"desktop:", "  resolution:", "    width: 1920"}
	got := ensureDLPLogging(lines)
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "data_loss_prevention:\n  logging:\n    level: \"info\"") {
		t.Fatalf("DLP block not appended:\n%s", joined)
	}
}

func TestEnsureDLPLogging_UpgradesOffToInfo(t *testing.T) {
	lines := []string{
		"data_loss_prevention:",
		"  clipboard:",
		"    delay_between_operations: none",
		"  logging:",
		"    # verbose would log private content",
		"    level: off",
		"  keyboard:",
		"    enabled: true",
		"encoding:",
		"  max_frame_rate: 60",
	}
	got := ensureDLPLogging(lines)
	joined := strings.Join(got, "\n")
	if strings.Count(joined, "data_loss_prevention:") != 1 {
		t.Fatalf("duplicate DLP section:\n%s", joined)
	}
	if !strings.Contains(joined, "    level: \"info\"") || strings.Contains(joined, "level: off") {
		t.Fatalf("level not upgraded:\n%s", joined)
	}
	if !strings.Contains(joined, "encoding:") {
		t.Fatalf("trailing section lost:\n%s", joined)
	}
}

func TestEnsureDLPLogging_DowngradesVerbose(t *testing.T) {
	lines := []string{"data_loss_prevention:", "  logging:", "    level: verbose"}
	got := ensureDLPLogging(lines)
	if strings.Join(got, "\n") != "data_loss_prevention:\n  logging:\n    level: \"info\"" {
		t.Fatalf("verbose not downgraded: %q", got)
	}
}

func TestEnsureDLPLogging_Idempotent(t *testing.T) {
	lines := []string{"data_loss_prevention:", "  logging:", `    level: "info"`}
	once := strings.Join(ensureDLPLogging(lines), "\n")
	twice := strings.Join(ensureDLPLogging(strings.Split(once, "\n")), "\n")
	if once != twice {
		t.Fatalf("not idempotent:\n%s\n---\n%s", once, twice)
	}
}

func TestRenderKasmVncYAML_ContainsDLPLogging(t *testing.T) {
	cfg := Config{PosixUID: 1000, PosixGID: 1000, VncPassword: "pw", Resolution: "1920x1080", HomeDir: "/home/u"}
	out, err := renderKasmVncYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `level: "info"`) {
		t.Fatalf("rendered YAML lacks DLP info level:\n%s", out)
	}
}

// --- Chantier 1: ensure-account (KasmVNC rollback path) ---

// TestEnsureAccount_CreatesWhenAbsent covers the KasmVNC rollback: with the
// base image no longer shipping kasm-user, ensureAccount recreates the group
// and account (uid/gid 1000, /bin/bash, home /home/kasm-user, ssl-cert).
func TestEnsureAccount_CreatesWhenAbsent(t *testing.T) {
	_, calls := withTestPaths(t)
	kasmUserExists = func() bool { return false }
	kasmGroupExists = func() bool { return false }

	if err := ensureAccount(); err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}

	joined := strings.Join(*calls, "\n")
	for _, want := range []string{
		"groupadd -g 1000 kasm-user",
		"useradd -m -s /bin/bash -u 1000 -g 1000 -d /home/kasm-user kasm-user",
		"usermod -aG ssl-cert kasm-user",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected call %q, got:\n%s", want, joined)
		}
	}
}

// TestEnsureAccount_NoopWhenPresent: an already-created account is left alone.
func TestEnsureAccount_NoopWhenPresent(t *testing.T) {
	_, calls := withTestPaths(t)
	kasmUserExists = func() bool { return true }
	kasmGroupExists = func() bool { return false }

	if err := ensureAccount(); err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	if len(*calls) != 0 {
		t.Errorf("expected no commands when kasm-user exists, got %v", *calls)
	}
}

// TestEnsureAccount_SkipsGroupaddWhenGroupPresent: a pre-existing group is
// not recreated (only the user + ssl-cert membership are added).
func TestEnsureAccount_SkipsGroupaddWhenGroupPresent(t *testing.T) {
	_, calls := withTestPaths(t)
	kasmUserExists = func() bool { return false }
	kasmGroupExists = func() bool { return true }

	if err := ensureAccount(); err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	joined := strings.Join(*calls, "\n")
	if strings.Contains(joined, "groupadd") {
		t.Errorf("expected no groupadd when the group already exists, got:\n%s", joined)
	}
	if !strings.Contains(joined, "useradd -m -s /bin/bash -u 1000 -g 1000 -d /home/kasm-user kasm-user") {
		t.Errorf("expected useradd, got:\n%s", joined)
	}
}

// TestEnsureAccount_ContextualizesGidCollision covers review M4: a gid-1000
// collision (another group already holding 1000) must surface an explicit,
// actionable message instead of a bare command failure.
func TestEnsureAccount_ContextualizesGidCollision(t *testing.T) {
	_, _ = withTestPaths(t)
	kasmUserExists = func() bool { return false }
	kasmGroupExists = func() bool { return false }
	runCmd = func(name string, args ...string) error {
		if name == "groupadd" {
			return errors.New("groupadd: GID '1000' already exists")
		}
		return nil
	}

	err := ensureAccount()
	if err == nil {
		t.Fatal("expected ensureAccount to fail on a gid 1000 collision")
	}
	if !strings.Contains(err.Error(), "gid 1000") {
		t.Errorf("error must name the colliding gid, got %q", err)
	}
	if !strings.Contains(err.Error(), "groupadd -g 1000 kasm-user") {
		t.Errorf("error must name the failing command, got %q", err)
	}
	// The underlying failure must stay wrapped, not swallowed.
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error must wrap the underlying groupadd failure, got %q", err)
	}
}

// TestApply_CreatesAccountBeforeRemap: on a fresh image the account creation
// runs before the remap (groupmod/usermod), so the remap always has a
// kasm-user to operate on.
func TestApply_CreatesAccountBeforeRemap(t *testing.T) {
	home, calls := withTestPaths(t)
	kasmUserExists = func() bool { return false }
	kasmGroupExists = func() bool { return false }
	cfg := testConfig(home)

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	joined := strings.Join(*calls, "\n")
	createIdx := strings.Index(joined, "groupadd -g 1000 kasm-user")
	remapIdx := strings.Index(joined, "groupmod -g 2000 kasm-user")
	if createIdx == -1 || remapIdx == -1 || createIdx > remapIdx {
		t.Errorf("expected ensure-account to run before the remap, got:\n%s", joined)
	}
}

// TestApply_IdpGidRemapIsUncontested pins the chantier-1 re-review C7
// contract from this leg's side: with the guest account creation gated on the
// Selkies stack, nothing else can hold the IdP gid, so the whole
// ensure-account + remap sequence succeeds at the real IdP identity (1001)
// instead of failing on a gid already taken by a cloud-init-created group.
//
// It fails on the pre-fix backend, where buildCloudInitUserData created a
// `brice` group at gid 1001 in the same VM and made `groupmod -g 1001
// kasm-user` (and its currentPrimaryGroup fallback) fail.
func TestApply_IdpGidRemapIsUncontested(t *testing.T) {
	home, calls := withTestPaths(t)
	kasmUserExists = func() bool { return false }
	kasmGroupExists = func() bool { return false }
	// The IdP publishes uid/gid 1001, which is what the guest account would
	// have taken on the Selkies stack.
	cfg := testConfig(home)
	cfg.PosixUID = 1001
	cfg.PosixGID = 1001

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply at the IdP identity must succeed (no cloud-init group may hold gid 1001): %v", err)
	}

	joined := strings.Join(*calls, "\n")
	for _, want := range []string{
		"groupadd -g 1000 kasm-user",
		"groupmod -g 1001 kasm-user",
		"usermod -u 1001 -g 1001 -d " + home + " kasm-user",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected call %q, got:\n%s", want, joined)
		}
	}
}
