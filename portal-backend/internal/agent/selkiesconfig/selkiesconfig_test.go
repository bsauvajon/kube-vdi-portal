package selkiesconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubPaths redirects every package-level path/exec seam under dir so tests
// never touch the real /etc or invoke real systemd/usermod.
func stubPaths(t *testing.T, dir string) *[]string {
	t.Helper()

	origEnv, origHash := envPath, hashPath
	origXserver, origDesktop, origUnit := xserverUnitPath, desktopUnitPath, unitPath
	origRunCmd, origChown := runCmd, chown

	envPath = filepath.Join(dir, "selkies.env")
	hashPath = filepath.Join(dir, "selkies.applied.hash")
	xserverUnitPath = filepath.Join(dir, "vdi-xserver.service")
	desktopUnitPath = filepath.Join(dir, "vdi-desktop.service")
	unitPath = filepath.Join(dir, "selkies.service")

	var recorded []string
	runCmd = func(name string, args ...string) error {
		recorded = append(recorded, name+" "+strings.Join(args, " "))
		return nil
	}
	chown = func(string, int, int) error { return nil }

	t.Cleanup(func() {
		envPath, hashPath = origEnv, origHash
		xserverUnitPath, desktopUnitPath, unitPath = origXserver, origDesktop, origUnit
		runCmd, chown = origRunCmd, origChown
	})
	return &recorded
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func TestApply_WritesEnvAndUnits_NoMasterInArgv(t *testing.T) {
	dir := t.TempDir()
	stubPaths(t, dir)
	err := Apply(Config{
		PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080",
		MasterToken: "master-secret-123", ClipboardEnabled: true,
		Subfolder: "/api/v1/vdi-sessions/s1/vnc", HomeDir: filepath.Join(dir, "home"),
		SessionName: "s1",
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	env := string(mustRead(t, envPath))
	for _, want := range []string{
		"SELKIES_MASTER_TOKEN=master-secret-123",
		"SELKIES_PORT=6901",
		"SELKIES_ENABLE_HTTPS=true",
		"SELKIES_SUBFOLDER=/api/v1/vdi-sessions/s1/vnc",
		"SELKIES_ENABLE_CLIPBOARD=true",
		"SELKIES_FILE_TRANSFERS=none",
		"SELKIES_FILE_MANAGER_PATH=/var/lib/vdi/recordings",
		"SELKIES_PRINTING_ENABLED=false",
		"SELKIES_AUDIT_WEBHOOK_URL=http://127.0.0.1:19001/audit",
		"SELKIES_ENABLE_BASIC_AUTH=false",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("env missing %q", want)
		}
	}
	unit := string(mustRead(t, unitPath))
	if strings.Contains(unit, "master-secret-123") {
		t.Error("master token must not be in ExecStart")
	}
	if !strings.Contains(unit, "EnvironmentFile=/etc/vdi/selkies.env") {
		t.Error("unit must use EnvironmentFile")
	}
	if !strings.Contains(unit, "User=vdi-selkies") {
		t.Error("selkies must not run as kasm-user")
	}
	if fi, err := os.Stat(envPath); err != nil {
		t.Errorf("stat env: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("env mode = %v", fi.Mode())
	}
	if fi, err := os.Stat(hashPath); err != nil {
		t.Errorf("stat hash marker: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("hash marker mode = %v", fi.Mode())
	}
	// xserver unit must carry the resolution-sized Xvfb screen.
	xunit := string(mustRead(t, xserverUnitPath))
	if !strings.Contains(xunit, "-screen 0 1920x1080x24") {
		t.Errorf("xserver unit lacks resolution-sized Xvfb: %s", xunit)
	}
	if !strings.Contains(xunit, "User=vdi-selkies") {
		t.Error("xserver unit must run as vdi-selkies")
	}
	// desktop unit runs the interactive desktop as kasm-user.
	dunit := string(mustRead(t, desktopUnitPath))
	if !strings.Contains(dunit, "User=kasm-user") || !strings.Contains(dunit, "ExecStart=/usr/bin/startxfce4") {
		t.Errorf("desktop unit unexpected: %s", dunit)
	}
}

func TestApply_ClipboardToggleChangesHashAndFlag(t *testing.T) {
	dir := t.TempDir()
	calls := stubPaths(t, dir)
	base := Config{PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080", MasterToken: "m", Subfolder: "/s", HomeDir: filepath.Join(dir, "home"), SessionName: "s1"}
	if err := Apply(base); err != nil {
		t.Fatal(err)
	}
	firstCalls := len(*calls)
	if err := Apply(base); err != nil {
		t.Fatal(err)
	} // idempotent, pas de restart
	if len(*calls) != firstCalls {
		t.Errorf("idempotent apply issued new commands: %v", (*calls)[firstCalls:])
	}
	firstHash := string(mustRead(t, hashPath))
	base.ClipboardEnabled = true
	if err := Apply(base); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mustRead(t, envPath)), "SELKIES_ENABLE_CLIPBOARD=true") {
		t.Error("flag not updated")
	}
	if string(mustRead(t, hashPath)) == firstHash {
		t.Error("clipboard toggle must change the applied hash")
	}
}

func TestAuditToken_Deterministic(t *testing.T) {
	if AuditToken("m") != AuditToken("m") || AuditToken("m") == AuditToken("n") {
		t.Fatal("AuditToken must be deterministic HMAC")
	}
}

func TestApply_UpdatesCurrentMasterToken(t *testing.T) {
	dir := t.TempDir()
	calls := stubPaths(t, dir)
	cfg := Config{PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080", MasterToken: "master-secret-123", Subfolder: "/s", HomeDir: filepath.Join(dir, "home"), SessionName: "s1"}
	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := CurrentMasterToken(); got != "master-secret-123" {
		t.Fatalf("CurrentMasterToken() = %q", got)
	}

	// Simulate an agent restart with unchanged config: the in-memory token is
	// blank, Apply hits the hash short-circuit (no new apply commands), and the
	// token must still be refreshed (setCurrentMasterToken runs before the
	// hash check).
	firstCalls := len(*calls)
	setCurrentMasterToken("")
	if got := CurrentMasterToken(); got != "" {
		t.Fatalf("CurrentMasterToken() after reset = %q, want empty", got)
	}
	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply unchanged: %v", err)
	}
	if len(*calls) != firstCalls {
		t.Fatalf("unchanged Apply issued commands: %v", (*calls)[firstCalls:])
	}
	if got := CurrentMasterToken(); got != "master-secret-123" {
		t.Fatalf("CurrentMasterToken() after short-circuit restart = %q", got)
	}

	// Rotating the master changes the hash and must also refresh the token.
	cfg.MasterToken = "master-rotated-456"
	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply rotated: %v", err)
	}
	if got := CurrentMasterToken(); got != "master-rotated-456" {
		t.Fatalf("CurrentMasterToken() after rotate = %q", got)
	}
}

func TestApply_RejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	calls := stubPaths(t, dir)
	valid := func() Config {
		return Config{PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080", MasterToken: "m", Subfolder: "/s", HomeDir: filepath.Join(dir, "home"), SessionName: "s1"}
	}
	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{"zero uid", func(c *Config) { c.PosixUID = 0 }},
		{"zero gid", func(c *Config) { c.PosixGID = 0 }},
		{"empty master", func(c *Config) { c.MasterToken = "" }},
		{"master newline", func(c *Config) { c.MasterToken = "a\nb" }},
		{"subfolder no slash", func(c *Config) { c.Subfolder = "s" }},
		{"empty resolution", func(c *Config) { c.Resolution = "" }},
		{"malformed resolution", func(c *Config) { c.Resolution = "1920" }},
		{"empty home", func(c *Config) { c.HomeDir = "" }},
		{"empty session", func(c *Config) { c.SessionName = "" }},
		{"bad session", func(c *Config) { c.SessionName = "Bad Name" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mut(&cfg)
			if err := Apply(cfg); err == nil {
				t.Fatalf("expected Apply to reject %s", tc.name)
			}
		})
	}
	if len(*calls) != 0 {
		t.Errorf("expected no commands on rejected configs, got %v", *calls)
	}
}
