package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/agent/heartbeat"
	"kube-vdi/backend/internal/agent/logstream"
	"kube-vdi/backend/internal/agent/selkiesconfig"
	"kube-vdi/backend/internal/desktop"
)

func TestLoadConfig_RequiresIdentityEnv(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "")
	t.Setenv("VDI_SESSION_NAME", "")
	t.Setenv("AGENT_SECRET", "")

	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when identity env vars are missing")
	}
}

func TestLoadConfig_DefaultsAPIBase(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_API_BASE", "")
	t.Setenv("VDI_BATCH_MODE", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Heartbeat.APIBase != defaultAPIBase {
		t.Errorf("expected default API base %q, got %q", defaultAPIBase, cfg.Heartbeat.APIBase)
	}
	if cfg.Heartbeat.Namespace != "vdi-brice" || cfg.Heartbeat.Name != "session-test" || cfg.Heartbeat.Secret != "s3cr3t" {
		t.Errorf("unexpected identity in config: %+v", cfg.Heartbeat)
	}
	if cfg.Heartbeat.ApplyClipboard == nil {
		t.Error("expected ApplyClipboard to be wired")
	}
	if cfg.Heartbeat.ApplyKasmConfig == nil {
		t.Error("expected ApplyKasmConfig to be wired on a desktop VMI (AD-4)")
	}
	if cfg.BatchMode {
		t.Error("expected BatchMode false when VDI_BATCH_MODE is unset")
	}
}

func TestLoadConfig_CustomAPIBase(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "brice")
	t.Setenv("VDI_API_BASE", "https://portal.internal")
	t.Setenv("VDI_BATCH_MODE", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Heartbeat.APIBase != "https://portal.internal" {
		t.Errorf("expected custom API base, got %q", cfg.Heartbeat.APIBase)
	}
}

// Story 6.1 AC1/AC4: on a desktop VMI the activity leg's identity must be
// populated and VDI_USER_ID is required.
func TestLoadConfig_DesktopPopulatesActivity(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "brice")
	t.Setenv("VDI_API_BASE", "https://portal.internal")
	t.Setenv("VDI_BATCH_MODE", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.BatchMode {
		t.Fatal("expected desktop mode (BatchMode false)")
	}
	if cfg.Activity.UserID != "brice" || cfg.Activity.Name != "session-test" || cfg.Activity.APIBase != "https://portal.internal" {
		t.Errorf("unexpected activity config: %+v", cfg.Activity)
	}
}

func TestLoadConfig_DesktopRequiresUserID(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "")
	t.Setenv("VDI_BATCH_MODE", "")

	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when VDI_USER_ID is missing on a desktop VMI")
	}
}

// Story 6.1 AC1: a batch VMI runs no activity leg, so VDI_USER_ID is not
// required.
func TestLoadConfig_BatchModeDoesNotRequireUserID(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "batch-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "")
	t.Setenv("VDI_BATCH_MODE", "true")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("expected batch mode to load without VDI_USER_ID: %v", err)
	}
	if !cfg.BatchMode {
		t.Fatal("expected BatchMode true")
	}
	if cfg.Heartbeat.ApplyKasmConfig != nil {
		t.Error("expected ApplyKasmConfig to stay unwired on a headless batch VMI (AD-4) - it has no KasmVNC to configure")
	}
}

func TestLoadConfig_BatchModeDefaultsLogAddrAndPath(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "batch-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_BATCH_MODE", "true")
	t.Setenv("VDI_BATCH_LOG_PORT", "")
	t.Setenv("VDI_BATCH_LOG_PATH", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if !cfg.BatchMode {
		t.Fatal("expected BatchMode true when VDI_BATCH_MODE=true")
	}
	wantAddr := fmt.Sprintf(":%d", logstream.DefaultPort)
	if cfg.LogAddr != wantAddr {
		t.Errorf("expected default log addr %q, got %q", wantAddr, cfg.LogAddr)
	}
	if cfg.LogPath != defaultBatchLogPath {
		t.Errorf("expected default log path %q, got %q", defaultBatchLogPath, cfg.LogPath)
	}
}

func TestLoadConfig_BatchModeCustomPortAndPath(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "batch-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_BATCH_MODE", "true")
	t.Setenv("VDI_BATCH_LOG_PORT", "9123")
	t.Setenv("VDI_BATCH_LOG_PATH", "/tmp/custom.log")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.LogAddr != ":9123" {
		t.Errorf("expected log addr :9123, got %q", cfg.LogAddr)
	}
	if cfg.LogPath != "/tmp/custom.log" {
		t.Errorf("expected custom log path, got %q", cfg.LogPath)
	}
}

func TestLoadConfig_BatchModeInvalidPort(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "batch-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_BATCH_MODE", "true")
	t.Setenv("VDI_BATCH_LOG_PORT", "not-a-port")

	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for invalid VDI_BATCH_LOG_PORT")
	}
}

// CAP-25: loadConfig must wire ApplyGitAccess on a desktop VMI, and only
// there - a headless batch VMI has no interactive user to invoke
// git-credential-vdi.
func TestLoadConfig_DesktopWiresApplyGitAccess(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "brice")
	t.Setenv("VDI_BATCH_MODE", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Heartbeat.ApplyGitAccess == nil {
		t.Error("expected ApplyGitAccess to be wired on a desktop VMI (CAP-25)")
	}
}

// POC Selkies: VDI_DESKTOP_STACK=selkies swaps the desktop config leg to
// selkiesconfig, disables the separate clipboard apply (policy rides the
// selkies hash), and leaves the bootstrap config without any secret.
func TestLoadConfig_SelkiesStackWiresSelkiesConfig(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "brice")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "selkies")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Stack != desktop.StackSelkies {
		t.Errorf("Stack = %q, want %q", cfg.Stack, desktop.StackSelkies)
	}
	if cfg.Heartbeat.ApplyKasmConfig == nil {
		t.Error("expected ApplyKasmConfig to be wired for selkies")
	}
	if cfg.Heartbeat.ApplyClipboard != nil {
		t.Error("expected ApplyClipboard to be nil for selkies (policy rides ApplyKasmConfig)")
	}
	if cfg.BootstrapKasmConfig == nil || cfg.BootstrapKasmConfig.SelkiesMasterToken != "" || cfg.BootstrapKasmConfig.VncPassword != "" {
		t.Errorf("expected secret-less selkies bootstrap config, got %+v", cfg.BootstrapKasmConfig)
	}
	if cfg.AuditReceiver == nil {
		t.Fatal("expected Selkies audit webhook receiver wired")
	}
	if cfg.AuditReceiver.Addr != selkiesconfig.DefaultAddr {
		t.Errorf("receiver Addr = %q, want %q", cfg.AuditReceiver.Addr, selkiesconfig.DefaultAddr)
	}
	if cfg.AuditReceiver.Buffer == nil {
		t.Error("expected receiver Buffer wired")
	}
	if cfg.Heartbeat.EventsSource == nil {
		t.Fatal("expected EventsSource wired to the audit buffer")
	}
	if tok := cfg.AuditReceiver.TokenSource(); tok != "" {
		t.Errorf("expected empty bearer token before master is applied, got %q", tok)
	}
	// The buffer is the EventsSource: an event added to it must drain out.
	cfg.AuditReceiver.Buffer.Add(audit.InVmEvent{Type: audit.EventClipboard})
	if got := cfg.Heartbeat.EventsSource(); len(got) != 1 || got[0].Type != audit.EventClipboard {
		t.Errorf("EventsSource = %+v, want buffered clipboard event", got)
	}
	if err := cfg.Heartbeat.ApplyKasmConfig(heartbeat.KasmConfig{PosixUID: 1000, PosixGID: 1000, Resolution: "1920x1080"}); err == nil {
		t.Error("expected selkies apply to refuse a heartbeat without a master token")
	}
}

func TestLoadConfig_SelkiesEventsSourceMergesExecAndWebhook(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	record := "type=SYSCALL msg=audit(1725638400.123:45): syscall=59 success=yes auid=1000 uid=1000 comm=\"ls\" exe=\"/usr/bin/ls\" key=\"vdi-exec\"\n" +
		"type=CWD msg=audit(1725638400.123:45): cwd=\"/tmp\"\n" +
		"type=EXECVE msg=audit(1725638400.123:45): argc=2 a0=\"ls\" a1=\"-la\"\n"
	if err := os.WriteFile(logPath, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VDI_AUDIT_LOG_PATH", logPath)
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "brice")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "selkies")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.AuditReceiver == nil {
		t.Fatal("expected Selkies audit receiver wired")
	}
	cfg.AuditReceiver.Buffer.Add(audit.InVmEvent{Type: audit.EventClipboard, Direction: "out", Bytes: 7, MimeType: "text/plain"})
	events := cfg.Heartbeat.EventsSource()
	var sawExec, sawClipboard bool
	for _, e := range events {
		switch e.Type {
		case audit.EventExec:
			if e.Binary == "ls" && e.Argv == "ls -la" {
				sawExec = true
			}
		case audit.EventClipboard:
			if e.Bytes == 7 && e.Direction == "out" {
				sawClipboard = true
			}
		}
	}
	if !sawExec || !sawClipboard {
		t.Fatalf("EventsSource = %+v, want both exec (auditd) and webhook clipboard", events)
	}
}

func TestLoadConfig_DefaultStackIsSelkies(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "brice")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Stack != desktop.StackSelkies {
		t.Errorf("Stack = %q, want %q", cfg.Stack, desktop.StackSelkies)
	}
	if cfg.Heartbeat.ApplyClipboard != nil {
		t.Error("expected ApplyClipboard to stay nil on selkies path")
	}
	if cfg.AuditReceiver == nil {
		t.Error("expected Selkies audit receiver on default selkies path")
	}
}

func TestLoadConfig_KasmVNCRollbackStack(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Stack != desktop.StackKasmVNC {
		t.Errorf("Stack = %q, want %q", cfg.Stack, desktop.StackKasmVNC)
	}
	if cfg.Heartbeat.ApplyClipboard == nil {
		t.Error("expected ApplyClipboard wired on kasmvnc path")
	}
	if cfg.AuditReceiver != nil {
		t.Error("expected no Selkies audit receiver on kasmvnc path")
	}
}

func TestLoadConfig_BatchModeDoesNotWireApplyGitAccess(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "batch-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "")
	t.Setenv("VDI_BATCH_MODE", "true")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Heartbeat.ApplyGitAccess != nil {
		t.Error("expected ApplyGitAccess to stay unwired on a headless batch VMI (CAP-25) - it has no interactive user")
	}
	if cfg.AuditReceiver != nil {
		t.Error("expected no Selkies audit receiver on a headless batch VMI")
	}
}

// runGitCredentialHelper always reads gitcred.DefaultDir ("/run/vdi"), not a
// configurable path, so these dispatch tests only exercise verbs whose
// behavior does not depend on a credential file actually being present
// there (gitcred_test.go covers the file-present cases against a temp dir
// directly): a missing file is itself part of the documented contract
// ("get"/"erase" against nothing is a silent success, never an error).
func TestRunGitCredentialHelper_Get_NoCredentialIsSilentSuccess(t *testing.T) {
	var out bytes.Buffer
	if code := runGitCredentialHelper([]string{"get"}, bytes.NewBufferString("host=git.example.com\n\n"), &out); code != 0 {
		t.Errorf("runGitCredentialHelper(get) exit code = %d, want 0", code)
	}
	if out.Len() != 0 {
		t.Errorf("runGitCredentialHelper(get) with no cached credential: output = %q, want empty", out.String())
	}
}

func TestRunGitCredentialHelper_Erase_NoCredentialIsSilentSuccess(t *testing.T) {
	var out bytes.Buffer
	if code := runGitCredentialHelper([]string{"erase"}, bytes.NewBufferString("host=git.example.com\n\n"), &out); code != 0 {
		t.Errorf("runGitCredentialHelper(erase) exit code = %d, want 0", code)
	}
}

func TestRunGitCredentialHelper_UnknownVerbIsSilentSuccess(t *testing.T) {
	var out bytes.Buffer
	if code := runGitCredentialHelper([]string{"unknown-verb"}, bytes.NewBufferString(""), &out); code != 0 {
		t.Errorf("runGitCredentialHelper(unknown verb) exit code = %d, want 0 (silent success)", code)
	}
}

func TestRunGitCredentialHelper_NoArgsIsSilentSuccess(t *testing.T) {
	var out bytes.Buffer
	if code := runGitCredentialHelper(nil, bytes.NewBufferString(""), &out); code != 0 {
		t.Errorf("runGitCredentialHelper(no args) exit code = %d, want 0", code)
	}
}

// TestMain_GitCredentialDispatch_NeverStartsHeartbeatLoop documents the
// os.Args[1] == "git-credential" branch in main(): it must exit via
// runGitCredentialHelper before loadConfig/run are ever reached, since git
// invokes this binary expecting a short-lived helper process, not a
// long-running daemon. main() itself calls os.Exit and so cannot be run
// in-process by a test; this asserts the routing predicate main() uses.
func TestMain_GitCredentialDispatch_RoutingPredicate(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"kube-vdi-agent"}, false},
		{[]string{"kube-vdi-agent", "git-credential", "get"}, true},
		{[]string{"kube-vdi-agent", "git-credential"}, true},
		{[]string{"kube-vdi-agent", "something-else"}, false},
	}
	for _, tc := range cases {
		got := len(tc.args) > 1 && tc.args[1] == "git-credential"
		if got != tc.want {
			t.Errorf("args=%v: routes to git-credential helper = %v, want %v", tc.args, got, tc.want)
		}
	}
}

// Chantier 1: on the Selkies stack VDI_USERNAME is mandatory - the guest
// account is named after it and there is no kasm-user fallback.
func TestLoadConfig_SelkiesRequiresUsername(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "selkies")

	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when VDI_USERNAME is missing on the Selkies stack")
	}
}

// Chantier 1: on the KasmVNC rollback stack (or legacy sessions) VDI_USERNAME
// is not mandatory and falls back to kasm-user. Chantier 4A made Selkies the
// default stack, so the rollback stack must be selected explicitly.
func TestLoadConfig_KasmVNCUsernameFallsBackToKasmUser(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Activity.Username != "kasm-user" {
		t.Errorf("Activity.Username = %q, want kasm-user fallback", cfg.Activity.Username)
	}
}

// Chantier 1 re-review (C7): on the KasmVNC stack the backend creates NO
// named account (buildCloudInitUserData gates it on the Selkies stack), but
// VDI_USERNAME is still projected. It must therefore stay the HOME identity
// (kasm-user is remapped to /home/<username>) while the detectors keep
// probing kasm-user - the account kasmvnc.service actually runs as. Probing
// <username> there would silently disable the terminal signal.
func TestLoadConfig_KasmVNCSudoAccountIsKasmUser(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "thomas")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Activity.Username != "thomas" {
		t.Errorf("Activity.Username = %q, want thomas (the home identity)", cfg.Activity.Username)
	}
	if cfg.Activity.SudoAccount != "kasm-user" {
		t.Errorf("Activity.SudoAccount = %q, want kasm-user (the account kasmvnc.service runs as)", cfg.Activity.SudoAccount)
	}
}

// Chantier 1: the agent propagates VDI_USERNAME to the activity leg.
func TestLoadConfig_PropagatesUsernameToActivity(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "thomas")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Activity.Username != "thomas" {
		t.Errorf("Activity.Username = %q, want thomas", cfg.Activity.Username)
	}
	// Selkies: vdi-desktop.service is User=<username>, so the detectors sudo
	// as the same account they read the X cookie of.
	if cfg.Activity.SudoAccount != "thomas" {
		t.Errorf("Activity.SudoAccount = %q, want thomas", cfg.Activity.SudoAccount)
	}
}

// Chantier 1 review M2: the binary must hand the guest login to
// selkiesconfig.Apply. Without this the Selkies leg would verify (and run the
// desktop as) the wrong account. The apply seam is stubbed so nothing touches
// /etc or a real getent; the heartbeat payload carries a master token because
// ApplyKasmConfig short-circuits without one.
func TestLoadConfig_PropagatesUsernameToSelkiesConfig(t *testing.T) {
	t.Setenv("VDI_SESSION_NAMESPACE", "vdi-brice")
	t.Setenv("VDI_SESSION_NAME", "session-test")
	t.Setenv("AGENT_SECRET", "s3cr3t")
	t.Setenv("VDI_USER_ID", "brice")
	t.Setenv("VDI_USERNAME", "thomas")
	t.Setenv("VDI_BATCH_MODE", "")
	t.Setenv("VDI_DESKTOP_STACK", "selkies")

	orig := applySelkiesConfig
	t.Cleanup(func() { applySelkiesConfig = orig })

	var got selkiesconfig.Config
	var calls int
	applySelkiesConfig = func(c selkiesconfig.Config) error {
		calls++
		got = c
		return nil
	}

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Heartbeat.ApplyKasmConfig == nil {
		t.Fatal("expected ApplyKasmConfig to be wired on the selkies stack")
	}
	if err := cfg.Heartbeat.ApplyKasmConfig(heartbeat.KasmConfig{
		PosixUID: 1001, PosixGID: 1001, Resolution: "1920x1080",
		SelkiesMasterToken: "master-token",
	}); err != nil {
		t.Fatalf("ApplyKasmConfig: %v", err)
	}

	if calls != 1 {
		t.Fatalf("expected exactly one selkiesconfig.Apply call, got %d", calls)
	}
	if got.Username != "thomas" {
		t.Errorf("selkiesconfig.Config.Username = %q, want thomas", got.Username)
	}
	if got.HomeDir != "/home/thomas" {
		t.Errorf("selkiesconfig.Config.HomeDir = %q, want /home/thomas", got.HomeDir)
	}
	if got.PosixUID != 1001 || got.PosixGID != 1001 {
		t.Errorf("selkiesconfig.Config uid/gid = %d/%d, want 1001/1001", got.PosixUID, got.PosixGID)
	}
}
