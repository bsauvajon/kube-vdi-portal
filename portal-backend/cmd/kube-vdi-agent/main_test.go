package main

import (
	"fmt"
	"testing"

	"kube-vdi/backend/internal/agent/logstream"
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
