package clipboard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// withTestPaths swaps appliedHashPath and runCmd for test doubles, mirroring
// kasmconfig_test.go's stubbing pattern, and returns a pointer to the
// recorded invocations for assertion.
func withTestPaths(t *testing.T) (hashPath string, calls *[]string) {
	t.Helper()

	hashPath = filepath.Join(t.TempDir(), "applied-clipboard.hash")
	recorded := []string{}

	origHashPath, origRunCmd := appliedHashPath, runCmd
	appliedHashPath = hashPath
	runCmd = func(uid, gid int64, name string, args ...string) error {
		recorded = append(recorded, fmt.Sprintf("%d:%d:%s %v", uid, gid, name, args))
		return nil
	}
	t.Cleanup(func() {
		appliedHashPath = origHashPath
		runCmd = origRunCmd
	})

	return hashPath, &recorded
}

func testConfig() Config {
	return Config{Enabled: true, PosixUID: 2000, PosixGID: 2000}
}

func TestApply_FullSequenceOnDrift(t *testing.T) {
	hashPath, calls := withTestPaths(t)
	cfg := testConfig()

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if len(*calls) != 1 {
		t.Fatalf("expected 1 kasmvncconfig call (both flags in a single exec), got %d: %v", len(*calls), *calls)
	}
	if want := "2000:2000:kasmvncconfig [-set AcceptCutText=1 -set SendCutText=1]"; (*calls)[0] != want {
		t.Fatalf("got %q, want %q", (*calls)[0], want)
	}

	got, err := os.ReadFile(hashPath)
	if err != nil {
		t.Fatalf("ReadFile hash marker: %v", err)
	}
	if string(got) != desiredHash(cfg) {
		t.Fatalf("hash marker mismatch: got %q, want %q", got, desiredHash(cfg))
	}
}

func TestApply_NoopWhenHashUnchanged(t *testing.T) {
	hashPath, calls := withTestPaths(t)
	cfg := testConfig()

	if err := os.WriteFile(hashPath, []byte(desiredHash(cfg)), 0o600); err != nil {
		t.Fatalf("seed hash marker: %v", err)
	}

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if len(*calls) != 0 {
		t.Fatalf("expected no kasmvncconfig calls when hash unchanged, got %v", *calls)
	}
}

func TestApply_ChangesOnEnabledFlip(t *testing.T) {
	_, calls := withTestPaths(t)
	cfg := testConfig()

	if err := Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	cfg.Enabled = false
	if err := Apply(cfg); err != nil {
		t.Fatalf("second Apply: %v", err)
	}

	if len(*calls) != 2 {
		t.Fatalf("expected 2 kasmvncconfig calls across both applies, got %d: %v", len(*calls), *calls)
	}
	if want := "2000:2000:kasmvncconfig [-set AcceptCutText=0 -set SendCutText=0]"; (*calls)[1] != want {
		t.Fatalf("got %q, want %q", (*calls)[1], want)
	}
}

func TestApply_RejectsNonPositiveUIDOrGID(t *testing.T) {
	withTestPaths(t)

	for _, cfg := range []Config{
		{Enabled: true, PosixUID: 0, PosixGID: 2000},
		{Enabled: true, PosixUID: 2000, PosixGID: 0},
		{Enabled: true, PosixUID: -1, PosixGID: 2000},
	} {
		if err := Apply(cfg); err == nil {
			t.Fatalf("expected error for %+v, got nil", cfg)
		}
	}
}

func TestApply_MarkerNotWrittenOnPartialFailure(t *testing.T) {
	hashPath, _ := withTestPaths(t)
	cfg := testConfig()

	runCmd = func(uid, gid int64, name string, args ...string) error {
		return errors.New("kasmvncconfig: connection refused")
	}

	if err := Apply(cfg); err == nil {
		t.Fatal("expected error from Apply, got nil")
	}

	if _, err := os.ReadFile(hashPath); !os.IsNotExist(err) {
		t.Fatalf("expected no hash marker written on failure, got err=%v", err)
	}
}
