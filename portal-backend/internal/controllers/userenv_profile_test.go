package controllers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Profile-consumer guardrail (chantier 1 re-review I4).
//
// /etc/vdi-env carries the user's own variables and the env-style user secrets
// (vdi.corp.internal/secret-key-type: env). It used to have no consumer at all
// in the guest: nothing sourced it, so those secrets were inert and the user had
// to load them by hand. guestUserEnvScript is that consumer, and these tests
// EXECUTE it rather than pattern-match it.

// writeUserEnvScript materialises guestUserEnvScript with /etc/vdi-env
// redirected at a temp file, so the test can run it unprivileged.
func writeUserEnvScript(t *testing.T, envPath string) string {
	t.Helper()
	script := strings.ReplaceAll(guestUserEnvScript(), "/etc/vdi-env", envPath)
	path := filepath.Join(t.TempDir(), "vdi-env.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("write profile snippet: %v", err)
	}
	return path
}

// TestUserEnvScript_ExportsUserVariablesWithoutExecutingThem is the I4
// behaviour test: a login shell must see every KEY="value" line of
// /etc/vdi-env, and a value that contains a command substitution must be
// exported LITERALLY - sourcing the file would have executed it in every
// login shell of the account.
//
// The env file is chowned to the running uid so the ownership guard passes
// exactly as it does for <username> in the guest.
func TestUserEnvScript_ExportsUserVariablesWithoutExecutingThem(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "pwned")
	envPath := filepath.Join(t.TempDir(), "vdi-env")
	content := strings.Join([]string{
		`HOME_MOUNT_PATH="/home/brice"`,
		`VDI_USERNAME="brice"`,
		`API_TOKEN="secret-token"`,
		`EVIL="$(touch ` + canary + `)"`,
		`SPACES="a b  c"`,
		`BARE=plain`,
		`BAD-KEY="x"`,
		`# a comment`,
		``,
	}, "\n")
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write vdi-env: %v", err)
	}
	script := writeUserEnvScript(t, envPath)

	out, err := shEval(t, `. `+script+`; printf '%s\n' "$API_TOKEN" "$EVIL" "$SPACES" "$BARE" "$HOME_MOUNT_PATH"`)
	if err != nil {
		t.Fatalf("profile snippet failed: %v\n%s", err, out)
	}
	got := strings.Split(strings.TrimRight(out, "\n"), "\n")
	want := []string{
		"secret-token",
		"$(touch " + canary + ")",
		"a b  c",
		"plain",
		"/home/brice",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d values %q, want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("value %d = %q, want %q (all: %q)", i, got[i], want[i], got)
		}
	}
	if _, err := os.Stat(canary); err == nil {
		t.Errorf("the snippet executed a command substitution from a secret value: %s exists", canary)
	}
	// A key that is not a valid shell identifier must be skipped, not exported.
	if strings.Contains(out, "BAD-KEY") || strings.Contains(out, "\nx\n") {
		t.Errorf("an invalid variable name must be skipped, got:\n%s", out)
	}
}

// TestUserEnvScript_OnlyTheOwnerLoadsIt is the leakage half of the contract:
// /etc/vdi-env is 0600 <username>:<username>, but root passes `[ -r ]` on
// anything - so a readability-only guard would export the user's secrets into
// every root login shell (`sudo -i`, `su -`). The snippet must therefore key
// on OWNERSHIP and stay completely silent for any other uid: nothing exported,
// nothing on stderr, and the caller's shell keeps running.
func TestUserEnvScript_OnlyTheOwnerLoadsIt(t *testing.T) {
	// The ownership guard is proven with a `stat` stub rather than a real
	// chown: an unprivileged CI runner cannot chown to another uid, and the
	// point of the test is what the snippet DOES when the owner differs.
	t.Run("file owned by another uid", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "vdi-env")
		if err := os.WriteFile(envPath, []byte("API_TOKEN=\"secret\"\n"), 0o600); err != nil {
			t.Fatalf("write vdi-env: %v", err)
		}
		// stat reports uid 0 (root) - the file IS readable by root, which is
		// exactly the case a `[ -r ]`-only guard would let through.
		binDir := t.TempDir()
		statStub := "#!/bin/sh\necho 0\n"
		if err := os.WriteFile(filepath.Join(binDir, "stat"), []byte(statStub), 0o755); err != nil {
			t.Fatalf("write stat stub: %v", err)
		}
		script := writeUserEnvScript(t, envPath)

		out, err := shEvalIn(t, binDir, `. `+script+`; printf 'TOKEN=[%s]\n' "${API_TOKEN}"; echo SURVIVED`)
		if err != nil {
			t.Fatalf("a foreign-owned /etc/vdi-env must not fail the shell: %v\n%s", err, out)
		}
		if !strings.Contains(out, "TOKEN=[]") {
			t.Errorf("a non-owner must load nothing (root can read the file but must not inherit the secrets), got:\n%s", out)
		}
		if !strings.Contains(out, "SURVIVED") {
			t.Errorf("the snippet must never exit the shell it is sourced from, got:\n%s", out)
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		envPath := filepath.Join(t.TempDir(), "vdi-env")
		if err := os.WriteFile(envPath, []byte("API_TOKEN=\"secret\"\n"), 0o000); err != nil {
			t.Fatalf("write vdi-env: %v", err)
		}
		script := writeUserEnvScript(t, envPath)

		out, err := shEval(t, `. `+script+`; printf 'TOKEN=[%s]\n' "${API_TOKEN}"; echo SURVIVED`)
		if err != nil {
			t.Fatalf("an unreadable /etc/vdi-env must not fail the login shell: %v\n%s", err, out)
		}
		if !strings.Contains(out, "TOKEN=[]") {
			t.Errorf("no variable may be exported from an unreadable file, got:\n%s", out)
		}
		if !strings.Contains(out, "SURVIVED") {
			t.Errorf("the snippet must never exit the shell it is sourced from, got:\n%s", out)
		}
	})

	t.Run("missing", func(t *testing.T) {
		script := writeUserEnvScript(t, filepath.Join(t.TempDir(), "does-not-exist"))
		out, err := shEval(t, `. `+script+`; echo OK`)
		if err != nil {
			t.Fatalf("a missing /etc/vdi-env must not fail the login shell: %v\n%s", err, out)
		}
		if !strings.Contains(out, "OK") {
			t.Errorf("expected the shell to keep running, got:\n%s", out)
		}
	})
}

// TestBashrcUserEnvHook_IsIdempotent: the hook runs on every boot (cloud-init
// runcmd), so it must append at most one block and never clobber the base
// image's /etc/bash.bashrc.
func TestBashrcUserEnvHook_IsIdempotent(t *testing.T) {
	dir := t.TempDir()
	bashrc := filepath.Join(dir, "bash.bashrc")
	original := "# base image bashrc\nexport FOO=1\n"
	if err := os.WriteFile(bashrc, []byte(original), 0o644); err != nil {
		t.Fatalf("seed bash.bashrc: %v", err)
	}

	hook := strings.ReplaceAll(bashrcUserEnvHook(), "/etc/bash.bashrc", bashrc)
	for i := 0; i < 3; i++ {
		if out, err := shEval(t, hook); err != nil {
			t.Fatalf("run %d of the bashrc hook failed: %v\n%s", i, err, out)
		}
	}

	got, err := os.ReadFile(bashrc)
	if err != nil {
		t.Fatalf("read bash.bashrc: %v", err)
	}
	if !strings.HasPrefix(string(got), original) {
		t.Errorf("the hook must append, never rewrite the base image's bashrc, got:\n%s", got)
	}
	if n := strings.Count(string(got), "kube-vdi: vdi-env"); n != 1 {
		t.Errorf("the hook must be idempotent across reboots, found %d blocks:\n%s", n, got)
	}
	if !strings.Contains(string(got), userEnvProfilePath) {
		t.Errorf("the hook must source the profile snippet, got:\n%s", got)
	}
}

// shEval runs a /bin/sh -c snippet and returns its combined output.
func shEval(t *testing.T, script string) (string, error) {
	t.Helper()
	return shEvalIn(t, "", script)
}

// shEvalIn is shEval with a PATH prefix, so a test can shadow a helper
// binary (stat, id, …) without touching the real one.
func shEvalIn(t *testing.T, pathPrefix, script string) (string, error) {
	t.Helper()
	//nolint:gosec // G204: /bin/sh -c on a snippet this test just built
	cmd := exec.Command("/bin/sh", "-c", script)
	if pathPrefix != "" {
		cmd.Env = append(os.Environ(), "PATH="+pathPrefix+":"+os.Getenv("PATH"))
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
