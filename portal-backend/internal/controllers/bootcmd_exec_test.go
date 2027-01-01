package controllers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	sigyaml "sigs.k8s.io/yaml"
)

// Bootcmd execution guardrail (chantier 1 re-review C6/I2).
//
// cc_bootcmd does NOT run each `bootcmd` list entry on its own: util.shellify
// concatenates the WHOLE list into ONE /bin/sh script and executes that
// (cloudinit/config/cc_bootcmd.py). Any `exit` in an earlier entry therefore
// terminates the entire script and every entry after it is unreachable.
//
// The chantier-1 payload put guestGroupBootCmd() SECOND, behind the
// clusterLocalResolvedFix() DNS block whose `command -v resolvectl … || exit 0`
// and `[ -n "$DNS" ] || exit 0` guards fire on any image without
// systemd-resolved, or whenever no resolver is discovered in 30s. The guest
// group was then never created, `useradd --gid <username>` failed, and the
// failure was silent (bootcmd still exits 0).
//
// These tests reproduce cloud-init's own shellify (a "#!/bin/sh" header plus
// each list entry verbatim on its own line) and actually RUN the result with
// /bin/sh against a fake PATH, so the ordering is verified by execution and
// not by substring matching.

// bootCmdOf extracts the bootcmd list from a rendered userData payload.
func bootCmdOf(t *testing.T, userData string) []string {
	t.Helper()
	var parsed struct {
		BootCmd []string `json:"bootcmd"`
	}
	if err := sigyaml.Unmarshal([]byte(userData), &parsed); err != nil {
		t.Fatalf("userData is not valid YAML: %v\n%s", err, userData)
	}
	if len(parsed.BootCmd) == 0 {
		t.Fatalf("userData has no bootcmd:\n%s", userData)
	}
	return parsed.BootCmd
}

// shellify mirrors cloudinit.util.shellify for a list of strings: a
// "#!/bin/sh" header then each entry verbatim on its own line. Keeping this
// local (rather than shelling out to python) keeps the test hermetic and makes
// the concatenation contract explicit.
func shellify(entries []string) string {
	var sb strings.Builder
	sb.WriteString("#!/bin/sh\n")
	for _, e := range entries {
		sb.WriteString(e)
		sb.WriteString("\n")
	}
	return sb.String()
}

// fakeBinDir creates a PATH directory holding executable stubs that append
// "<name> <args...>" to logFile and exit with the given status. An absent
// binary stays absent (that is the point of the resolvectl case).
func fakeBinDir(t *testing.T, logFile string, stubs map[string]int) string {
	t.Helper()
	dir := t.TempDir()
	for name, code := range stubs {
		script := "#!/bin/sh\nprintf '%s' \"" + name + "\" >> " + logFile + "\n" +
			"for a in \"$@\"; do printf ' %s' \"$a\" >> " + logFile + "; done\n" +
			"printf '\\n' >> " + logFile + "\n" +
			"exit " + strconv.Itoa(code) + "\n"
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
	}
	return dir
}

// runBootCmd executes the shellified bootcmd with /bin/sh against binDir as
// the ONLY PATH entry, and returns the combined output.
func runBootCmd(t *testing.T, entries []string, binDir, logFile string) (string, error) {
	t.Helper()
	script := filepath.Join(t.TempDir(), "bootcmd.sh")
	if err := os.WriteFile(script, []byte(shellify(entries)), 0o700); err != nil {
		t.Fatalf("write shellified bootcmd: %v", err)
	}
	//nolint:gosec // G204: /bin/sh on a file this test just wrote
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = []string{"PATH=" + binDir, "HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readLog(t *testing.T, logFile string) string {
	t.Helper()
	b, err := os.ReadFile(logFile)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read stub log: %v", err)
	}
	return string(b)
}

// writeGetentStub replaces the getent stub with one that prints a single
// group line and exits 0, i.e. "this group already exists with that gid".
func writeGetentStub(t *testing.T, binDir, logFile, groupLine string) {
	t.Helper()
	getent := "#!/bin/sh\nprintf '%s\\n' '" + groupLine + "' >> " + logFile + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "getent"), []byte(getent), 0o755); err != nil {
		t.Fatalf("write getent stub: %v", err)
	}
}

// TestCloudInitBootCmd_GroupCreationSurvivesDNSBlockEarlyExit is the C6
// regression test, executed rather than pattern-matched.
//
// resolvectl is deliberately ABSENT from the fake PATH: that is the first
// guard of clusterLocalResolvedFix (`command -v resolvectl … || exit 0`), the
// exact production case (an image without systemd-resolved) that used to make
// the groupadd unreachable. groupadd must still be invoked.
func TestCloudInitBootCmd_GroupCreationSurvivesDNSBlockEarlyExit(t *testing.T) {
	cases := map[string]struct {
		userData string
		// resolvectlPresent controls whether the DNS block can even start.
		resolvectlPresent bool
		// groupExists makes getent report the group as already there, so the
		// bootcmd must be a no-op (idempotence across reboots).
		groupExists  bool
		wantGroupadd bool
	}{
		"desktop, resolvectl absent (DNS block exits immediately)": {
			userData: desktopUserDataForSchema(t), resolvectlPresent: false, wantGroupadd: true,
		},
		"batch, resolvectl absent (DNS block exits immediately)": {
			userData: batchUserDataForSchema(t), resolvectlPresent: false, wantGroupadd: true,
		},
		"desktop, resolvectl present but no resolver found (second exit)": {
			userData: desktopUserDataForSchema(t), resolvectlPresent: true, wantGroupadd: true,
		},
		"desktop, group already present (idempotent no-op)": {
			userData: desktopUserDataForSchema(t), resolvectlPresent: false, groupExists: true, wantGroupadd: false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logFile := filepath.Join(t.TempDir(), "calls.log")
			stubs := map[string]int{
				// getent: exit 2 (group absent) unless overridden below.
				"getent": 2,
				// Never reached in these cases; present so a regression that
				// puts the group creation AFTER the DNS block would still be
				// able to run it (and be caught).
				"groupadd":  0,
				"ip":        1,
				"awk":       0,
				"sed":       0,
				"mkdir":     0,
				"systemctl": 0,
			}
			if tc.resolvectlPresent {
				stubs["resolvectl"] = 0
			}
			binDir := fakeBinDir(t, logFile, stubs)
			if tc.groupExists {
				writeGetentStub(t, binDir, logFile, "brice:x:1001:brice")
			}

			out, err := runBootCmd(t, bootCmdOf(t, tc.userData), binDir, logFile)
			calls := readLog(t, logFile)

			gotGroupadd := strings.Contains(calls, "groupadd --gid 1001 brice")
			if gotGroupadd != tc.wantGroupadd {
				t.Errorf("groupadd reached = %v, want %v\nstub calls:\n%s\nbootcmd output:\n%s", gotGroupadd, tc.wantGroupadd, calls, out)
			}
			if !tc.groupExists && err != nil {
				t.Errorf("bootcmd must stay green when the DNS block bails out, got %v\n%s", err, out)
			}
		})
	}
}

// TestCloudInitBootCmd_ShellSyntaxIsValid runs `sh -n` (parse only, no
// execution) over the shellified bootcmd of every emitted payload, so a
// quoting error in the group-creation snippet or in the subshell wrapping
// fails the suite instead of the guest boot.
func TestCloudInitBootCmd_ShellSyntaxIsValid(t *testing.T) {
	for name, userData := range map[string]string{
		"desktop": desktopUserDataForSchema(t),
		"batch":   batchUserDataForSchema(t),
		"kasmvnc": kasmvncUserDataForSchema(t),
	} {
		t.Run(name, func(t *testing.T) {
			script := filepath.Join(t.TempDir(), "bootcmd.sh")
			if err := os.WriteFile(script, []byte(shellify(bootCmdOf(t, userData))), 0o700); err != nil {
				t.Fatalf("write shellified bootcmd: %v", err)
			}
			//nolint:gosec // G204: /bin/sh -n on a file this test just wrote
			out, err := exec.Command("/bin/sh", "-n", script).CombinedOutput()
			if err != nil {
				t.Fatalf("sh -n rejected the shellified bootcmd: %v\n%s\n---\n%s", err, out, shellify(bootCmdOf(t, userData)))
			}
		})
	}
}

// TestCloudInitBootCmd_NoExitBeforeGroupCreation is the static counterpart of
// the execution test above. It pins the two structural guarantees that make
// the group creation reachable, since cc_bootcmd concatenates every entry into
// a single /bin/sh script:
//
//  1. the group-creation entry comes FIRST, so nothing can `exit` before it;
//  2. every OTHER entry that contains an `exit` is wrapped in a subshell
//     `( … )`, so its exits cannot terminate the rest of the script either.
//
// (The `exit 1` inside the group block itself is intentional: it fires only on
// a gid drift, and failing there is the point - see
// TestCloudInitBootCmd_GroupDriftFailsLoudly.)
func TestCloudInitBootCmd_NoExitBeforeGroupCreation(t *testing.T) {
	for name, userData := range map[string]string{
		"desktop": desktopUserDataForSchema(t),
		"batch":   batchUserDataForSchema(t),
	} {
		t.Run(name, func(t *testing.T) {
			entries := bootCmdOf(t, userData)

			if !strings.Contains(entries[0], "groupadd --gid") {
				t.Fatalf("%s: the group-creation entry must be the FIRST bootcmd entry, got:\n%s", name, shellify(entries))
			}
			for i, e := range entries[1:] {
				if !strings.Contains(e, "exit ") {
					continue
				}
				trimmed := strings.TrimSpace(e)
				if !strings.HasPrefix(trimmed, "(") || !strings.HasSuffix(trimmed, ")") {
					t.Errorf("%s: bootcmd entry %d contains an `exit` but is not wrapped in a subshell, so its exits would terminate the whole bootcmd script:\n%s", name, i+1, e)
				}
			}
		})
	}
}

// TestCloudInitBootCmd_GroupDriftFailsLoudly covers re-review minor 6: a group
// that already exists with a DIFFERENT gid (out-of-band drift) must not be
// silently accepted - the previous `getent || groupadd` left the IdP gid
// unrestored and only surfaced much later as an opaque selkiesconfig
// `identity mismatch`. The guest identity is immutable, so bootcmd fails with
// an actionable message instead.
func TestCloudInitBootCmd_GroupDriftFailsLoudly(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "calls.log")
	binDir := fakeBinDir(t, logFile, map[string]int{"groupadd": 0})
	// A group named brice that already carries gid 4242, not 1001.
	writeGetentStub(t, binDir, logFile, "brice:x:4242:brice")

	out, err := runBootCmd(t, bootCmdOf(t, desktopUserDataForSchema(t)), binDir, logFile)
	if err == nil {
		t.Fatalf("expected bootcmd to fail on a gid drift, got success\n%s", out)
	}
	if !strings.Contains(out, "immutable") {
		t.Errorf("expected an actionable drift message, got:\n%s", out)
	}
	if strings.Contains(readLog(t, logFile), "groupadd") {
		t.Errorf("a drifting group must not be re-created by groupadd, got:\n%s", readLog(t, logFile))
	}
}

// TestCloudInitBootCmd_GroupAddFailureFailsLoudly covers re-review minor 1:
// the group-creation entry is no longer the last bootcmd entry (the DNS block
// follows it), so a bare `groupadd` would have its non-zero status masked by
// the subshell's exit 0. A failing groupadd must fail the whole bootcmd.
func TestCloudInitBootCmd_GroupAddFailureFailsLoudly(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "calls.log")
	binDir := fakeBinDir(t, logFile, map[string]int{
		"getent":    2, // group absent
		"groupadd":  1, // group creation fails
		"ip":        1,
		"awk":       0,
		"sed":       0,
		"mkdir":     0,
		"systemctl": 0,
	})

	out, err := runBootCmd(t, bootCmdOf(t, desktopUserDataForSchema(t)), binDir, logFile)
	if err == nil {
		t.Fatalf("expected bootcmd to fail when groupadd fails, got success\n%s", out)
	}
	if !strings.Contains(readLog(t, logFile), "groupadd --gid 1001 brice") {
		t.Errorf("expected groupadd to have been attempted, got:\n%s", readLog(t, logFile))
	}
}

// TestCloudInitBootCmd_GidExpansionIsDoublePercent covers re-review minor 2:
// guestGroupBootCmd is rendered through fmt.Sprintf, which collapses `%%` to
// `%`. The shell must receive `${rest%%:*}` (longest-suffix strip), not
// `${rest%:*}` (shortest) - the latter only coincidentally works while `rest`
// has exactly one colon left.
func TestCloudInitBootCmd_GidExpansionIsDoublePercent(t *testing.T) {
	for name, userData := range map[string]string{
		"desktop": desktopUserDataForSchema(t),
		"batch":   batchUserDataForSchema(t),
	} {
		t.Run(name, func(t *testing.T) {
			entries := bootCmdOf(t, userData)
			joined := strings.Join(entries, "\n")
			if !strings.Contains(joined, "${rest%%:*}") {
				t.Errorf("%s: expected the emitted bootcmd to contain ${rest%%:*}, got:\n%s", name, joined)
			}
			if strings.Contains(joined, "${rest%:*}") {
				t.Errorf("%s: emitted bootcmd still contains the collapsed form, got:\n%s", name, joined)
			}
		})
	}
}
