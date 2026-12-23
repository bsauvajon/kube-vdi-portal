// Package posixuser holds the guest image's kasm-user account remapping and
// ownership helpers shared by the agent's desktop-stack configurators
// (kasmconfig for KasmVNC, selkiesconfig for Selkies). Extracted from
// kasmconfig without behavior change so both stacks remap the same account
// over the same heartbeat leg (AD-4).
package posixuser

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// RunCmd executes name with args (never a shell string - argv slices avoid
// injection by construction). A package var so callers (which keep their own
// overridable seam, like kasmconfig.runCmd / selkiesconfig.runCmd) can stub
// it out; no real systemd/usermod is available in CI.
var RunCmd = func(name string, args ...string) error {
	//nolint:gosec // G204: name/args are argv slices from this package's own fixed call sites (usermod/groupmod/pkill/systemctl), never a shell string built from untrusted input
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, out)
	}
	return nil
}

// Chown is os.Chown behind a package var so tests (running unprivileged) can
// stub it out - only root can chown to an arbitrary uid/gid.
var Chown = os.Chown

// RemapUser ports session_controller.go's removed cloud-init runcmd steps
// (Decision 2A) verbatim: kill anything holding the old uid/gid open, then
// remap kasm-user's group and user (including its $HOME, so per-user config
// dirs resolve into the NFS-mounted home, not the local default).
//
// runCmd is passed in so each caller keeps its own test seam instead of
// mutating a shared package var.
func RemapUser(runCmd func(name string, args ...string) error, uid, gid int64, home string) error {
	// Idempotence : si kasm-user a déjà l'uid/gid/home demandés, ne rien
	// toucher. Un changement de config sans changement d'identité (GPO
	// clipboard, résolution...) ne doit pas tuer le desktop Xfce en cours
	// (pkill -u kasm-user + usermod le faisaient à chaque Apply).
	if ensureIdentityMatches(uid, gid, home) {
		return nil
	}
	_ = runCmd("pkill", "-u", "kasm-user") // exit-1 ("no process found") is not an error here
	if err := runCmd("groupmod", "-g", fmt.Sprint(gid), "kasm-user"); err != nil {
		if fallbackErr := runCmd("groupmod", "-g", fmt.Sprint(gid), currentPrimaryGroup()); fallbackErr != nil {
			return err
		}
	}
	return runCmd("usermod", "-u", fmt.Sprint(uid), "-g", fmt.Sprint(gid), "-d", home, "kasm-user")
}

func currentPrimaryGroup() string {
	name, err := exec.Command("id", "-gn", "kasm-user").Output()
	if err != nil {
		return "kasm-user"
	}
	trimmed := strings.TrimSpace(string(name))
	if trimmed == "" {
		return "kasm-user"
	}
	return trimmed
}
