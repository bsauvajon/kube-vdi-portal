// Package clipboard applies the GPO clipboard policy (Story 2.6's
// VdiProfileSpec.ClipboardEnabled, relayed by the heartbeat response) inside
// the guest desktop, without a VM reboot (AC3). It is deliberately a single
// boolean effect, not a policy engine (Story 7.5 owns general GPO).
//
// The runtime mechanism is kasmvncconfig -set AcceptCutText=<0|1> -set
// SendCutText=<0|1>, run as the kasm-user account that owns the running
// KasmVNC desktop (AcceptCutText gates paste-into-guest, SendCutText gates
// copy-out-of-guest; both are toggled together since GPO exposes a single
// enabled/disabled switch). This was verified live against a running
// desktop (Story 7.5 Task 1 spike) as `su - kasm-user -c "DISPLAY=:1
// kasmvncconfig -set ..."`; the actual implementation drops privileges via
// exec.Command's SysProcAttr.Credential instead of a shell string, matching
// kasmconfig.go's "never a shell string" exec discipline.
package clipboard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// display is the DISPLAY kasmvncserver binds. kasmconfig.go's writeUnit
// starts exactly one desktop per VM with no -display override, so
// kasmvncserver's first-free-display default is always :1.
const display = ":1"

// appliedHashPath records the hash of the last successfully-applied policy,
// mirroring kasmconfig.go's own marker-file pattern: a partial failure
// leaves the previous marker in place so the next heartbeat retries the
// full sequence instead of silently reporting success.
var appliedHashPath = "/etc/kasmvnc/applied-clipboard.hash"

// runCmd is a package-level var so tests can stub out the privileged exec
// call without actually dropping privileges or requiring a live KasmVNC
// desktop.
var runCmd = func(uid, gid int64, name string, args ...string) error {
	cmd := exec.Command(name, args...) //nolint:gosec // G204: args are fixed AcceptCutText/SendCutText flags, never user input
	cmd.Env = []string{"DISPLAY=" + display}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, out)
	}
	return nil
}

// Config is the desired clipboard policy for this VM's KasmVNC desktop.
// PosixUID/PosixGID identify the OS-level kasm-user account - Story 9.3's
// kasmconfig.remapUser may change its numeric ids, but never its name -
// whose running Xvnc process kasmvncconfig must be run as to reach.
type Config struct {
	Enabled  bool
	PosixUID int64
	PosixGID int64
}

// Apply enforces the desired clipboard policy against the running KasmVNC
// desktop, only running kasmvncconfig when the policy has actually changed
// (idempotent, per Task 3). Also re-applies whenever PosixUID/PosixGID
// change, since a uid/gid remap in kasmconfig.Apply always restarts
// kasmvnc.service, which resets kasmvncconfig's runtime-only state.
func Apply(cfg Config) error {
	if cfg.PosixUID <= 0 || cfg.PosixGID <= 0 {
		return fmt.Errorf("clipboard: refusing non-positive posixUid/posixGid %d/%d", cfg.PosixUID, cfg.PosixGID)
	}

	desired := desiredHash(cfg)
	if current, err := os.ReadFile(appliedHashPath); err == nil && string(current) == desired {
		return nil
	}

	value := "0"
	if cfg.Enabled {
		value = "1"
	}
	if err := runCmd(cfg.PosixUID, cfg.PosixGID, "kasmvncconfig",
		"-set", "AcceptCutText="+value,
		"-set", "SendCutText="+value,
	); err != nil {
		return fmt.Errorf("clipboard: %w", err)
	}

	return writeAtomic(appliedHashPath, []byte(desired), 0o600)
}

func desiredHash(cfg Config) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%t", cfg.PosixUID, cfg.PosixGID, cfg.Enabled)))
	return hex.EncodeToString(sum[:])
}

func writeAtomic(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: /etc config dir, world-traversable by design
		return err
	}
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
