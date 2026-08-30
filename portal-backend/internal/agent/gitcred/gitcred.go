// Package gitcred applies the transient git credential grant delivered on
// the heartbeat leg (CAP-25) inside the guest VM: it writes a small JSON
// file the git-credential-vdi helper (cmd/kube-vdi-agent's "git-credential"
// subcommand) reads to answer git's credential-helper protocol.
//
// The credential file lives under DefaultDir, which is on /run - tmpfs on
// the guest - never under the NFS-mounted home: it exists only in guest RAM
// and is wiped on reboot, matching the backend-side grant's own in-memory,
// never-a-CRD, never-a-Secret lifetime (internal/security/git_credential.go).
package gitcred

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// DefaultDir is on /run, which is tmpfs on the guest: the credential lives
// in RAM only and is wiped on reboot. It is NEVER under the NFS home mount
// (CAP-25: no raw credential in clear text on the shared NFS).
const DefaultDir = "/run/vdi"

// AllowedGitHosts is the deployment-scoped allowlist of git forge hosts the
// credential helper may answer for (review fix: the helper must never hand
// the transient credential to an arbitrary remote - hostile submodule,
// plain-http URL, redirected fetch). Empty by default: fail-closed, the
// helper answers nothing until an operator explicitly lists the forge(s)
// this deployment trusts, via the VDI_GIT_CREDENTIAL_HOSTS env var (parsed
// in cmd/kube-vdi-agent). Only protocol=https is ever answered, on top of
// this list.
//
// TODO(CAP-25 v2): derive the host from the backend-delivered grant itself
// (issuer endpoint) instead of deployment configuration, so the two can
// never drift.
var AllowedGitHosts []string

const credentialFileName = "git-credential.json"

// tmpfsMagic is TMPFS_MAGIC from linux/magic.h, the f_type Statfs reports
// for a tmpfs mount.
const tmpfsMagic = 0x01021994

// Config identifies where the credential file lives and who should own it.
type Config struct {
	Dir           string // defaults to DefaultDir
	PosixUID      int64
	PosixGID      int64
	HomeMountPath string // guard: Dir must not resolve under it
}

// Access is the on-disk shape of the credential file - the guest-side
// mirror of security.GitGrant's browser-facing fields, minus SessionName
// (the guest already knows which session it is).
type Access struct {
	Username  string    `json:"username"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (cfg Config) dir() string {
	if cfg.Dir == "" {
		return DefaultDir
	}
	return cfg.Dir
}

func credentialPath(dir string) string {
	return filepath.Join(dir, credentialFileName)
}

// resolvesUnderHome reports whether dir is homeMountPath or nested under
// it - the guard that stops a misconfigured Dir from ever putting the
// credential on the NFS-mounted home (CAP-25).
func resolvesUnderHome(dir, homeMountPath string) bool {
	if strings.TrimSpace(homeMountPath) == "" {
		return false
	}
	homeMountPath = filepath.Clean(homeMountPath)
	dir = filepath.Clean(dir)
	return dir == homeMountPath || strings.HasPrefix(dir, homeMountPath+string(filepath.Separator))
}

// chown is os.Chown behind a package var so tests (running unprivileged)
// can stub it out, matching kasmconfig.go/clipboard.go's convention.
var chown = os.Chown

// statfs is syscall.Statfs behind a package var so tests can stub the
// tmpfs check without depending on the test runner's actual filesystem.
var statfs = syscall.Statfs

// Apply reconciles the guest's cached git credential to the desired state:
// writes the credential file (0600, owned by the desktop user) when active,
// or erases it when not. Refuses a Dir that resolves under HomeMountPath.
func Apply(cfg Config, active bool, access Access) error {
	dir := cfg.dir()
	if resolvesUnderHome(dir, cfg.HomeMountPath) {
		return fmt.Errorf("gitcred: refusing to write under the NFS home mount %q", cfg.HomeMountPath)
	}

	if !active {
		return eraseAt(dir)
	}

	if cfg.PosixUID <= 0 || cfg.PosixGID <= 0 {
		return fmt.Errorf("gitcred: refusing non-positive posixUid/posixGid %d/%d", cfg.PosixUID, cfg.PosixGID)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// MkdirAll does not tighten an already-existing directory (a base image
	// shipping /run/vdi as 0755, e.g.): force 0700 so the guarantee is
	// unconditional (review fix). nolint:gosec G302: a DIRECTORY needs the
	// owner-execute bit (0700, not 0600) so the desktop user can traverse it
	// to reach the 0600 credential file; 0700 is already the tightest safe
	// directory permission.
	//nolint:gosec // G302: directory permission - owner needs execute (traverse); see comment above
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	warnIfNotTmpfs(dir)
	if err := chown(dir, int(cfg.PosixUID), int(cfg.PosixGID)); err != nil {
		return err
	}

	content, err := json.Marshal(access)
	if err != nil {
		return err
	}

	return writeOwnedFile(credentialPath(dir), content, 0o600, int(cfg.PosixUID), int(cfg.PosixGID))
}

// Erase removes the cached credential file, if any. A missing file is not
// an error - git's own "erase" verb (on a rejected credential) is expected
// to fire on a guest that never had one cached.
func Erase(cfg Config) error {
	dir := cfg.dir()
	if resolvesUnderHome(dir, cfg.HomeMountPath) {
		return fmt.Errorf("gitcred: refusing to touch the NFS home mount %q", cfg.HomeMountPath)
	}
	return eraseAt(dir)
}

func eraseAt(dir string) error {
	if err := os.Remove(credentialPath(dir)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Load reads the cached credential, returning ok=false when absent,
// unreadable, or expired - Helper's "get" verb treats all three as "no
// credential to offer", never an error (git must fall through to its other
// configured helpers).
func Load(dir string) (Access, bool) {
	if dir == "" {
		dir = DefaultDir
	}
	raw, err := os.ReadFile(credentialPath(dir))
	if err != nil {
		return Access{}, false
	}
	var access Access
	if err := json.Unmarshal(raw, &access); err != nil {
		return Access{}, false
	}
	if access.Token == "" || time.Now().After(access.ExpiresAt) {
		return Access{}, false
	}
	return access, true
}

// Helper runs one git-credential(1) protocol exchange: "get" prints
// username=/password= from the cached file, "erase" deletes it, "store" is
// a no-op (the backend, not git, owns the credential's lifetime). Unknown
// verbs and a missing file are silent successes - git must fall through to
// its other helpers, not fail.
//
// Scoping (review fix): the "get" verb FIRST parses the stdin block git
// feeds it and only answers when protocol=https AND host is on the forge
// allowlist. Before this fix the helper answered any caller: with the
// [credential] helper = vdi declaration, every clone/fetch - arbitrary
// remote, hostile submodule, plain-http URL - would have received the
// transient credential. AllowedGitHosts is the deployment's forge list
// (agent config); an empty list means the helper never answers.
func Helper(verb, dir string, in io.Reader, out io.Writer) error {
	req := ParseCredentialRequest(in)

	switch verb {
	case "get":
		if !RequestAllowed(req, AllowedGitHosts) {
			// Foreign/untrusted remote (or plain http): answer nothing so
			// git falls through to its other helpers. Silent by design -
			// see runGitCredentialHelper's nonzero-exit warning.
			return nil
		}
		access, ok := Load(dir)
		if !ok {
			return nil
		}
		_, err := fmt.Fprintf(out, "username=%s\npassword=%s\n", access.Username, access.Token)
		return err
	case "erase":
		return eraseAt(dirOrDefault(dir))
	default:
		return nil
	}
}

func dirOrDefault(dir string) string {
	if dir == "" {
		return DefaultDir
	}
	return dir
}

// warnIfNotTmpfs logs (never fails) when dir is not backed by tmpfs - CAP-25
// requires the credential to live in guest RAM only, but a misconfigured
// base image is a deployment issue to surface, not a reason to refuse
// delivering the credential the user explicitly requested.
func warnIfNotTmpfs(dir string) {
	var stat syscall.Statfs_t
	if err := statfs(dir, &stat); err != nil {
		return
	}
	// Statfs_t.Type's width varies by GOARCH (int32 on some, int64 on
	// others) - compare through int64 on both sides so this builds
	// everywhere.
	if int64(stat.Type) != int64(tmpfsMagic) {
		slog.Warn("gitcred: credential directory is not on a tmpfs (CAP-25 requires guest RAM only)", "dir", dir)
	}
}

// writeOwnedFile writes content to path via a temp-file-then-rename (atomic,
// matching kasmconfig.go's precedent), chowned to uid/gid so the desktop
// user (not root) owns the result.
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
