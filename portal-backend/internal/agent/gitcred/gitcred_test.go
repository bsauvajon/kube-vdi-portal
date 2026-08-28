package gitcred

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func withNoopChown(t *testing.T) {
	t.Helper()
	origChown := chown
	chown = func(string, int, int) error { return nil }
	t.Cleanup(func() { chown = origChown })
}

func withNoopStatfs(t *testing.T) {
	t.Helper()
	origStatfs := statfs
	statfs = func(string, *syscall.Statfs_t) error { return nil }
	t.Cleanup(func() { statfs = origStatfs })
}

func TestApply_Active_WritesFileWith0600(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	info, err := os.Stat(credentialPath(dir))
	if err != nil {
		t.Fatalf("expected credential file to exist: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("credential file mode = %v, want 0600", info.Mode().Perm())
	}

	raw, err := os.ReadFile(credentialPath(dir))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	var got Access
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if got.Username != access.Username || got.Token != access.Token {
		t.Errorf("got %+v, want %+v", got, access)
	}
}

func TestApply_Inactive_ErasesExistingFile(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply(active=true) error = %v", err)
	}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, false, Access{}); err != nil {
		t.Fatalf("Apply(active=false) error = %v", err)
	}

	if _, err := os.Stat(credentialPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("expected credential file to be gone, stat err = %v", err)
	}
}

func TestErase_IdempotentOnMissingFile(t *testing.T) {
	dir := t.TempDir()

	if err := Erase(Config{Dir: dir}); err != nil {
		t.Fatalf("Erase() on a directory with no credential file: error = %v, want nil", err)
	}
	if err := Erase(Config{Dir: dir}); err != nil {
		t.Fatalf("second Erase() call: error = %v, want nil", err)
	}
}

func TestLoad_RoundTrip(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	got, ok := Load(dir)
	if !ok {
		t.Fatalf("Load() ok = false, want true")
	}
	if got.Username != access.Username || got.Token != access.Token {
		t.Errorf("Load() = %+v, want %+v", got, access)
	}
}

func TestLoad_ExpiredCredentialIsNotOffered(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(-time.Minute)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	if _, ok := Load(dir); ok {
		t.Fatalf("Load() of an expired credential: ok = true, want false")
	}
}

func TestLoad_MissingFile(t *testing.T) {
	dir := t.TempDir()

	if _, ok := Load(dir); ok {
		t.Fatalf("Load() with no credential file: ok = true, want false")
	}
}

func TestApply_RefusesDirUnderHomeMountPath(t *testing.T) {
	home := t.TempDir()
	nested := filepath.Join(home, "run", "vdi")

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	err := Apply(Config{Dir: nested, PosixUID: 1000, PosixGID: 1000, HomeMountPath: home}, true, access)
	if err == nil {
		t.Fatalf("Apply() with Dir under HomeMountPath: error = nil, want a refusal")
	}
	if _, statErr := os.Stat(nested); !os.IsNotExist(statErr) {
		t.Fatalf("Apply() must not create anything under the refused dir, stat err = %v", statErr)
	}

	// The exact same path as HomeMountPath itself must also be refused, not
	// just a nested subdirectory.
	err = Apply(Config{Dir: home, PosixUID: 1000, PosixGID: 1000, HomeMountPath: home}, true, access)
	if err == nil {
		t.Fatalf("Apply() with Dir == HomeMountPath: error = nil, want a refusal")
	}
}

func TestHelper_Get_PrintsUsernameAndPassword(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	var out bytes.Buffer
	in := bytes.NewBufferString("protocol=https\nhost=git.example.com\n\n")
	if err := Helper("get", dir, in, &out); err != nil {
		t.Fatalf("Helper(get) error = %v", err)
	}

	want := "username=vdi-brice\npassword=deadbeef\n"
	if out.String() != want {
		t.Errorf("Helper(get) output = %q, want %q", out.String(), want)
	}
}

func TestHelper_Get_NoFileIsEmptyOutputNoError(t *testing.T) {
	dir := t.TempDir()

	var out bytes.Buffer
	in := bytes.NewBufferString("protocol=https\nhost=git.example.com\n\n")
	if err := Helper("get", dir, in, &out); err != nil {
		t.Fatalf("Helper(get) with no cached credential: error = %v, want nil", err)
	}
	if out.Len() != 0 {
		t.Errorf("Helper(get) with no cached credential: output = %q, want empty", out.String())
	}
}

func TestHelper_Erase_DeletesFile(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	var out bytes.Buffer
	if err := Helper("erase", dir, bytes.NewBufferString("host=git.example.com\n\n"), &out); err != nil {
		t.Fatalf("Helper(erase) error = %v", err)
	}

	if _, err := os.Stat(credentialPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("expected credential file to be gone after Helper(erase), stat err = %v", err)
	}
}

func TestHelper_UnknownVerbIsNoop(t *testing.T) {
	withNoopChown(t)
	withNoopStatfs(t)
	dir := t.TempDir()

	access := Access{Username: "vdi-brice", Token: "deadbeef", ExpiresAt: time.Now().Add(time.Hour)}
	if err := Apply(Config{Dir: dir, PosixUID: 1000, PosixGID: 1000}, true, access); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	var out bytes.Buffer
	if err := Helper("store", dir, bytes.NewBufferString("host=git.example.com\n\n"), &out); err != nil {
		t.Fatalf("Helper(store) error = %v, want nil (a no-op)", err)
	}
	if out.Len() != 0 {
		t.Errorf("Helper(store) output = %q, want empty", out.String())
	}
	// "store" must not touch the cached file - the backend, not git, owns
	// the credential's lifetime.
	if _, ok := Load(dir); !ok {
		t.Errorf("Helper(store) must leave an existing cached credential untouched")
	}
}
