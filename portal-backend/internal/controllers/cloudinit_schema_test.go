package controllers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	sigyaml "sigs.k8s.io/yaml"
)

// Cloud-init guardrail (chantier 1 review C5, re-review I1/I2/I3).
//
// The chantier-1 suite used to assert the exact YAML the implementation
// emitted, so it stayed green while cloud-init rejected the payload outright
// (groups[].gid and users[].gid are not schema keys).
//
// What these tests do and DO NOT cover, precisely:
//
//   - TestCloudInitUserData_IsSchemaValid runs the real `cloud-init schema`
//     on the emitted userData. It catches schema violations ONLY
//     (unknown keys such as `gid` in users/groups, bad member types). It does
//     NOT catch a numeric group half in `owner`: cloud-init's schema is
//     type-only there, so `owner: brice:1001` is just as "valid" as
//     `owner: brice:brice` - the failure happens later, at runtime, inside
//     util.chownbyname (grp.getgrnam).
//   - TestCloudInitUserData_HasCloudInitAcceptedShape therefore asserts the
//     literal string `owner: brice:brice` for THIS fixture's username only.
//     It is a regression pin on the emitted bytes, not a general invariant: an
//     `owner: alice:2001` would pass it. The general invariant is enforced at
//     the source (guestOwner always renders <name>:<name>).
//   - TestCloudInitBootCmd_GroupCreationSurvivesDNSBlockEarlyExit actually
//     EXECUTES the shellified bootcmd with a fake PATH and asserts groupadd
//     is reached even when the DNS block bails out (re-review C6/I2).
//   - TestCloudInitUserData_UserOwnedFilesAreDeferred asserts `defer: true` on
//     BOTH the desktop and the batch payload (re-review I3).

// desktopUserDataForSchema / batchUserDataForSchema build representative
// payloads: a user-owned /etc/vdi-env, a root-owned /etc/vdi/agent.env and a
// file-style user secret (the paths whose owner/permissions C3 broke).
func desktopUserDataForSchema(t *testing.T) string {
	t.Helper()
	userData, err := buildCloudInitUserData(
		"/home/brice", "10.0.0.10", "/users/brice", "brice", 1001, 1001,
		[]string{`AGENT_SECRET="s3cr3t"`, `VDI_SESSION_NAME="s1"`},
		[]string{`API_TOKEN="secret-token"`},
		[]cloudInitFile{{path: "/run/secrets/git-ssh-key", content: "ssh-rsa data"}},
		true,
	)
	if err != nil {
		t.Fatalf("buildCloudInitUserData: %v", err)
	}
	return userData
}

// kasmvncUserDataForSchema builds the KasmVNC-rollback desktop payload
// (createGuestAccount=false), which must create NO account and own nothing by
// <username> (re-review C7).
func kasmvncUserDataForSchema(t *testing.T) string {
	t.Helper()
	userData, err := buildCloudInitUserData(
		"/home/brice", "10.0.0.10", "/users/brice", "brice", 1000, 1000,
		[]string{`AGENT_SECRET="s3cr3t"`, `VDI_DESKTOP_STACK="kasmvnc"`},
		[]string{`API_TOKEN="secret-token"`},
		[]cloudInitFile{{path: "/run/secrets/git-ssh-key", content: "ssh-rsa data"}},
		false,
	)
	if err != nil {
		t.Fatalf("buildCloudInitUserData (kasmvnc): %v", err)
	}
	return userData
}

func batchUserDataForSchema(t *testing.T) string {
	t.Helper()
	userData, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		Username:      "brice",
		HomeMountPath: "/home/brice",
		NfsServerAddr: "10.0.0.10",
		NfsExportPath: "/users/brice",
		Command:       "id",
		UID:           1001,
		GID:           1001,
		LogPath:       DefaultBatchLogPath,
		AgentEnvLines: []string{`AGENT_SECRET="s3cr3t"`, `VDI_BATCH_MODE="true"`},
	})
	if err != nil {
		t.Fatalf("buildBatchCloudInitUserData: %v", err)
	}
	return userData
}

// assertCloudInitShape checks the invariants cloud-init's own modules enforce,
// independently of the binary being present.
func assertCloudInitShape(t *testing.T, name, userData string) {
	t.Helper()

	if !strings.HasPrefix(userData, "#cloud-config\n") {
		t.Fatalf("%s: userData must start with the #cloud-config header", name)
	}

	// (C1/C2) Parse the emitted YAML and assert on the structure cloud-init
	// actually reads, not on a substring of the raw payload:
	//   - no `groups` section at all: cloud-init's groups schema is
	//     additionalProperties:false and accepts only string|array members,
	//     so a {name, gid} entry raises "Bad group member type int" BEFORE
	//     anything is created. The group is created by bootcmd instead.
	//   - no `gid` key on any users[] entry: users_users_groups.user is
	//     additionalProperties:false without a gid property, and
	//     Distro.add_user has no gid option (it would be silently dropped
	//     anyway).
	// A raw `strings.Contains(userData, "gid: ")` was both too broad (it
	// matched file contents or write_files values anywhere in the payload)
	// and too narrow (it only looks at one formatting of the key).
	var parsed map[string]any
	if err := sigyaml.Unmarshal([]byte(userData), &parsed); err != nil {
		t.Fatalf("%s: userData is not valid YAML: %v\n%s", name, err, userData)
	}
	if _, ok := parsed["groups"]; ok {
		t.Errorf("%s: must not emit a cloud-init `groups` section (it cannot pin a gid):\n%s", name, userData)
	}
	if rawUsers, ok := parsed["users"]; ok {
		users, ok := rawUsers.([]any)
		if !ok {
			t.Fatalf("%s: users is not a list in the parsed YAML:\n%s", name, userData)
		}
		for i, raw := range users {
			u, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("%s: users[%d] is not a mapping:\n%s", name, i, userData)
			}
			if _, has := u["gid"]; has {
				t.Errorf("%s: users[%d] must not carry a `gid` key (cloud-init rejects it):\n%s", name, i, userData)
			}
		}
	}
	if !strings.Contains(userData, "primary_group: brice") {
		t.Errorf("%s: the account must be linked to its group by name via primary_group:\n%s", name, userData)
	}

	// (C1/C2) The group is created with its explicit gid at the init stage,
	// before the users_groups module (bootcmd runs first in
	// cloud_init_modules).
	if !strings.Contains(userData, "groupadd --gid 1001 brice") {
		t.Errorf("%s: bootcmd must create the primary group with its explicit gid:\n%s", name, userData)
	}

	// (C3) Owner group half must be a NAME: cc_write_files calls
	// util.chownbyname, which resolves the group with grp.getgrnam - a numeric
	// gid raises OSError and fails the whole module.
	//
	// This is a LITERAL pin on this fixture's username (`brice`), not a
	// general numeric-owner detector: `cloud-init schema` accepts a numeric
	// group half (see TestCloudInitUserData_IsSchemaValid), so this assertion
	// - and not the schema check - is what guards the regression, and only
	// for the username it names.
	if !strings.Contains(userData, "owner: brice:brice") {
		t.Errorf("%s: user-owned files must use owner <user>:<user> (names), got:\n%s", name, userData)
	}
	if strings.Contains(userData, "owner: brice:1001") {
		t.Errorf("%s: owner <user>:<numeric gid> fails cloud-init's chownbyname:\n%s", name, userData)
	}
}

// TestCloudInitUserData_HasCloudInitAcceptedShape pins the shape cloud-init
// accepts for both the desktop and the batch payload.
func TestCloudInitUserData_HasCloudInitAcceptedShape(t *testing.T) {
	assertCloudInitShape(t, "desktop", desktopUserDataForSchema(t))
	assertCloudInitShape(t, "batch", batchUserDataForSchema(t))
}

// TestCloudInitUserData_UserOwnedFilesAreDeferred covers re-review I3: every
// entry owned by the cloud-init-created account must carry `defer: true` on
// BOTH payloads, because write_files runs before users_groups - a non-deferred
// <username>-owned entry fails on chownbyname at the init stage.
//
// cloud-init honours `defer` in cc_write_files (non-deferred entries are
// filtered out and handed to write_files_deferred at the final stage), and the
// filter is per-entry - so each user-owned entry needs its own flag.
func TestCloudInitUserData_UserOwnedFilesAreDeferred(t *testing.T) {
	for name, userData := range map[string]string{
		"desktop": desktopUserDataForSchema(t),
		"batch":   batchUserDataForSchema(t),
	} {
		t.Run(name, func(t *testing.T) {
			var parsed struct {
				WriteFiles []CloudInitWriteFile `json:"write_files"`
			}
			if err := sigyaml.Unmarshal([]byte(userData), &parsed); err != nil {
				t.Fatalf("userData is not valid YAML: %v\n%s", err, userData)
			}
			seen := 0
			for _, f := range parsed.WriteFiles {
				if f.Owner != "brice:brice" {
					continue
				}
				seen++
				if !f.Defer {
					t.Errorf("%s: entry %s is owned by brice:brice but not deferred - write_files runs before users_groups and would fail on chownbyname", name, f.Path)
				}
			}
			if seen == 0 {
				t.Fatalf("%s: expected at least one brice:brice-owned write_files entry:\n%s", name, userData)
			}
		})
	}
}

// TestCloudInitUserData_KasmVNCCreatesNoGuestAccount covers re-review C7: on
// the KasmVNC rollback stack the cloud-init must create NO account and own
// NOTHING by <username>. kasmconfig creates and remaps kasm-user itself
// (groupadd -g 1000 / groupmod -g <IdP gid>), and a cloud-init account at
// uid/gid 1000 or at the IdP gid makes those commands fail - the rollback then
// never applies and no VNC console comes up.
//
// The user-owned files fall back to root:root without defer: a deferred entry
// owned by a non-existent account would fail the whole write_files module at
// the final stage.
func TestCloudInitUserData_KasmVNCCreatesNoGuestAccount(t *testing.T) {
	userData := kasmvncUserDataForSchema(t)

	if strings.Contains(userData, "groupadd --gid") {
		t.Errorf("kasmvnc: cloud-init must not create a guest group (kasmconfig owns kasm-user):\n%s", userData)
	}
	if strings.Contains(userData, "\nusers:") {
		t.Errorf("kasmvnc: cloud-init must not emit a users section:\n%s", userData)
	}
	if strings.Contains(userData, "brice:brice") {
		t.Errorf("kasmvnc: no write_files entry may be owned by the absent <username> account:\n%s", userData)
	}
	// The rest of the bootstrap must stay identical, otherwise the rollback
	// session loses its NFS home, its agent and its secrets.
	for _, want := range []string{
		"path: /etc/vdi/agent.env",
		"owner: root:root",
		"path: /etc/vdi-env",
		"path: " + agentUnitPath,
		"nfs4",
	} {
		if !strings.Contains(userData, want) {
			t.Errorf("kasmvnc: expected the bootstrap to keep %q, got:\n%s", want, userData)
		}
	}
	// The DNS fix stays in bootcmd (it must run before cloud-init's mounts).
	if !strings.Contains(userData, "Domains=~cluster.local") {
		t.Errorf("kasmvnc: the cluster.local DNS fix must stay in bootcmd:\n%s", userData)
	}
}

// TestCloudInitUserData_IsSchemaValid runs the real `cloud-init schema`
// validator against the emitted userData. Skipped (not failed) when the
// binary is absent so the suite still runs in a minimal CI image.
//
// Scope: this validates the payload against cloud-init's JSON schema, which
// is what rejects the unknown `gid` keys (C1/C2). It does NOT validate the
// semantics of `owner` - a numeric group half passes the schema and only
// fails at runtime in chownbyname (see the file header).
func TestCloudInitUserData_IsSchemaValid(t *testing.T) {
	cloudInit, err := exec.LookPath("cloud-init")
	if err != nil {
		t.Skip("cloud-init binary not available, skipping schema validation")
	}

	for name, userData := range map[string]string{
		"desktop": desktopUserDataForSchema(t),
		"batch":   batchUserDataForSchema(t),
		"kasmvnc": kasmvncUserDataForSchema(t),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name+"-userdata.yaml")
			if err := os.WriteFile(path, []byte(userData), 0o600); err != nil {
				t.Fatalf("write userData: %v", err)
			}
			//nolint:gosec // G204: cloudInit comes from exec.LookPath, path is a test temp file
			out, err := exec.Command(cloudInit, "schema", "--config-file", path).CombinedOutput()
			if err != nil {
				t.Fatalf("cloud-init rejected the %s userData: %v\n%s\n---\n%s", name, err, out, userData)
			}
			if strings.Contains(string(out), "Invalid schema") || strings.Contains(string(out), "Cloud config schema errors") {
				t.Fatalf("cloud-init reported schema errors for %s userData:\n%s\n---\n%s", name, out, userData)
			}
		})
	}
}
