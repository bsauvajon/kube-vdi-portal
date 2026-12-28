package controllers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Cloud-init schema guardrail (chantier 1 review C5).
//
// The chantier-1 suite used to assert the exact YAML the implementation
// emitted, so it stayed green while cloud-init rejected the payload outright
// (groups[].gid and users[].gid are not schema keys, and a numeric group half
// in `owner` fails util.chownbyname). These tests assert the SHAPE cloud-init
// accepts and, when the binary is available, run `cloud-init schema` on the
// real emitted userData so the contract cannot silently regress again.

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
	)
	if err != nil {
		t.Fatalf("buildCloudInitUserData: %v", err)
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

	// (C1) No `groups:` section: cloud-init's groups schema is
	// additionalProperties:false and accepts only string|array members, so a
	// {name, gid} entry raises "Bad group member type int" BEFORE anything is
	// created. The group is created by bootcmd instead.
	if strings.Contains(userData, "\ngroups:") {
		t.Errorf("%s: must not emit a cloud-init `groups` section (it cannot pin a gid):\n%s", name, userData)
	}

	// (C2) No `gid` key on the user entry: users_users_groups.user is
	// additionalProperties:false without a gid property, and Distro.add_user
	// has no gid option (it would be silently dropped anyway). The only
	// "--gid" in the payload is the bootcmd groupadd flag, which carries no
	// colon and therefore cannot match this key pattern.
	if strings.Contains(userData, "gid: ") {
		t.Errorf("%s: must not emit a `gid` key (cloud-init rejects it in groups/users):\n%s", name, userData)
	}
	if !strings.Contains(userData, "primary_group: brice") {
		t.Errorf("%s: the account must be linked to its group by name via primary_group:\n%s", name, userData)
	}

	// (C1/C2) The group is created with its explicit gid at the init stage,
	// before the users_groups module (bootcmd runs first in
	// cloud_init_modules).
	if !strings.Contains(userData, "getent group brice >/dev/null || groupadd --gid 1001 brice") {
		t.Errorf("%s: bootcmd must create the primary group with its explicit gid:\n%s", name, userData)
	}

	// (C3) Owner group half must be a NAME: cc_write_files calls
	// util.chownbyname, which resolves the group with grp.getgrnam - a numeric
	// gid raises OSError and fails the whole module.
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

// TestCloudInitUserData_IsSchemaValid runs the real `cloud-init schema`
// validator against the emitted userData. Skipped (not failed) when the
// binary is absent so the suite still runs in a minimal CI image.
func TestCloudInitUserData_IsSchemaValid(t *testing.T) {
	cloudInit, err := exec.LookPath("cloud-init")
	if err != nil {
		t.Skip("cloud-init binary not available, skipping schema validation")
	}

	for name, userData := range map[string]string{
		"desktop": desktopUserDataForSchema(t),
		"batch":   batchUserDataForSchema(t),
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
