package controllers

import (
	"strings"
	"testing"
)

func TestBuildBatchCloudInitUserData_RequiresNfsServerAddr(t *testing.T) {
	_, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		Username:      "brice",
		HomeMountPath: "/home/brice",
		NfsExportPath: "/users/brice",
		Command:       "echo hi",
		UID:           1001,
		GID:           1001,
		LogPath:       DefaultBatchLogPath,
	})
	if err == nil {
		t.Fatal("expected an error when NfsServerAddr is empty, got nil")
	}
}

func TestBuildBatchCloudInitUserData_CommandIsVerbatim(t *testing.T) {
	command := "echo 'a'; rm -rf /"
	userData, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		Username:      "brice",
		HomeMountPath: "/home/brice",
		NfsServerAddr: "10.0.0.10",
		NfsExportPath: "/users/brice",
		Command:       command,
		UID:           1001,
		GID:           1001,
		LogPath:       DefaultBatchLogPath,
	})
	if err != nil {
		t.Fatalf("buildBatchCloudInitUserData failed: %v", err)
	}
	if !strings.Contains(userData, command) {
		t.Errorf("expected the command to appear verbatim in the rendered userData, got:\n%s", userData)
	}
	// D5: the command must land only inside batch-command.sh's write_files
	// content, never spliced into a shell -c invocation anywhere else.
	for _, unwanted := range []string{"sh -c", "bash -c"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("command must never be shell-interpolated via %q, got:\n%s", unwanted, userData)
		}
	}
}

// TestBatchEntrypoint_PurgesStaleExitCodeSentinelBeforeRunning pins the fix
// for a delete+recreate-under-the-same-name race: a job's JOBDIR lives on the
// user's NFS home keyed only by job name, so a stale .kube-vdi-exit-code left
// by a previous run under that same name must be removed before the new
// command runs - otherwise a guest killed before it could write its own
// sentinel would have the old run's exit code misread as its own.
func TestBatchEntrypoint_PurgesStaleExitCodeSentinelBeforeRunning(t *testing.T) {
	script := batchEntrypoint("/home/brice/jobs/train-job", DefaultBatchLogPath, batchExitCodeFile)

	purge := `rm -f "$EXITCODEFILE"`
	if !strings.Contains(script, purge) {
		t.Errorf("expected the entrypoint script to purge the stale exit-code sentinel (%q), got:\n%s", purge, script)
	}

	purgeIdx := strings.Index(script, purge)
	// batchCommandPath is invoked on its own line, distinct from any write_files
	// "path:" declaration since this test calls batchEntrypoint directly.
	runIdx := strings.Index(script, batchCommandPath+" >>")
	if purgeIdx == -1 || runIdx == -1 || purgeIdx > runIdx {
		t.Errorf("expected the sentinel purge to happen before the command runs, got:\n%s", script)
	}

	// The sentinel is written back to the same EXITCODEFILE path after the
	// command completes, so a stale value can never survive a run that never
	// gets far enough to write a fresh one.
	write := `> "$EXITCODEFILE"`
	if !strings.Contains(script, write) {
		t.Errorf("expected the entrypoint script to write its own exit code to EXITCODEFILE, got:\n%s", script)
	}
}

func TestBuildBatchCloudInitUserData_IsHeadless(t *testing.T) {
	agentEnvLines := []string{
		`AGENT_SECRET="s3cr3t"`,
		`VDI_BATCH_MODE="true"`,
		`VDI_BATCH_LOG_PATH="` + DefaultBatchLogPath + `"`,
	}
	userData, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		Username:      "brice",
		HomeMountPath: "/home/brice",
		NfsServerAddr: "10.0.0.10",
		NfsExportPath: "/users/brice",
		Command:       "python train.py",
		UID:           1001,
		GID:           1001,
		LogPath:       DefaultBatchLogPath,
		AgentEnvLines: agentEnvLines,
	})
	if err != nil {
		t.Fatalf("buildBatchCloudInitUserData failed: %v", err)
	}

	for _, want := range []string{
		`AGENT_SECRET="s3cr3t"`,
		`VDI_BATCH_MODE="true"`,
		"VDI_BATCH_LOG_PATH",
		"jobs/train-job",
		"nfs4",
		"runuser -u brice",
		"ExecStartPost=/bin/systemctl poweroff",
	} {
		if !strings.Contains(userData, want) {
			t.Errorf("expected rendered userData to contain %q, got:\n%s", want, userData)
		}
	}

	// User=/Group= must not be on the service itself - privileges are via runuser
	for _, unwanted := range []string{"\nUser=1001", "\nGroup=1001"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("did not expect service-level %q in headless userData (should use runuser), got:\n%s", unwanted, userData)
		}
	}

	for _, unwanted := range []string{"VDI_VNC_TOKEN", "XAUTHORITY"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("did not expect desktop-only marker %q in headless userData", unwanted)
		}
	}
}

func TestBuildBatchCloudInitUserData_CreatesGuestAccount(t *testing.T) {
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
	})
	if err != nil {
		t.Fatalf("buildBatchCloudInitUserData failed: %v", err)
	}

	// Chantier 1: the headless VMI creates the same <username> account with
	// the same uid/gid as the desktop session. The group is created with its
	// explicit gid in bootcmd and linked by name through primary_group -
	// the shape cloud-init actually accepts (review C1/C2/C3). The group
	// creation is the FIRST bootcmd entry: cc_bootcmd concatenates the whole
	// list into one /bin/sh script, so an `exit` in the DNS block behind it
	// would otherwise make it unreachable (re-review C6).
	for _, want := range []string{
		"getent group brice",
		"groupadd --gid 1001 brice",
		"name: brice",
		"primary_group: brice",
		"uid: 1001",
		"homedir: /home/brice",
		"shell: /bin/bash",
		"lock_passwd: true",
		"no_create_home: true",
		"path: /etc/vdi/agent.env",
		"owner: root:root",
		"path: /etc/vdi-env",
		"owner: brice:brice",
		"path: " + userEnvProfilePath,
	} {
		if !strings.Contains(userData, want) {
			t.Errorf("expected rendered userData to contain %q, got:\n%s", want, userData)
		}
	}

	// No `gid:` key anywhere: cloud-init's users/groups schema rejects it.
	if strings.Contains(userData, "gid: 1001") {
		t.Errorf("cloud-init rejects a gid key in users/groups, got:\n%s", userData)
	}
}

// TestBatchSystemdUnit_NoAgentSecretInJobEnvironment pins the C4 fix: the
// batch unit must NOT declare an EnvironmentFile. `runuser -u` without
// --login inherits the unit's whole environment (it only overrides
// HOME/SHELL/USER/LOGNAME), so an EnvironmentFile=/etc/vdi/agent.env would
// hand AGENT_SECRET to the unprivileged job via /proc/self/environ.
// `runuser -l -u` is not usable either: util-linux rejects --login together
// with --user.
func TestBatchSystemdUnit_NoAgentSecretInJobEnvironment(t *testing.T) {
	unit := batchSystemdUnit("/home/brice", "brice")

	if strings.Contains(unit, "EnvironmentFile") {
		t.Errorf("the batch unit must not read /etc/vdi/agent.env (AGENT_SECRET would reach the job), got:\n%s", unit)
	}
	if strings.Contains(unit, "AGENT_SECRET") {
		t.Errorf("the batch unit must not mention AGENT_SECRET, got:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStart=/usr/sbin/runuser -u brice -- "+batchEntrypointPath) {
		t.Errorf("expected ExecStart via runuser -u brice, got:\n%s", unit)
	}
}

func TestBatchSystemdUnit_PoweroffAsRoot(t *testing.T) {
	unit := batchSystemdUnit("/home/brice", "brice")

	if !strings.Contains(unit, "ExecStart=/usr/sbin/runuser -u brice -- "+batchEntrypointPath) {
		t.Errorf("expected ExecStart via runuser -u brice, got:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStartPost=/bin/systemctl poweroff") {
		t.Errorf("expected ExecStartPost poweroff (root), got:\n%s", unit)
	}
	if strings.Contains(unit, "\nUser=") {
		t.Errorf("did not expect User= directive in service (should be via runuser), got:\n%s", unit)
	}
	if strings.Contains(unit, "\nGroup=") {
		t.Errorf("did not expect Group= directive in service, got:\n%s", unit)
	}
	if !strings.Contains(unit, "RequiresMountsFor=/home/brice") {
		t.Errorf("expected RequiresMountsFor, got:\n%s", unit)
	}
}

func TestBatchEntrypoint_NoPoweroff(t *testing.T) {
	script := batchEntrypoint("/home/brice/jobs/train-job", DefaultBatchLogPath, batchExitCodeFile)
	if strings.Contains(script, "systemctl poweroff") {
		t.Errorf("expected entrypoint to NOT contain systemctl poweroff (handled by ExecStartPost), got:\n%s", script)
	}
	if !strings.Contains(script, `printf '%s' "$rc" > "$EXITCODEFILE"`) {
		t.Errorf("expected entrypoint to still write exit code sentinel, got:\n%s", script)
	}
}
