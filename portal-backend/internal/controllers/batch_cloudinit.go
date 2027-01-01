package controllers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sigyaml "sigs.k8s.io/yaml"
)

const (
	batchEntrypointPath = "/opt/vdi/batch-entrypoint.sh"
	batchCommandPath    = "/opt/vdi/batch-command.sh"
	batchUnitPath       = "/etc/systemd/system/kube-vdi-batch.service"

	// DefaultBatchLogPath must match cmd/kube-vdi-agent/main.go's own
	// defaultBatchLogPath constant: the agent's logstream leg tails this
	// exact file.
	DefaultBatchLogPath = "/var/log/vdi-batch/output.log"

	// batchExitCodeFile is written into the job's working directory on the
	// NFS home, which the backend also mounts (NFS_MOUNT_PATH) - the only
	// channel carrying the guest process's exit status back to the
	// controller (D6).
	batchExitCodeFile = ".kube-vdi-exit-code"
)

// batchCloudInitOptions carries everything the headless guest needs. It is
// deliberately separate from the desktop path's buildCloudInitUserData
// arguments: same bootstrap primitives (NFS mount, account creation,
// /etc/vdi/agent.env + /etc/vdi-env, agent unit), different entrypoint -
// AD-3's "distinction portée par le userData".
type batchCloudInitOptions struct {
	JobName       string
	Username      string // guest account name (same identity as the desktop session)
	HomeMountPath string // /home/<username>
	NfsServerAddr string
	NfsExportPath string // /users/<username>
	Command       string // verbatim user command - never shell-interpolated (D5)
	UID, GID      int64
	LogPath       string // logstream's tail target
	// AgentEnvLines are the /etc/vdi/agent.env (0600 root:root) bootstrap
	// lines: AGENT_SECRET, VDI_BATCH_MODE, VDI_BATCH_LOG_PATH, … (chantier 1).
	AgentEnvLines []string
}

// buildBatchCloudInitUserData builds the #cloud-config userData delivered to
// a headless batch VMI. It shares its bootstrap primitives (NFS home mount,
// guest account creation, /etc/vdi/agent.env + /etc/vdi-env, kube-vdi-agent
// unit) with buildCloudInitUserData, but never starts KasmVNC and runs the
// user's command through a dedicated oneshot systemd unit instead of a login
// session.
func buildBatchCloudInitUserData(opts batchCloudInitOptions) (string, error) {
	// Sanitize variables to prevent shell injection (Finding 2, same
	// guard as the desktop path).
	safeHome := sanitizeShellArg(opts.HomeMountPath)
	if strings.TrimSpace(opts.NfsServerAddr) == "" {
		return "", fmt.Errorf("nfsServerAddr is required for guest NFS home mount")
	}
	nfsSource := fmt.Sprintf("%s:%s", sanitizeShellArg(opts.NfsServerAddr), sanitizeShellArg(opts.NfsExportPath))
	safeJob := sanitizeShellArg(opts.JobName)
	jobDir := fmt.Sprintf("%s/jobs/%s", safeHome, safeJob)

	agentEnvContent := func() string {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("HOME_MOUNT_PATH=%q\n", safeHome))
		for _, line := range opts.AgentEnvLines {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
		return sb.String()
	}()

	// /etc/vdi-env is user-owned and carries only the user's own variables
	// (chantier 1): HOME_MOUNT_PATH + VDI_USERNAME. No AGENT_SECRET leaks here.
	// cloud-init resolves both halves of the owner BY NAME (review C3).
	userOwner := guestOwner(opts.Username)
	userEnvContent := func() string {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("HOME_MOUNT_PATH=%q\n", safeHome))
		sb.WriteString(fmt.Sprintf("VDI_USERNAME=%q\n", opts.Username))
		return sb.String()
	}()

	// Chantier 1 re-review (C6): cc_bootcmd shellifies the WHOLE list into a
	// single /bin/sh script, so the group creation MUST come first - the DNS
	// block behind it exits early (`|| exit 0`) whenever resolvectl is absent
	// or no resolver is found, and a groupadd placed after it is then never
	// reached. The DNS block is also wrapped in a subshell so its exits can
	// never terminate the rest of the bootcmd script either.
	//
	// The batch VMI creates its account unconditionally, even when the backend
	// runs with VDI_DESKTOP_STACK=kasmvnc (chantier 1 re-review C7): no stack
	// is projected to a headless guest (batchEnvLines carries no
	// VDI_DESKTOP_STACK), and cmd/kube-vdi-agent wires NO kasmconfig leg in
	// batch mode - so nothing ever creates or remaps kasm-user there and the
	// uid/gid 1000 collision the desktop path must avoid cannot happen. The
	// job's `runuser -u <username>` requires the account to exist.
	config := CloudInitConfig{
		BootCmd: []string{guestGroupBootCmd(opts.Username, opts.GID), "(" + clusterLocalResolvedFix(clusterDNSAddr()) + "\n)"},
		Mounts: [][]string{
			// Same rationale as the desktop path (buildCloudInitUserData):
			// the guest mounts its home directly with its own kernel NFS
			// client, authenticating as its real uid/gid.
			{nfsSource, safeHome, "nfs4", "defaults,_netdev,nfsvers=4.2", "0", "0"},
		},
		// Chantier 1: the headless VMI creates the same <username> account
		// with the same uid/gid as the desktop session. The group is created
		// with its explicit gid by the bootcmd line above (cloud-init's
		// groups module cannot pin a gid) and linked by name here.
		Users: []CloudInitUser{{
			Name:         sanitizeShellArg(opts.Username),
			UID:          opts.UID,
			PrimaryGroup: sanitizeShellArg(opts.Username),
			HomeDir:      safeHome,
			Shell:        "/bin/bash",
			LockPasswd:   true,
			NoCreateHome: true,
		}},
		WriteFiles: []CloudInitWriteFile{
			{
				Path:        "/etc/vdi/agent.env",
				Owner:       "root:root",
				Permissions: "0600",
				Content:     agentEnvContent,
			},
			{
				Path:        "/etc/vdi-env",
				Owner:       userOwner,
				Permissions: "0600",
				Defer:       true,
				Content:     userEnvContent,
			},
			{
				// Chantier 1 re-review (I4): the consumer that makes the
				// env-style user secrets in /etc/vdi-env effective for the
				// account's login shells. Static and secret-free.
				Path:        userEnvProfilePath,
				Owner:       "root:root",
				Permissions: "0644",
				Content:     guestUserEnvScript(),
			},
			{
				// D5: the user command lands verbatim in its own file, never
				// spliced into a shell line. sigs.k8s.io/yaml's marshalling
				// is the only quoting boundary it crosses.
				Path:        batchCommandPath,
				Owner:       "root:root",
				Permissions: "0755",
				Content:     "#!/bin/bash\nset -o pipefail\n" + opts.Command + "\n",
			},
			{
				Path:        batchEntrypointPath,
				Owner:       "root:root",
				Permissions: "0755",
				Content:     batchEntrypoint(jobDir, opts.LogPath, batchExitCodeFile),
			},
			{
				Path:        batchUnitPath,
				Owner:       "root:root",
				Permissions: "0644",
				Content:     batchSystemdUnit(safeHome, opts.Username),
			},
			{
				// Story 9.1 AC1: the batch VMI also runs the heartbeat/
				// logstream agent - reused verbatim from the desktop path.
				Path:        agentUnitPath,
				Owner:       "root:root",
				Permissions: "0644",
				Content:     agentSystemdUnit(safeHome),
			},
		},
		RunCmd: []string{
			fmt.Sprintf("mkdir -p %s", filepath.Dir(opts.LogPath)),
			fmt.Sprintf("chown %d:%d %s", opts.UID, opts.GID, filepath.Dir(opts.LogPath)),
			"mkdir -p /opt/vdi",
			// Chantier 1 re-review (I4): cover non-login interactive bash.
			bashrcUserEnvHook(),
		},
	}

	if binaryURL := os.Getenv("AGENT_BINARY_URL"); binaryURL != "" {
		// Same one-time-fetch fallback as buildCloudInitUserData, until
		// Epic 3 bakes the agent binary into the VM disk image.
		curlFlags := "--retry 3 --retry-delay 2 --retry-connrefused -fsSL"
		if os.Getenv("AGENT_INSECURE_TLS") == "true" {
			curlFlags += " -k"
		}
		config.RunCmd = append(config.RunCmd, fmt.Sprintf(
			"if [ ! -x %s ]; then curl %s %s -o %s.tmp && chmod +x %s.tmp && mv %s.tmp %s; fi",
			agentBinaryPath, curlFlags, shellSingleQuote(binaryURL), agentBinaryPath, agentBinaryPath, agentBinaryPath, agentBinaryPath,
		))
	}

	config.RunCmd = append(config.RunCmd,
		"systemctl daemon-reload",
		"systemctl enable --now kube-vdi-agent",
		"systemctl enable --now kube-vdi-batch",
	)

	yamlBytes, err := sigyaml.Marshal(config)
	if err != nil {
		return "", fmt.Errorf("failed to marshal batch cloud-init config: %w", err)
	}

	return "#cloud-config\n" + string(yamlBytes), nil
}

// batchEntrypoint is the only place that references the job's working
// directory and log file. It redirects the verbatim user command's stdout/
// stderr to LOG, writes its exit status to the sentinel file (D6 - KubeVirt
// only reports whether the guest domain shut down cleanly, never the guest
// process's real exit code). Poweroff is handled by the systemd unit's
// ExecStartPost (running as root) - not from the unprivileged entrypoint
// (issue #16: poweroff under User=uid fails silently).
//
// EXITCODEFILE is purged before the command runs: JOBDIR lives on the user's
// NFS home, keyed by job name, and a job deleted then recreated under the
// same name would otherwise inherit the previous run's sentinel and have its
// outcome misread before the new command ever writes its own exit status.
func batchEntrypoint(jobDir, logPath, exitCodeFile string) string {
	return fmt.Sprintf(`#!/bin/sh
set -u
JOBDIR='%s'
LOG='%s'
EXITCODEFILE="$JOBDIR/%s"
mkdir -p "$JOBDIR" "$(dirname "$LOG")"
rm -f "$EXITCODEFILE"
: > "$LOG"
cd "$JOBDIR" || exit 1
%s >>"$LOG" 2>&1
rc=$?
printf '%%s' "$rc" > "$EXITCODEFILE"
echo "[kube-vdi] job terminé, code de sortie $rc" >> "$LOG"
sync
exit "$rc"
`, jobDir, logPath, exitCodeFile, batchCommandPath)
}

// batchSystemdUnit runs the entrypoint under the job's own account
// (chantier 1: runuser -u <username> instead of runuser -u #<uid>) once the
// NFS home is mounted and the agent's logstream listener is up. The service
// itself runs as root so ExecStartPost can poweroff the guest with
// privileges; the user command is executed via runuser (Option A - issue #16).
//
// No EnvironmentFile (chantier 1 review C4): `runuser -u` without --login does
// NOT clear the environment (runuser(1): it only sets HOME/SHELL/USER/LOGNAME
// on top of the inherited one), so an `EnvironmentFile=/etc/vdi/agent.env` on
// this unit would hand AGENT_SECRET to the unprivileged job, readable through
// /proc/self/environ. `runuser -l -u` is not an option either - util-linux
// rejects it ("options --{shell,fast,command,session-command,login} and --user
// are mutually exclusive"). The entrypoint needs none of those variables: its
// job dir, log path, sentinel and command path are all baked into the script.
//
// Dependency note: ExecStart shells out to runuser(1) from util-linux, which
// is a Debian/Ubuntu essential package — the packer base image must keep
// util-linux installed (packer/scripts/provision.sh pins it explicitly) or
// ExecStart will fail and the VMI will never power off.
func batchSystemdUnit(homeMountPath, username string) string {
	return fmt.Sprintf(`[Unit]
Description=kube-vdi headless batch job
After=network-online.target cloud-init.service kube-vdi-agent.service
Wants=network-online.target
RequiresMountsFor=%s

[Service]
Type=oneshot
ExecStart=/usr/sbin/runuser -u %s -- %s
ExecStartPost=/bin/systemctl poweroff
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
`, homeMountPath, username, batchEntrypointPath)
}
