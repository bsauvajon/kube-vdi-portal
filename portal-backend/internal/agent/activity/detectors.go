package activity

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// cpuSampleWindow is how long detectCompute samples /proc/stat to derive a busy
// percentage. Short enough not to stall the 30s tick.
const cpuSampleWindow = 200 * time.Millisecond

// xauthPath is the guest login's X cookie location (chantier 1): under the
// NFS-mounted home rather than the retired kasm-user local home.
func xauthPath(username string) string {
	return "/home/" + username + "/.Xauthority"
}

// execCommandContext is the seam over exec.CommandContext so tests can
// observe the argv (and the env detectVisualIdle sets on the returned Cmd)
// without spawning sudo/tmux/screen/xprintidle (chantier 1 review M3).
var execCommandContext = exec.CommandContext

// detectVisualIdle shells out to xprintidle (milliseconds of X11 idle time)
// against the desktop's DISPLAY. A missing binary or absent X server surfaces
// as an error, which evaluate() treats as "visual signal not active". The
// default XAUTHORITY points at the guest login's own home (chantier 1).
func detectVisualIdle(ctx context.Context, username string) (time.Duration, error) {
	display := os.Getenv("DISPLAY")
	if display == "" {
		display = ":1"
	}
	xauth := os.Getenv("XAUTHORITY")
	if xauth == "" {
		xauth = xauthPath(username)
	}
	cmd := execCommandContext(ctx, "xprintidle")
	cmd.Env = append(os.Environ(),
		"DISPLAY="+display,
		"XAUTHORITY="+xauth,
	)
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	return parseXprintidle(string(out))
}

// parseXprintidle turns xprintidle's stdout (an integer count of idle
// milliseconds) into a Duration.
func parseXprintidle(out string) (time.Duration, error) {
	ms, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse xprintidle output %q: %w", out, err)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// detectCompute reports whether CPU and/or GPU utilization is above threshold.
// A missing GPU (or nvidia-smi) is not an error (AC2); only a failed CPU read
// with no usable GPU signal is surfaced as an error.
func detectCompute(ctx context.Context) (activeCPU bool, activeGPU bool, err error) {
	activeGPU, gpuErr := gpuBusy(ctx)
	activeCPU, cpuErr := cpuBusy(ctx)
	if cpuErr != nil && gpuErr != nil {
		return false, false, cpuErr
	}
	return activeCPU, activeGPU, nil
}

// gpuBusy queries per-GPU utilization via nvidia-smi. Any GPU above threshold
// counts as active. Absence of nvidia-smi (no GPU) returns an error the caller
// folds into "GPU not active", never fatal.
func gpuBusy(ctx context.Context) (bool, error) {
	out, err := exec.CommandContext(ctx, "nvidia-smi", "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits").Output()
	if err != nil {
		return false, err
	}
	return parseGPUUtil(string(out), gpuActiveThreshold), nil
}

// parseGPUUtil returns true if any non-empty line parses to a utilization
// percentage at or above threshold. Unparseable lines are skipped.
func parseGPUUtil(out string, threshold float64) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		util, err := strconv.ParseFloat(line, 64)
		if err != nil {
			continue
		}
		if util >= threshold {
			return true
		}
	}
	return false
}

// cpuBusy samples /proc/stat twice over cpuSampleWindow and reports whether the
// aggregate busy percentage is at or above cpuActiveThreshold.
func cpuBusy(ctx context.Context) (bool, error) {
	idle1, total1, err := readCPUSample()
	if err != nil {
		return false, err
	}
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(cpuSampleWindow):
	}
	idle2, total2, err := readCPUSample()
	if err != nil {
		return false, err
	}
	return cpuBusyFrom(idle1, total1, idle2, total2) >= cpuActiveThreshold, nil
}

// cpuBusyFrom derives the busy percentage between two /proc/stat samples.
// Returns 0 when the total delta is non-positive or idle counter decreases (guards against underflow).
func cpuBusyFrom(idle1, total1, idle2, total2 uint64) float64 {
	if total2 <= total1 || idle2 < idle1 {
		return 0
	}
	totalDelta := float64(total2 - total1)
	idleDelta := float64(idle2 - idle1)
	return 100.0 * (1.0 - idleDelta/totalDelta)
}

// readCPUSample reads the aggregate "cpu" line from /proc/stat.
func readCPUSample() (idle uint64, total uint64, err error) {
	out, err := procStat()
	if err != nil {
		return 0, 0, err
	}
	return parseCPUStat(out)
}

// procStat is a seam over reading /proc/stat, kept separate so parseCPUStat can
// be unit-tested with fabricated content.
func procStat() (string, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// parseCPUStat parses the aggregate "cpu" line of /proc/stat, returning idle
// (idle + iowait) and total jiffies. Fields: user nice system idle iowait irq
// softirq steal guest guest_nice.
func parseCPUStat(out string) (idle uint64, total uint64, err error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		for i, f := range fields[1:] {
			v, perr := strconv.ParseUint(f, 10, 64)
			if perr != nil {
				return 0, 0, fmt.Errorf("parse /proc/stat field %q: %w", f, perr)
			}
			total += v
			// index 3 == idle, index 4 == iowait (relative to fields[1:]).
			if i == 3 || i == 4 {
				idle += v
			}
		}
		return idle, total, nil
	}
	return 0, 0, fmt.Errorf("no aggregate cpu line in /proc/stat")
}

// detectTerminalActive reports whether any tmux pane or screen session shows a
// running foreground process. Missing tools (no tmux/screen) yield "not
// active" with no error (AC2). The terminal tools are invoked as the guest
// login (chantier 1) rather than the retired kasm-user.
func detectTerminalActive(ctx context.Context, username string) (bool, error) {
	if tmuxHasForegroundJob(ctx, username) {
		return true, nil
	}
	if screenHasSession(ctx, username) {
		return true, nil
	}
	return false, nil
}

// tmuxHasForegroundJob lists every tmux pane's current command; any pane whose
// foreground process is not a plain shell counts as active work.
func tmuxHasForegroundJob(ctx context.Context, username string) bool {
	out, err := execCommandContext(ctx, "sudo", "-u", username, "tmux", "list-panes", "-a", "-F", "#{pane_current_command}").Output()
	if err != nil {
		return false
	}
	return classifyTmuxPanes(string(out))
}

// classifyTmuxPanes returns true if any listed pane command is not a plain
// shell, i.e. a foreground CLI job is running.
func classifyTmuxPanes(out string) bool {
	for _, cmd := range strings.Split(out, "\n") {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			continue
		}
		if !isShell(cmd) {
			return true
		}
	}
	return false
}

// isShell reports whether a tmux pane_current_command is just an interactive
// shell (not real foreground work).
func isShell(cmd string) bool {
	switch strings.TrimPrefix(cmd, "-") {
	case "bash", "zsh", "sh", "dash", "fish", "tmux", "ash", "csh", "tcsh", "ksh":
		return true
	default:
		return false
	}
}

// screenHasSession reports whether at least one screen session exists. screen
// gives no per-pane foreground command like tmux does, so its presence is
// treated coarsely as terminal activity (see Completion Notes for the
// granularity gap).
func screenHasSession(ctx context.Context, username string) bool {
	// `screen -ls` exits non-zero (1) when sessions exist and 0 when none do,
	// so rely on the parsed output, not the exit code.
	out, _ := execCommandContext(ctx, "sudo", "-u", username, "screen", "-ls").Output()
	return parseScreenList(string(out))
}

// parseScreenList returns true if `screen -ls` output reports one or more
// sessions.
func parseScreenList(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// Session lines look like "12345.pts-0.host (Detached)".
		if strings.Contains(line, "(Attached)") || strings.Contains(line, "(Detached)") {
			return true
		}
	}
	return false
}
