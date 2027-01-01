package activity

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseXprintidle(t *testing.T) {
	tests := []struct {
		name    string
		out     string
		want    time.Duration
		wantErr bool
	}{
		{"plain", "12345\n", 12345 * time.Millisecond, false},
		{"padded", "  500  ", 500 * time.Millisecond, false},
		{"zero", "0", 0, false},
		{"garbage", "abc", 0, true},
		{"empty", "", 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseXprintidle(tc.out)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.out)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("parseXprintidle(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

func TestParseGPUUtil(t *testing.T) {
	tests := []struct {
		name      string
		out       string
		threshold float64
		want      bool
	}{
		{"all idle", "0\n5\n", 10, false},
		{"one busy", "0\n50\n", 10, true},
		{"exactly threshold", "10\n", 10, true},
		{"skips garbage line", "N/A\n15\n", 10, true},
		{"empty", "", 10, false},
		{"whitespace", "  \n  ", 10, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseGPUUtil(tc.out, tc.threshold); got != tc.want {
				t.Errorf("parseGPUUtil(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

func TestParseCPUStat(t *testing.T) {
	// cpu user nice system idle iowait irq softirq ...
	out := "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0\n"
	idle, total, err := parseCPUStat(out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// idle = idle(700) + iowait(100) = 800; total = sum = 1000.
	if idle != 800 {
		t.Errorf("idle = %d, want 800", idle)
	}
	if total != 1000 {
		t.Errorf("total = %d, want 1000", total)
	}

	if _, _, err := parseCPUStat("garbage\n"); err == nil {
		t.Error("expected error when no cpu line present")
	}
	if _, _, err := parseCPUStat("cpu 1 2 notanumber\n"); err == nil {
		t.Error("expected error on non-numeric field")
	}
}

func TestCPUBusyFrom(t *testing.T) {
	tests := []struct {
		name                         string
		idle1, total1, idle2, total2 uint64
		want                         float64
	}{
		// 1000 total delta, 200 idle delta => 80% busy.
		{"busy", 0, 0, 200, 1000, 80},
		// 1000 total delta, 1000 idle delta => 0% busy.
		{"idle", 0, 0, 1000, 1000, 0},
		// non-positive delta guards to 0.
		{"no delta", 500, 1000, 500, 1000, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := cpuBusyFrom(tc.idle1, tc.total1, tc.idle2, tc.total2); got != tc.want {
				t.Errorf("cpuBusyFrom = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyTmuxPanes(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{"job running", "bash\nvim\n", true},
		{"only shells", "bash\nzsh\n", false},
		{"login shell", "-bash\n", false},
		{"empty", "", false},
		{"blank lines", "\n\n", false},
		{"python job", "python3\n", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyTmuxPanes(tc.out); got != tc.want {
				t.Errorf("classifyTmuxPanes(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

func TestIsShell(t *testing.T) {
	for _, cmd := range []string{"bash", "zsh", "sh", "-bash", "fish", "tmux"} {
		if !isShell(cmd) {
			t.Errorf("isShell(%q) = false, want true", cmd)
		}
	}
	for _, cmd := range []string{"vim", "python3", "node", "make", "ssh"} {
		if isShell(cmd) {
			t.Errorf("isShell(%q) = true, want false", cmd)
		}
	}
}

func TestParseScreenList(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{"detached session", "There is a screen on:\n\t12345.pts-0.host\t(Detached)\n1 Socket in /run/screen.\n", true},
		{"attached session", "\t999.tty1.host\t(Attached)\n", true},
		{"none", "No Sockets found in /run/screen.\n", false},
		{"empty", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseScreenList(tc.out); got != tc.want {
				t.Errorf("parseScreenList(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

// Chantier 1: the visual-idle detector's default XAUTHORITY points at the
// guest login's own home, not the retired kasm-user.
func TestXauthPath(t *testing.T) {
	if got := xauthPath("alice"); got != "/home/alice/.Xauthority" {
		t.Errorf("xauthPath(alice) = %q, want /home/alice/.Xauthority", got)
	}
}

// Chantier 1 re-review (C7): the terminal detectors take the account to sudo
// as, so on the KasmVNC rollback stack they can keep probing kasm-user (the
// account kasmvnc.service runs as) even though Username names a login that
// does not exist on the guest. The exec seam records the argv and returns
// canned output so no sudo/tmux/screen is spawned.
func TestDetectTerminalActive_RunsAsGivenAccount(t *testing.T) {
	orig := execCommandContext
	t.Cleanup(func() { execCommandContext = orig })

	var argvs [][]string
	execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		argvs = append(argvs, append([]string{name}, args...))
		// `true` stands in for sudo/tmux/screen: exit 0, empty stdout, so
		// both detectors report "no activity" and both argv are recorded.
		return exec.CommandContext(ctx, "true")
	}

	if _, err := detectTerminalActive(context.Background(), "alice"); err != nil {
		t.Fatalf("detectTerminalActive: %v", err)
	}

	if len(argvs) != 2 {
		t.Fatalf("expected one tmux and one screen invocation, got %v", argvs)
	}
	wantTmux := []string{"sudo", "-u", "alice", "tmux", "list-panes", "-a", "-F", "#{pane_current_command}"}
	if !reflect.DeepEqual(argvs[0], wantTmux) {
		t.Errorf("tmux argv = %v, want %v", argvs[0], wantTmux)
	}
	wantScreen := []string{"sudo", "-u", "alice", "screen", "-ls"}
	if !reflect.DeepEqual(argvs[1], wantScreen) {
		t.Errorf("screen argv = %v, want %v", argvs[1], wantScreen)
	}

	// Same call, KasmVNC-style: the home identity and the account the
	// desktop runs as differ.
	argvs = nil
	if _, err := detectTerminalActive(context.Background(), "kasm-user"); err != nil {
		t.Fatalf("detectTerminalActive: %v", err)
	}
	if len(argvs) != 2 || !reflect.DeepEqual(argvs[0], []string{"sudo", "-u", "kasm-user", "tmux", "list-panes", "-a", "-F", "#{pane_current_command}"}) {
		t.Errorf("tmux argv = %v, want sudo -u kasm-user tmux list-panes -a -F #{pane_current_command}", argvs)
	}
}

// Chantier 1 re-review (C7): Run() must wire SudoAccount - not Username -
// into the default terminal detector, falling back to Username and then to
// kasm-user. The exec seam records the argv so nothing real is spawned, and
// the compute leg cancels the context after one iteration so Run returns.
func TestRun_DefaultTerminalDetectorUsesSudoAccount(t *testing.T) {
	cases := map[string]struct {
		username    string
		sudoAccount string
		want        string
	}{
		"selkies: both the same":                   {username: "thomas", sudoAccount: "thomas", want: "thomas"},
		"kasmvnc: split identities":                {username: "thomas", sudoAccount: "kasm-user", want: "kasm-user"},
		"empty sudoAccount falls back to username": {username: "thomas", want: "thomas"},
		"both empty fall back to kasm-user":        {want: "kasm-user"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			orig := execCommandContext
			t.Cleanup(func() { execCommandContext = orig })

			var argvs [][]string
			execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				argvs = append(argvs, append([]string{name}, args...))
				return exec.CommandContext(ctx, "true")
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			Run(ctx, Config{
				APIBase:     "http://127.0.0.1:1",
				UserID:      "brice",
				Name:        "session-test",
				Username:    tc.username,
				SudoAccount: tc.sudoAccount,
				// TerminalActive left nil: the default must be built from
				// SudoAccount. The visual leg is unavailable and the compute
				// leg cancels the loop after the first pass, so only the
				// terminal detector's argv is observed and no heartbeat is
				// ever posted.
				VisualIdle: func(context.Context) (time.Duration, error) {
					return 0, errors.New("no X server")
				},
				Compute: func(context.Context) (bool, bool, error) {
					cancel()
					return false, false, nil
				},
				Client:   &http.Client{Timeout: time.Millisecond},
				interval: time.Millisecond,
			})

			if len(argvs) == 0 {
				t.Fatalf("the default terminal detector never ran")
			}
			want := "sudo -u " + tc.want + " tmux"
			if got := strings.Join(argvs[0], " "); !strings.HasPrefix(got, want) {
				t.Errorf("first detector argv = %q, want it to start with %q", got, want)
			}
		})
	}
}
