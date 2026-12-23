package posixuser

import "testing"

// Already-matching identity: RemapUser must not pkill the desktop or call
// groupmod/usermod. A config-only heartbeat Apply (clipboard GPO, resolution)
// must leave the running Xfce session untouched.
func TestRemapUser_NoOpWhenIdentityMatches(t *testing.T) {
	orig := userIdentity
	t.Cleanup(func() { userIdentity = orig })
	userIdentity = func() (int64, int64, string, bool) { return 1001, 1001, "/home/dev", true }

	var calls []string
	err := RemapUser(func(name string, args ...string) error {
		calls = append(calls, name+" "+joinArgs(args))
		return nil
	}, 1001, 1001, "/home/dev")
	if err != nil {
		t.Fatalf("RemapUser: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected no commands when identity matches, got %v", calls)
	}
}

func TestRemapUser_RemapsWhenIdentityDiffers(t *testing.T) {
	orig := userIdentity
	t.Cleanup(func() { userIdentity = orig })
	userIdentity = func() (int64, int64, string, bool) { return 1000, 1000, "/home/kasm-user", true }

	var calls []string
	err := RemapUser(func(name string, args ...string) error {
		calls = append(calls, name+" "+joinArgs(args))
		return nil
	}, 1001, 1001, "/home/dev")
	if err != nil {
		t.Fatalf("RemapUser: %v", err)
	}
	if len(calls) != 3 || calls[0] != "pkill -u kasm-user" {
		t.Fatalf("expected pkill/groupmod/usermod, got %v", calls)
	}
}

func joinArgs(args []string) string {
	out := ""
	for i, a := range args {
		if i > 0 {
			out += " "
		}
		out += a
	}
	return out
}
