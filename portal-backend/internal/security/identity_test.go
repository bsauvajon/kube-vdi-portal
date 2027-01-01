package security

import "testing"

func TestValidateGuestIdentity_AcceptsValid(t *testing.T) {
	for _, username := range []string{"brice", "alice", "thomas", "dev-01", "user_name", "user"} {
		if err := ValidateGuestIdentity(username, 1001, 1001); err != nil {
			t.Errorf("ValidateGuestIdentity(%q, 1001, 1001) = %v, want nil", username, err)
		}
	}
	// The local-mode fallback uid 1000 must stay accepted (no claims).
	if err := ValidateGuestIdentity("brice", 1000, 1000); err != nil {
		t.Errorf("fallback uid/gid 1000 must be accepted: %v", err)
	}
}

func TestValidateGuestIdentity_RejectsReservedNames(t *testing.T) {
	for _, username := range []string{
		"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
		"news", "uucp", "proxy", "www-data", "backup", "list", "irc", "_apt",
		"nobody", "messagebus", "sshd", "systemd-network", "systemd-timesync",
		"systemd-resolve", "systemd-coredump", "tss", "uuidd", "tcpdump",
		"pollinate", "ntp", "debian", "kasm-user", "vdi-selkies",
		// prefix rules
		"_custom", "systemd-foo",
	} {
		if err := ValidateGuestIdentity(username, 1001, 1001); err == nil {
			t.Errorf("ValidateGuestIdentity(%q) = nil, want reserved-name error", username)
		}
	}
}

func TestValidateGuestIdentity_RejectsReservedUIDs(t *testing.T) {
	for _, uid := range []int64{1500, 1600} {
		if err := ValidateGuestIdentity("brice", uid, 1001); err == nil {
			t.Errorf("ValidateGuestIdentity uid=%d = nil, want reserved-uid error", uid)
		}
		if err := ValidateGuestIdentity("brice", 1001, uid); err == nil {
			t.Errorf("ValidateGuestIdentity gid=%d = nil, want reserved-gid error", uid)
		}
	}
}

func TestValidateGuestIdentity_RejectsOutOfRangeIDs(t *testing.T) {
	for _, uid := range []int64{0, 999, 60000, -1} {
		if err := ValidateGuestIdentity("brice", uid, 1001); err == nil {
			t.Errorf("ValidateGuestIdentity uid=%d = nil, want out-of-range error", uid)
		}
	}
	for _, gid := range []int64{999, 60000} {
		if err := ValidateGuestIdentity("brice", 1001, gid); err == nil {
			t.Errorf("ValidateGuestIdentity gid=%d = nil, want out-of-range error", gid)
		}
	}
}

func TestValidateGuestIdentity_RejectsMalformedName(t *testing.T) {
	for _, username := range []string{"", "Alice", "a b", "a/b", "..", "-foo", "0foo", "é"} {
		if err := ValidateGuestIdentity(username, 1001, 1001); err == nil {
			t.Errorf("ValidateGuestIdentity(%q) = nil, want malformed-name error", username)
		}
	}
}

func TestIsReservedGuestUsername_Prefixes(t *testing.T) {
	if !IsReservedGuestUsername("_anything") {
		t.Error("expected names starting with _ to be reserved")
	}
	if !IsReservedGuestUsername("systemd-anything") {
		t.Error("expected names starting with systemd- to be reserved")
	}
	if IsReservedGuestUsername("brice") {
		t.Error("expected a normal name to not be reserved")
	}
}
