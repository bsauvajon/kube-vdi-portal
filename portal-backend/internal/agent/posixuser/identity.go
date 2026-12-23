package posixuser

import (
	"os/exec"
	"strconv"
	"strings"
)

// userIdentity returns the current uid, primary gid and home directory of
// kasm-user. Overridable in tests. ok=false when the account cannot be read
// (e.g. not created yet, or no local passwd entry in a unit test).
var userIdentity = func() (uid, gid int64, home string, ok bool) {
	uidOut, err := exec.Command("id", "-u", "kasm-user").Output()
	if err != nil {
		return 0, 0, "", false
	}
	gidOut, err := exec.Command("id", "-g", "kasm-user").Output()
	if err != nil {
		return 0, 0, "", false
	}
	homeOut, err := exec.Command("getent", "passwd", "kasm-user").Output()
	if err != nil {
		return 0, 0, "", false
	}
	fields := strings.Split(strings.TrimSpace(string(homeOut)), ":")
	if len(fields) < 7 {
		return 0, 0, "", false
	}
	u, err1 := strconv.ParseInt(strings.TrimSpace(string(uidOut)), 10, 64)
	g, err2 := strconv.ParseInt(strings.TrimSpace(string(gidOut)), 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, "", false
	}
	return u, g, fields[5], true
}

// ensureIdentityMatches reports whether kasm-user already has the requested
// uid/gid/home. When true, RemapUser is a no-op: no pkill, no groupmod, no
// usermod - a config-only change (e.g. clipboard GPO) must not kill the
// running Xfce desktop.
func ensureIdentityMatches(uid, gid int64, home string) bool {
	u, g, h, ok := userIdentity()
	return ok && u == uid && g == gid && h == home
}
