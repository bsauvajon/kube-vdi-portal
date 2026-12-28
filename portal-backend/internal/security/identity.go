package security

import (
	"fmt"
	"strings"
)

// reservedGuestUsernames are the account names a guest cloud-init must never
// be allowed to create: Debian/Ubuntu system accounts that already exist in
// the base image, plus the VDI technical accounts (kasm-user for the KasmVNC
// rollback path, vdi-selkies for the Selkies streaming server). Prefixed names
// (_foo, systemd-*) are rejected separately by IsReservedGuestUsername, so the
// list carries the explicit special cases (www-data, debian, kasm-user, …)
// that the prefix rules don't cover.
var reservedGuestUsernames = map[string]struct{}{
	"root":             {},
	"daemon":           {},
	"bin":              {},
	"sys":              {},
	"sync":             {},
	"games":            {},
	"man":              {},
	"lp":               {},
	"mail":             {},
	"news":             {},
	"uucp":             {},
	"proxy":            {},
	"www-data":         {},
	"backup":           {},
	"list":             {},
	"irc":              {},
	"_apt":             {},
	"nobody":           {},
	"messagebus":       {},
	"sshd":             {},
	"systemd-network":  {},
	"systemd-timesync": {},
	"systemd-resolve":  {},
	"systemd-coredump": {},
	"tss":              {},
	"uuidd":            {},
	"tcpdump":          {},
	"pollinate":        {},
	"ntp":              {},
	"debian":           {},
	"kasm-user":        {},
	"vdi-selkies":      {},
}

// IsReservedGuestUsername reports whether username must never be used as a
// guest account name. Exact matches against the reserved list are rejected
// first; any name beginning with "_" or "systemd-" is then rejected by prefix,
// so a future system account the list missed still cannot be shadowed.
func IsReservedGuestUsername(username string) bool {
	if _, ok := reservedGuestUsernames[username]; ok {
		return true
	}
	return strings.HasPrefix(username, "_") || strings.HasPrefix(username, "systemd-")
}

// guestUIDMin/guestUIDMax bound the POSIX identity a guest account may carry.
// 1000 is the local-mode fallback (no Keycloak uid_number/gid_number claims);
// 1500 (vdi-selkies) and 1600 (debian) are reserved technical/system
// identities and are rejected separately.
const (
	guestUIDMin = 1000
	guestUIDMax = 59999
)

// ValidateGuestIdentity verifies that username/uid/gid form an acceptable
// guest account: a POSIX-safe name (strict ^[a-z][a-z0-9_-]{0,31}$) that is
// not reserved, and numeric ids in [1000, 59999] excluding the reserved
// 1500/1600. It is applied fail-closed at the API (session + batch creation)
// and re-checked in the controllers as defense in depth.
func ValidateGuestIdentity(username string, uid, gid int64) error {
	if u, ok := SanitizeUsername(username); !ok || u != username {
		return fmt.Errorf("nom d'utilisateur invalide %q (minuscules, chiffres, tiret ou underscore, max 32 caractères)", username)
	}
	if IsReservedGuestUsername(username) {
		return fmt.Errorf("nom d'utilisateur réservé %q", username)
	}
	if uid < guestUIDMin || uid > guestUIDMax {
		return fmt.Errorf("uid %d hors plage autorisée [%d, %d]", uid, guestUIDMin, guestUIDMax)
	}
	if gid < guestUIDMin || gid > guestUIDMax {
		return fmt.Errorf("gid %d hors plage autorisée [%d, %d]", gid, guestUIDMin, guestUIDMax)
	}
	if uid == 1500 || uid == 1600 || gid == 1500 || gid == 1600 {
		return fmt.Errorf("uid/gid réservé (1500 = vdi-selkies, 1600 = debian)")
	}
	return nil
}
