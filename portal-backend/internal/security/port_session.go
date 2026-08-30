package security

import (
	"crypto/md5"
	"encoding/hex"
	"time"
)

// PortGrant is the authorization carried by a port-proxy token or cookie:
// which user, which VdiSession, which VM port.
type PortGrant struct {
	UserID    string
	SessionID string
	Port      int
	ExpiresAt time.Time
	lastSeen  time.Time     // sliding idle window (port sessions only)
	idleTTL   time.Duration // idle window duration (port sessions only)
}

// UserHostSlug returns the DNS-safe, non-reversible per-user label used in
// the port-proxy hostname (<port>-<slug>.<domain>). Same digest as
// HashUserNamespace for every real user ID, without the "vdi-" prefix, so a
// slug maps to exactly one namespace and cannot be forged into another
// user's. One deliberate exception, mirrored by
// TestUserHostSlug_MatchesHashUserNamespace: the empty ID short-circuits to
// HashUserNamespace("") == "vdi-empty" while UserHostSlug("") is md5("")
// - i.e. NOT the same value. The empty ID is unreachable through the API
// (isValidUserID rejects it; port tokens are only minted for validated
// users), but do not rely on the digest equality for "".
//
// md5 here is a namespace/hostname identifier, not a cryptographic control -
// the actual security boundary is the authenticated cookie/OIDC session, not
// the slug's unguessability. Do not "upgrade" this to SHA-256: it would
// silently rename every existing user namespace.
func UserHostSlug(userId string) string {
	h := md5.New()
	h.Write([]byte(userId))
	return hex.EncodeToString(h.Sum(nil))
}

// NamespaceForHostSlug returns the user namespace a slug belongs to. Used
// ONLY to cross-check the authenticated user's own namespace against the
// requested host - never to resolve an unauthenticated request, since the
// slug is not reversible to a user ID.
func NamespaceForHostSlug(slug string) string {
	return "vdi-" + slug
}

// maxPortTokens bounds the token map: an attacker hammering the
// (authenticated, but not rate-limited) minting endpoint must not be able to
// grow this process-local map without limit. Registration fails-closed
// (false) at the cap rather than evicting live grants; the lazy GC in
// ValidateAndConsumePortToken frees expired entries continuously, so in
// normal operation the cap is never hit.
const maxPortTokens = 8192

// RegisterPortToken registers a temporary, single-use token exchanged for a
// port-proxy session cookie (D2): which user, which VdiSession, which port,
// valid for d (typically 60s, mirroring the VNC visual token). Returns false
// (nothing registered) when the bounded token map is full - callers must
// treat that as a temporary capacity error.
func (v *JWTVerifier) RegisterPortToken(token, userID, sessionID string, port int, d time.Duration) bool {
	v.portTokensMu.Lock()
	defer v.portTokensMu.Unlock()

	now := time.Now()
	for k, g := range v.portTokens {
		if now.After(g.ExpiresAt) {
			delete(v.portTokens, k)
		}
	}
	if len(v.portTokens) >= maxPortTokens {
		return false
	}

	v.portTokens[token] = PortGrant{
		UserID:    userID,
		SessionID: sessionID,
		Port:      port,
		ExpiresAt: now.Add(d),
	}
	return true
}

// ValidateAndConsumePortToken checks the token is valid and not expired,
// then deletes it (single-use, even on a valid replay).
func (v *JWTVerifier) ValidateAndConsumePortToken(token string) (PortGrant, bool) {
	v.portTokensMu.Lock()
	defer v.portTokensMu.Unlock()

	grant, exists := v.portTokens[token]
	if !exists {
		return PortGrant{}, false
	}
	delete(v.portTokens, token)

	if time.Now().After(grant.ExpiresAt) {
		return PortGrant{}, false
	}
	return grant, true
}

// maxPortSessions bounds the cookie-backed session map: each /__vdi/auth
// exchange leaves a grant alive for up to the session TTL (8h), and nothing
// upstream rate-limits the exchange, so an unbounded map would be a memory
// exhaustion vector. fail-closed at the cap, like maxPortTokens.
const maxPortSessions = 8192

// RegisterPortSession registers a multi-use, cookie-backed application-port
// session. Unlike the VNC active session (which is consumed on first
// WebSocket upgrade), a web app can open many WebSockets and sub-requests
// against the same cookie, so this session survives many validations.
// Returns false (nothing registered) when the bounded session map is full.
func (v *JWTVerifier) RegisterPortSession(cookie string, g PortGrant, maxTTL, idleTTL time.Duration) bool {
	v.portSessionsMu.Lock()
	defer v.portSessionsMu.Unlock()

	now := time.Now()
	for k, s := range v.portSessions {
		if now.After(s.ExpiresAt) || (s.idleTTL > 0 && now.Sub(s.lastSeen) > s.idleTTL) {
			delete(v.portSessions, k)
		}
	}
	if len(v.portSessions) >= maxPortSessions {
		return false
	}

	g.ExpiresAt = now.Add(maxTTL)
	g.lastSeen = now
	g.idleTTL = idleTTL
	v.portSessions[cookie] = g
	return true
}

// ValidatePortSession does NOT consume: an app opens many WebSockets and many
// sub-requests against the same cookie. It enforces both the hard expiry
// (maxTTL from RegisterPortSession) and the idle expiry, and refreshes
// lastSeen on success (TTL glissant / sliding idle window).
func (v *JWTVerifier) ValidatePortSession(cookie string) (PortGrant, bool) {
	v.portSessionsMu.Lock()
	defer v.portSessionsMu.Unlock()

	grant, exists := v.portSessions[cookie]
	if !exists {
		return PortGrant{}, false
	}

	now := time.Now()
	if now.After(grant.ExpiresAt) {
		delete(v.portSessions, cookie)
		return PortGrant{}, false
	}

	if grant.idleTTL > 0 && now.Sub(grant.lastSeen) > grant.idleTTL {
		delete(v.portSessions, cookie)
		return PortGrant{}, false
	}

	grant.lastSeen = now
	v.portSessions[cookie] = grant
	return grant, true
}

// RevokePortSession deletes a port-proxy session cookie immediately (used by
// /__vdi/logout).
func (v *JWTVerifier) RevokePortSession(cookie string) {
	v.portSessionsMu.Lock()
	defer v.portSessionsMu.Unlock()
	delete(v.portSessions, cookie)
}
