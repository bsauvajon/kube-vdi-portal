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
// HashUserNamespace, without the "vdi-" prefix, so a slug maps to exactly one
// namespace and cannot be forged into another user's: HashUserNamespace is
// rewritten in terms of this function precisely so the two never drift apart.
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

// RegisterPortToken registers a temporary, single-use token exchanged for a
// port-proxy session cookie (D2): which user, which VdiSession, which port,
// valid for d (typically 60s, mirroring the VNC visual token).
func (v *JWTVerifier) RegisterPortToken(token, userID, sessionID string, port int, d time.Duration) {
	v.portTokensMu.Lock()
	defer v.portTokensMu.Unlock()

	now := time.Now()
	for k, g := range v.portTokens {
		if now.After(g.ExpiresAt) {
			delete(v.portTokens, k)
		}
	}

	v.portTokens[token] = PortGrant{
		UserID:    userID,
		SessionID: sessionID,
		Port:      port,
		ExpiresAt: now.Add(d),
	}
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

// RegisterPortSession registers a multi-use, cookie-backed application-port
// session. Unlike the VNC active session (which is consumed on first
// WebSocket upgrade), a web app can open many WebSockets and sub-requests
// against the same cookie, so this session survives many validations.
func (v *JWTVerifier) RegisterPortSession(cookie string, g PortGrant, maxTTL, idleTTL time.Duration) {
	v.portSessionsMu.Lock()
	defer v.portSessionsMu.Unlock()

	now := time.Now()
	for k, s := range v.portSessions {
		if now.After(s.ExpiresAt) || (s.idleTTL > 0 && now.Sub(s.lastSeen) > s.idleTTL) {
			delete(v.portSessions, k)
		}
	}

	g.ExpiresAt = now.Add(maxTTL)
	g.lastSeen = now
	g.idleTTL = idleTTL
	v.portSessions[cookie] = g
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
