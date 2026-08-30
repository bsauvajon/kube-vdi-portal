package security

import (
	crypto_rand "crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Claims extends standard registered claims.
type Claims struct {
	jwt.RegisteredClaims
	// PosixUID/PosixGID carry the user's POSIX identity (e.g. from an LDAP/Dex
	// connector's uidNumber/gidNumber attributes) so ephemeral pods that touch
	// the shared home volume can impersonate the user via securityContext.
	PosixUID *int64 `json:"uid_number,omitempty"`
	PosixGID *int64 `json:"gid_number,omitempty"`
	// PreferredUsername/Name/Email are the OIDC standard "profile"/"email"
	// scope claims. Subject (sub) is an opaque, provider-specific identifier
	// (a UUID for Keycloak, a base64 protobuf blob for Dex's local connector,
	// etc.) - it must stay opaque for HashUserNamespace, so it is never
	// suitable as a human-readable, filesystem-safe name. These claims are
	// the source for that human-readable name instead; see Username().
	PreferredUsername *string `json:"preferred_username,omitempty"`
	Name              *string `json:"name,omitempty"`
	Email             *string `json:"email,omitempty"`
	// Picture is the OIDC standard "picture" claim (profile scope): a URL to
	// the user's avatar. It is display-only data served to the frontends so
	// the header can render the real avatar instead of initials; it is never
	// used for authorisation and never fetched server-side.
	Picture *string `json:"picture,omitempty"`
	// EmailVerified is the OIDC standard claim telling whether the IdP actually
	// owns the address or merely recorded what the user typed. The operator
	// email allowlist requires it: on an IdP that lets users edit their own
	// address, an unchecked match is a self-service privilege escalation.
	EmailVerified *bool `json:"email_verified,omitempty"`
	// Groups carries the IdP's group memberships (Keycloak's "groups" claim,
	// Dex's connector-provided groups). It is the production mechanism used by
	// OperatorAuthMiddleware to authorise the operator console; see
	// operator.go. Not every IdP configuration emits it (e.g. Dex's
	// staticPasswords connector, still used by the demo sandbox), which is why
	// email/subject allowlists also exist as a fallback.
	Groups GroupClaim `json:"groups,omitempty"`

	// Provenance records how these claims were obtained. It is set by
	// VerifyToken and never by JSON unmarshalling, so a token cannot forge it.
	Provenance ClaimsProvenance `json:"-"`
}

// ClaimsProvenance says how much trust the claims deserve.
type ClaimsProvenance int

const (
	// ProvenanceUnverified means the claims were read out of a token whose
	// signature was NOT checked (local mode's ParseUnverified fallback). They
	// are entirely attacker-controlled and must never grant privilege.
	ProvenanceUnverified ClaimsProvenance = iota
	// ProvenanceMockToken means the claims were synthesised by this server from
	// a "mock-token-<subject>" string in local mode. Only Subject is meaningful,
	// and it is the only local-mode identity the operator gate accepts.
	ProvenanceMockToken
	// ProvenanceVerified means the token's RS256 signature, issuer and audience
	// were all checked against the IdP's JWKS.
	ProvenanceVerified
)

// GroupClaim is a []string that tolerates the shapes real IdPs actually emit
// for "groups". Keycloak and Dex send an array of strings, but single-valued
// ADFS/Okta mappers send a bare string and some send an array of objects.
//
// It never returns an error: Claims is unmarshalled on the shared authentication
// path, so a surprising group shape must degrade to "no groups" rather than fail
// the whole token and 401 every route in the portal.
type GroupClaim []string

func (g *GroupClaim) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*g = list
		return nil
	}

	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*g = GroupClaim{single}
		return nil
	}

	log.Printf("Warning: ignoring unrecognised \"groups\" claim shape (%d bytes); treating the token as carrying no groups", len(data))
	*g = nil
	return nil
}

// IsEmailVerified reports whether the IdP asserted ownership of the address.
// A missing claim counts as unverified — fail-closed, since an IdP that cannot
// say the address is verified cannot back an email allowlist.
func (c *Claims) IsEmailVerified() bool {
	return c.EmailVerified != nil && *c.EmailVerified
}

// usernameRegexp enforces a strict POSIX-login/filesystem-safe shape: lowercase
// letter first, then up to 31 lowercase alphanumerics/underscore/hyphen.
var usernameRegexp = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// SanitizeUsername lowercases and validates raw against usernameRegexp,
// rejecting path separators, "..", spaces and control characters. It reports
// false when raw cannot be made into a safe username at all.
func SanitizeUsername(raw string) (string, bool) {
	candidate := strings.ToLower(strings.TrimSpace(raw))
	if !usernameRegexp.MatchString(candidate) {
		return "", false
	}
	return candidate, true
}

// truncateDisplayName caps raw at maxRunes, rune-safe so a multi-byte UTF-8
// character is never split. Used for display-only values that, unlike
// SanitizeUsername's output, are not restricted to a strict charset.
func truncateDisplayName(raw string, maxRunes int) string {
	runes := []rune(raw)
	if len(runes) <= maxRunes {
		return raw
	}
	return string(runes[:maxRunes])
}

// Username derives a human-readable, filesystem-safe name for the user,
// trying the standard OIDC claims in order of preference before falling back
// to a sanitized Subject. preferred_username is tried first because it is
// defined by the OIDC Core spec and emitted by every major IdP (Keycloak,
// Dex, Okta, Auth0, Azure AD) once the "profile" scope is requested, with no
// custom claim mapper required from the IdP administrator.
func (c *Claims) Username() string {
	if c.PreferredUsername != nil {
		if u, ok := SanitizeUsername(*c.PreferredUsername); ok {
			return u
		}
	}
	if c.Name != nil {
		if u, ok := SanitizeUsername(*c.Name); ok {
			return u
		}
	}
	if c.Email != nil {
		if local, _, found := strings.Cut(*c.Email, "@"); found {
			if u, ok := SanitizeUsername(local); ok {
				return u
			}
		}
	}
	if u, ok := SanitizeUsername(c.Subject); ok {
		return u
	}
	log.Printf("Warning: no usable username claim (preferred_username/name/email) and subject %q is not filesystem-safe; falling back to sanitized default", c.Subject)
	return "user"
}

// DisplayName returns the IdP-provided human-readable name (the OIDC "name"
// claim), trimmed. It is for display only — never for filesystem paths, for
// which Username() is the safe choice. Falls back to Username() when the IdP
// did not send a name claim.
func (c *Claims) DisplayName() string {
	if c.Name != nil {
		if n := strings.TrimSpace(*c.Name); n != "" {
			return n
		}
	}
	return c.Username()
}

// PosixIDs returns the user's POSIX UID/GID, defaulting to 1000/1000 (matching
// the VDI session pod's existing default) when the token carries no POSIX claims.
func (c *Claims) PosixIDs() (uid, gid int64) {
	uid, gid = 1000, 1000
	if c.PosixUID != nil {
		uid = *c.PosixUID
	}
	if c.PosixGID != nil {
		gid = *c.PosixGID
	}
	return uid, gid
}

// HasPosixIDs reports whether both POSIX claims were supplied by the token.
func (c *Claims) HasPosixIDs() bool {
	return c.PosixUID != nil && c.PosixGID != nil
}

// JWK represents a JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// VisualToken represents a short-lived visual access token.
type VisualToken struct {
	UserID    string
	SessionID string
	ExpiresAt time.Time
}

// ActiveSession represents a short-lived visual VNC session linked to an HTTP cookie.
type ActiveSession struct {
	UserID    string
	SessionID string
	ExpiresAt time.Time
}

// JWTVerifier handles verification of OIDC tokens using JWKS.
type JWTVerifier struct {
	JWKSURL          string
	Issuer           string
	Audience         string
	LocalMode        bool
	mu               sync.RWMutex
	cachedKeys       map[string]*rsa.PublicKey
	lastFetched      time.Time
	cacheTTL         time.Duration
	minFetchInt      time.Duration
	visualTokensMu   sync.RWMutex
	visualTokens     map[string]VisualToken
	activeSessionsMu sync.RWMutex
	activeSessions   map[string]ActiveSession
	// portTokens/portSessions mutate on every validation path (single-use
	// consume, sliding lastSeen refresh), so plain Mutexes express the intent
	// better than RWMutexes would - no path takes the read lock.
	portTokensMu     sync.Mutex
	portTokens       map[string]PortGrant
	portSessionsMu   sync.Mutex
	portSessions     map[string]PortGrant
}

// NewJWTVerifier initializes a new verifier.
func NewJWTVerifier(jwksURL, issuer, audience string, localMode bool) *JWTVerifier {
	return &JWTVerifier{
		JWKSURL:        jwksURL,
		Issuer:         issuer,
		Audience:       audience,
		LocalMode:      localMode,
		cachedKeys:     make(map[string]*rsa.PublicKey),
		cacheTTL:       1 * time.Hour,
		minFetchInt:    10 * time.Second,
		visualTokens:   make(map[string]VisualToken),
		activeSessions: make(map[string]ActiveSession),
		portTokens:     make(map[string]PortGrant),
		portSessions:   make(map[string]PortGrant),
	}
}

// RegisterVisualToken registers a temporary, single-use token for a user and VDI session.
func (v *JWTVerifier) RegisterVisualToken(token, userID, sessionID string, duration time.Duration) {
	v.visualTokensMu.Lock()
	defer v.visualTokensMu.Unlock()

	// Lazy clean expired tokens to prevent leak
	now := time.Now()
	for k, t := range v.visualTokens {
		if now.After(t.ExpiresAt) {
			delete(v.visualTokens, k)
		}
	}

	v.visualTokens[token] = VisualToken{
		UserID:    userID,
		SessionID: sessionID,
		ExpiresAt: now.Add(duration),
	}
	log.Printf("DEBUG visual-token: registered token=%q userID=%q sessionID=%q expiresAt=%v verifierPtr=%p", token, userID, sessionID, v.visualTokens[token].ExpiresAt, v)
}

// ValidateAndConsumeVisualToken checks if the token is valid, matches the sessionID, and consumes (deletes) it.
func (v *JWTVerifier) ValidateAndConsumeVisualToken(token, sessionID string) (string, bool) {
	v.visualTokensMu.Lock()
	defer v.visualTokensMu.Unlock()

	val, exists := v.visualTokens[token]
	if !exists {
		log.Printf("DEBUG visual-token: not found in map (len=%d) token=%q sessionID=%q verifierPtr=%p", len(v.visualTokens), token, sessionID, v)
		return "", false
	}

	// Delete expired tokens to keep the map clean, but do not delete valid ones on session mismatch
	if time.Now().After(val.ExpiresAt) {
		log.Printf("DEBUG visual-token: expired token=%q expiresAt=%v now=%v", token, val.ExpiresAt, time.Now())
		delete(v.visualTokens, token)
		return "", false
	}

	if val.SessionID != sessionID {
		log.Printf("DEBUG visual-token: session mismatch token=%q wantSessionID=%q gotSessionID=%q", token, val.SessionID, sessionID)
		return "", false
	}

	// Delete only when successfully matched to guarantee single-use and prevent DoS invalidation
	delete(v.visualTokens, token)
	return val.UserID, true
}

// ValidateVisualTokenNoConsume checks if the token is valid, matches the sessionID, without deleting it.
func (v *JWTVerifier) ValidateVisualTokenNoConsume(token, sessionID string) (string, bool) {
	v.visualTokensMu.RLock()
	defer v.visualTokensMu.RUnlock()

	val, exists := v.visualTokens[token]
	if !exists {
		return "", false
	}

	if time.Now().After(val.ExpiresAt) {
		return "", false
	}

	if val.SessionID != sessionID {
		return "", false
	}

	return val.UserID, true
}

// RegisterActiveSession registers a temporary, multi-use session for HTTP assets.
func (v *JWTVerifier) RegisterActiveSession(token, userID, sessionID string, duration time.Duration) {
	v.activeSessionsMu.Lock()
	defer v.activeSessionsMu.Unlock()

	now := time.Now()
	for k, s := range v.activeSessions {
		if now.After(s.ExpiresAt) {
			delete(v.activeSessions, k)
		}
	}

	v.activeSessions[token] = ActiveSession{
		UserID:    userID,
		SessionID: sessionID,
		ExpiresAt: now.Add(duration),
	}
}

// ValidateActiveSession checks if the session cookie is valid.
func (v *JWTVerifier) ValidateActiveSession(token, sessionID string) (string, bool) {
	v.activeSessionsMu.RLock()
	defer v.activeSessionsMu.RUnlock()

	val, exists := v.activeSessions[token]
	if !exists {
		return "", false
	}

	if time.Now().After(val.ExpiresAt) {
		return "", false
	}

	if val.SessionID != sessionID {
		return "", false
	}

	return val.UserID, true
}

// ConsumeActiveSession validates and deletes the active session (used during WebSocket upgrade).
func (v *JWTVerifier) ConsumeActiveSession(token, sessionID string) (string, bool) {
	v.activeSessionsMu.Lock()
	defer v.activeSessionsMu.Unlock()

	val, exists := v.activeSessions[token]
	if !exists {
		return "", false
	}

	// Delete immediately to prevent replay attacks on the WebSocket upgrade
	delete(v.activeSessions, token)

	if time.Now().After(val.ExpiresAt) {
		return "", false
	}

	if val.SessionID != sessionID {
		return "", false
	}

	return val.UserID, true
}

func decodeRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	decodeStr := func(s string) ([]byte, error) {
		sClean := strings.TrimRight(s, "=")
		bytes, err := base64.RawURLEncoding.DecodeString(sClean)
		if err != nil {
			bytes, err = base64.URLEncoding.DecodeString(s)
		}
		return bytes, err
	}

	nBytes, err := decodeStr(nStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode modulus: %w", err)
	}
	eBytes, err := decodeStr(eStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode exponent: %w", err)
	}

	var eVal int
	for _, b := range eBytes {
		eVal = (eVal << 8) | int(b)
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: eVal,
	}, nil
}

func (v *JWTVerifier) fetchJWKSLocally() error {
	if v.JWKSURL == "" {
		return errors.New("OIDC_JWKS_URL is not configured")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(v.JWKSURL)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch JWKS, status: %d", resp.StatusCode)
	}

	var jwks JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return fmt.Errorf("failed to decode JWKS: %w", err)
	}

	newKeys := make(map[string]*rsa.PublicKey)
	for _, key := range jwks.Keys {
		if key.Kty != "RSA" {
			continue
		}
		pubKey, err := decodeRSAPublicKey(key.N, key.E)
		if err != nil {
			continue
		}
		newKeys[key.Kid] = pubKey
	}

	v.cachedKeys = newKeys
	v.lastFetched = time.Now()
	return nil
}

func (v *JWTVerifier) getPublicKey(kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	pubKey, exists := v.cachedKeys[kid]
	lastFetch := v.lastFetched
	v.mu.RUnlock()

	// If key is found in cache and TTL is not exceeded, return it
	if exists && time.Since(lastFetch) < v.cacheTTL {
		return pubKey, nil
	}

	// Otherwise, fetch/refetch. Protect with a write lock to serialize concurrent refetches.
	v.mu.Lock()
	defer v.mu.Unlock()

	// Double-check after acquiring write lock
	if pubKey, exists = v.cachedKeys[kid]; exists {
		// If key was populated while waiting or TTL has not exceeded since last fetch, return it.
		if time.Since(v.lastFetched) < v.minFetchInt {
			return pubKey, nil
		}
	} else if time.Since(v.lastFetched) < v.minFetchInt {
		return nil, fmt.Errorf("public key with kid %s not found and refetch is rate-limited", kid)
	}

	// Fetch JWKS
	if err := v.fetchJWKSLocally(); err != nil {
		v.lastFetched = time.Now() // Rate limit subsequent failures!
		// If fetch fails but we had a key, fallback to cache
		if exists {
			return pubKey, nil
		}
		return nil, err
	}

	// Look up again
	if pubKey, exists = v.cachedKeys[kid]; exists {
		return pubKey, nil
	}

	return nil, fmt.Errorf("public key with kid %s not found after refetching JWKS", kid)
}

// VerifyToken parses and verifies the token.
func (v *JWTVerifier) VerifyToken(tokenString string) (*Claims, error) {
	if v.LocalMode || v.JWKSURL == "" {
		// Mock validation mode
		log.Printf("Warning: JWT signature verification bypassed. LocalMode: %v, JWKSURL: %s", v.LocalMode, v.JWKSURL)
		if strings.HasPrefix(tokenString, "mock-token-") {
			username := strings.TrimPrefix(tokenString, "mock-token-")
			return &Claims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject:   username,
					Issuer:    v.Issuer,
					Audience:  jwt.ClaimStrings{v.Audience},
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
				},
				Provenance: ProvenanceMockToken,
			}, nil
		}

		// Try unverified parsing for non-mock token strings in local mode
		token, _, err := jwt.NewParser().ParseUnverified(tokenString, &Claims{})
		if err != nil {
			return nil, fmt.Errorf("failed to parse unverified token: %w", err)
		}
		claims, ok := token.Claims.(*Claims)
		if !ok {
			return nil, errors.New("invalid claims format")
		}
		// Verify expiration claim if present
		if claims.ExpiresAt != nil && claims.ExpiresAt.Before(time.Now()) {
			return nil, errors.New("token is expired")
		}
		// No signature was checked: every claim here is whatever the caller
		// chose to encode. Callers that grant privilege must consult Provenance.
		claims.Provenance = ProvenanceUnverified
		return claims, nil
	}

	// Normal verification mode
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}

		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, errors.New("missing kid in token header")
		}

		return v.getPublicKey(kid)
	})

	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token or claims")
	}

	// Validate standard claims
	if v.Issuer != "" && claims.Issuer != v.Issuer {
		return nil, fmt.Errorf("invalid issuer: %s, expected: %s", claims.Issuer, v.Issuer)
	}

	if v.Audience != "" {
		audValid := false
		for _, aud := range claims.Audience {
			if aud == v.Audience {
				audValid = true
				break
			}
		}
		if !audValid {
			return nil, fmt.Errorf("invalid audience, expected: %s", v.Audience)
		}
	}

	claims.Provenance = ProvenanceVerified
	return claims, nil
}

// OIDCAuthMiddleware extracts and validates OIDC JWT tokens.
func (v *JWTVerifier) OIDCAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		var tokenString string

		// 1. Extract from Authorization header (case-insensitive checks)
		authHeader := c.GetHeader("Authorization")
		if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "bearer ") {
			tokenString = authHeader[7:]
		}

		// 2. Extract from query param if not in header (e.g. for WebSockets)
		if tokenString == "" {
			tokenString = c.Query("token")
		}

		// 3. Extract from Cookie
		if tokenString == "" {
			if cookie, err := c.Cookie("vdi_vnc_token"); err == nil {
				tokenString = cookie
			}
		}

		// 4. Try to validate as a short-lived visual access token or active session
		sessionID := c.Param("id")
		log.Printf("DEBUG oidc-middleware: path=%q rawQuery=%q sessionID=%q tokenString=%q authHeaderLen=%d", c.Request.URL.Path, c.Request.URL.RawQuery, sessionID, tokenString, len(authHeader))
		if sessionID != "" {
			tokenInQuery := c.Query("token")
			var visualTokenStr string
			if tokenInQuery != "" {
				visualTokenStr = tokenInQuery
			} else if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "bearer ") && !strings.HasPrefix(tokenString, "session-") {
				// Avoid checking session cookie value as visual token if passed in header
				visualTokenStr = tokenString
			}

			// A. If a visual token string is supplied, validate and consume it, then issue a session cookie
			if visualTokenStr != "" {
				log.Printf("DEBUG oidc-middleware: about to validate visualTokenStr=%q sessionID=%q", visualTokenStr, sessionID)
				userID, ok := v.ValidateAndConsumeVisualToken(visualTokenStr, sessionID)
				if ok {
					// Generate a secure random session token
					var sessionCookieVal string
					b := make([]byte, 16)
					if _, err := crypto_rand.Read(b); err == nil {
						sessionCookieVal = hex.EncodeToString(b)
					} else {
						// Fallback in case of crypto failure
						sessionCookieVal = fmt.Sprintf("session-%d-%s", time.Now().UnixNano(), visualTokenStr)
					}

					// Register the active session for 60 seconds
					v.RegisterActiveSession(sessionCookieVal, userID, sessionID, 60*time.Second)

					// Set cookie to authorize relative asset sub-requests
					secure := !v.LocalMode || c.Request.TLS != nil
					c.SetCookie("vdi_vnc_token", sessionCookieVal, 60, "/api/v1/vdi-sessions/"+sessionID+"/vnc/", "", secure, true)
					c.Set(AuthSourceKey, AuthSourceVisualToken)
					c.Set("userId", userID)
					if username, ok := SanitizeUsername(userID); ok {
						c.Set("username", username)
					}
					c.Next()
					return
				}
			}

			// B. Otherwise, validate the session cookie
			if cookieVal, err := c.Cookie("vdi_vnc_token"); err == nil && cookieVal != "" {
				var userID string
				var ok bool
				if c.IsWebsocket() {
					userID, ok = v.ConsumeActiveSession(cookieVal, sessionID)
				} else {
					userID, ok = v.ValidateActiveSession(cookieVal, sessionID)
				}

				if ok {
					c.Set(AuthSourceKey, AuthSourceVisualToken)
					c.Set("userId", userID)
					if username, usernameOK := SanitizeUsername(userID); usernameOK {
						c.Set("username", username)
					}
					c.Next()
					return
				}
			}
		}

		if tokenString == "" {
			if v.LocalMode && !strings.Contains(c.Request.URL.Path, "/vnc") {
				userId := c.GetHeader("X-User-Id")
				if userId == "" {
					userId = "demo"
				}
				c.Set(AuthSourceKey, AuthSourceLocalFallback)
				c.Set("userId", userId)
				if username, ok := SanitizeUsername(userId); ok {
					c.Set("username", username)
				}
				// userId is raw, client-controlled X-User-Id input. username above
				// is only set when SanitizeUsername accepts it; displayName has no
				// such gate, so cap its length to keep an adversarial header from
				// blowing up the title/aria-label/dropdown it ends up in.
				c.Set("displayName", truncateDisplayName(userId, 64))
				c.Set("posixUid", int64(1000))
				c.Set("posixGid", int64(1000))
				c.Next()
				return
			}
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": gin.H{
					"code":    "UNAUTHORIZED",
					"message": "Missing or invalid OIDC token.",
				},
			})
			c.Abort()
			return
		}

		claims, err := v.VerifyToken(tokenString)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": gin.H{
					"code":    "UNAUTHORIZED",
					"message": "Missing or invalid OIDC token.",
				},
			})
			c.Abort()
			return
		}

		// Save the subject and POSIX identity in the context.
		// If POSIX claims (uid_number / gid_number) are present in the token, we use them.
		// Otherwise, we fall back to the default (1000/1000) to support environments
		// like the sandbox where the OIDC provider (Dex) doesn't have an LDAP backend.
		// A token whose signature was never checked (local mode's ParseUnverified
		// fallback) authenticates the caller for the user portal — that is the
		// point of local mode — but it is entirely attacker-controlled, so it
		// gets a distinct auth source and none of its privilege-bearing claims
		// are published. Only a JWKS-verified token or this server's own
		// mock-token counts as AuthSourceToken.
		if claims.Provenance == ProvenanceUnverified {
			c.Set(AuthSourceKey, AuthSourceUnverifiedToken)
		} else {
			c.Set(AuthSourceKey, AuthSourceToken)
		}
		c.Set("userId", claims.Subject)
		c.Set("username", claims.Username())
		c.Set("displayName", claims.DisplayName())
		uid, gid := claims.PosixIDs()
		c.Set("posixUid", uid)
		c.Set("posixGid", gid)
		// Group memberships and email back the operator authorisation check
		// (OperatorAuthMiddleware). Only the verified branch sets them: the
		// visual-token, local-mode and unverified-token branches deliberately
		// leave them unset, so an operator can never be authorised through the
		// VNC-cookie path nor through a forged, unsigned JWT.
		if claims.Provenance == ProvenanceVerified {
			c.Set("groups", []string(claims.Groups))
			if claims.Email != nil {
				c.Set("email", *claims.Email)
				c.Set("emailVerified", claims.IsEmailVerified())
			}
			// The avatar URL is personal display data, so like email it is only
			// published from a signature-verified token: in local mode the header
			// falls back to initials, which is exactly the desired mock behaviour.
			if claims.Picture != nil && *claims.Picture != "" {
				c.Set("picture", *claims.Picture)
			}
		}
		c.Next()
	}
}

// UserPosixIDs reads the POSIX UID/GID set on the gin context by
// OIDCAuthMiddleware, defaulting to 1000/1000 if the middleware didn't run
// (e.g. routes without OIDC auth, or tests exercising a handler directly).
func UserPosixIDs(c *gin.Context) (uid, gid int64) {
	uid, gid = 1000, 1000
	if v, ok := c.Get("posixUid"); ok {
		if i, ok := v.(int64); ok {
			uid = i
		}
	}
	if v, ok := c.Get("posixGid"); ok {
		if i, ok := v.(int64); ok {
			gid = i
		}
	}
	return uid, gid
}

// RequiredUserPosixIDs reads POSIX UID/GID from the gin context and reports
// whether both were supplied by auth middleware.
func RequiredUserPosixIDs(c *gin.Context) (uid, gid int64, ok bool) {
	uidValue, uidOK := c.Get("posixUid")
	gidValue, gidOK := c.Get("posixGid")
	uid, uidTypeOK := uidValue.(int64)
	gid, gidTypeOK := gidValue.(int64)
	return uid, gid, uidOK && gidOK && uidTypeOK && gidTypeOK
}

// StreamAuthMiddleware authenticates SSE log-stream endpoints (build/batch logs).
// Browsers' EventSource cannot set an Authorization header and reconnects using the
// same URL, so it accepts a short-lived, single-purpose stream token (?token=, minted
// via a dedicated endpoint, validated without consuming it so reconnects keep working)
// in preference to a raw OIDC bearer token in the query string.
func (v *JWTVerifier) StreamAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		resourceID := c.Param("id")

		if tokenInQuery := c.Query("token"); tokenInQuery != "" && resourceID != "" {
			if userID, ok := v.ValidateVisualTokenNoConsume(tokenInQuery, resourceID); ok {
				c.Set("userId", userID)
				c.Next()
				return
			}
		}

		authHeader := c.GetHeader("Authorization")
		var tokenString string
		if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "bearer ") {
			tokenString = authHeader[7:]
		}
		if tokenString == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": gin.H{
					"code":    "UNAUTHORIZED",
					"message": "Missing or invalid stream token.",
				},
			})
			c.Abort()
			return
		}

		claims, err := v.VerifyToken(tokenString)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": gin.H{
					"code":    "UNAUTHORIZED",
					"message": "Missing or invalid OIDC token.",
				},
			})
			c.Abort()
			return
		}
		c.Set("userId", claims.Subject)
		c.Set("username", claims.Username())
		c.Next()
	}
}

// HashUserNamespace returns the namespaced prefix for a given user.
//
// The userId == "" special case is preserved on purpose: existing namespaces
// and tests depend on it mapping to the literal "vdi-empty" rather than
// "vdi-" + md5(""). Do not "simplify" this away.
func HashUserNamespace(userId string) string {
	if userId == "" {
		return "vdi-empty"
	}
	return "vdi-" + UserHostSlug(userId)
}
