// Package security also hosts the transient git credential grant store
// (CAP-25, Chantier 1): a short-lived, in-memory, HTTPS-only git credential
// delivered to the guest VM over the existing heartbeat leg. It is never a
// CRD, never a Kubernetes Secret, and never written to the NFS home - it
// exists only in this process's memory for at most gitGrantTTL.
package security

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// gitGrantTTL is the server-imposed lifetime of a git credential grant.
// Never client-supplied (CAP-25: TTL <= 15 min).
const gitGrantTTL = 15 * time.Minute

// gitCredentialIssuer is the D5 extension point: what a git credential grant
// is actually worth on the remote end. The only v1 implementation is
// portalIssuer (an opaque random token, validated only by this backend's own
// Introspect); a v2 issuer (gitlabIssuer, githubAppIssuer) would exchange the
// caller's OIDC identity for a real forge-scoped credential without any
// other change to GitCredentialStore. username is caller-supplied (derived
// from the OIDC claims already resolved by the HTTP layer, see
// api.ResolveUsername) rather than issuer-derived, since it never comes from
// the forge in v1.
type gitCredentialIssuer interface {
	IssueCredential(subject, sessionName, username string, ttl time.Duration) (token string, err error)
}

// portalIssuer mints an opaque random token with no meaning outside this
// backend's own Introspect. It is the v1 implementation of
// gitCredentialIssuer (D5): it delivers the credential's lifecycle
// (issuance, TTL, binding, revocation, transport, credential helper)
// without a configured forge integration to exchange it against.
type portalIssuer struct{}

func (portalIssuer) IssueCredential(_, _, _ string, _ time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GitGrant is one live git-credential grant. It exists only in this
// process's memory: never a CRD, never a Secret, never the NFS home
// (CAP-25).
type GitGrant struct {
	Subject     string // OIDC sub - binding leg 1
	Namespace   string // HashUserNamespace(Subject) - binding leg 1, precomputed
	SessionName string // VdiSession name - binding leg 2
	Username    string // HTTP basic-auth username presented to the remote
	token       string // unexported: the secret. Never logged, never JSON-marshalled.
	IssuedAt    time.Time
	ExpiresAt   time.Time
	FirstSeenAt time.Time // first heartbeat that carried it to the guest (zero = not yet)
}

// Token returns the secret. Callers must never log the result.
func (g GitGrant) Token() string { return g.token }

// String redacts the token so a GitGrant can never leak through %v/%+v.
func (g GitGrant) String() string {
	return fmt.Sprintf(
		"GitGrant{Subject:%q Namespace:%q SessionName:%q Username:%q IssuedAt:%s ExpiresAt:%s FirstSeenAt:%s Token:<redacted>}",
		g.Subject, g.Namespace, g.SessionName, g.Username, g.IssuedAt, g.ExpiresAt, g.FirstSeenAt,
	)
}

// GitGrantStatus is the token-free projection returned to the browser.
type GitGrantStatus struct {
	Active           bool
	SessionName      string
	Username         string
	ExpiresAt        time.Time
	RemainingSeconds int64
	DeliveredToGuest bool
}

// GitCredentialStore holds every session's live git credential grant. A
// single sync.Mutex (not RWMutex): at most one grant per session and one
// Deliver per VM per 30s heartbeat, so contention is not a concern and the
// simpler primitive is preferable.
type GitCredentialStore struct {
	mu      sync.Mutex
	grants  map[string]*GitGrant // key: namespace + "/" + sessionName (max 1 per session)
	byToken map[string]string    // token -> grant key, for Introspect
	now     func() time.Time     // injectable clock: TTL tests must not sleep 15 min
	issuer  gitCredentialIssuer
}

// NewGitCredentialStore creates an empty store backed by portalIssuer (D5's
// v1 credential issuer).
func NewGitCredentialStore() *GitCredentialStore {
	return &GitCredentialStore{
		grants:  make(map[string]*GitGrant),
		byToken: make(map[string]string),
		now:     time.Now,
		issuer:  portalIssuer{},
	}
}

// GitCredentials is the process-wide store, like TokenVerifier.
var GitCredentials = NewGitCredentialStore()

func gitGrantKey(namespace, sessionName string) string {
	return namespace + "/" + sessionName
}

// purgeExpiredLocked drops every grant (and its token index entry) whose TTL
// has elapsed. Lazy purge, like RegisterVisualToken (jwt_verifier.go) - no
// background goroutine.
func (s *GitCredentialStore) purgeExpiredLocked() {
	now := s.now()
	for key, g := range s.grants {
		if now.After(g.ExpiresAt) {
			delete(s.byToken, g.token)
			delete(s.grants, key)
		}
	}
}

func statusFromGrant(g GitGrant, now time.Time) GitGrantStatus {
	remaining := int64(g.ExpiresAt.Sub(now).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	return GitGrantStatus{
		Active:           true,
		SessionName:      g.SessionName,
		Username:         g.Username,
		ExpiresAt:        g.ExpiresAt,
		RemainingSeconds: remaining,
		DeliveredToGuest: !g.FirstSeenAt.IsZero(),
	}
}

// Issue mints (or rotates) the session's grant. Rotation invalidates the
// previous token immediately (D3 refinement: git HTTPS authenticates at
// least twice per operation, so strict single-use would break git itself;
// "one live grant per session, rotation = invalidation" is the reformulated
// guarantee). Purges expired grants first.
func (s *GitCredentialStore) Issue(subject, namespace, sessionName, username string) (GitGrantStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked()

	key := gitGrantKey(namespace, sessionName)
	if existing, ok := s.grants[key]; ok {
		delete(s.byToken, existing.token)
	}

	token, err := s.issuer.IssueCredential(subject, sessionName, username, gitGrantTTL)
	if err != nil {
		return GitGrantStatus{}, err
	}

	now := s.now()
	grant := &GitGrant{
		Subject:     subject,
		Namespace:   namespace,
		SessionName: sessionName,
		Username:    username,
		token:       token,
		IssuedAt:    now,
		ExpiresAt:   now.Add(gitGrantTTL),
	}
	s.grants[key] = grant
	s.byToken[token] = key

	return statusFromGrant(*grant, now), nil
}

// Deliver returns the grant for an agent-authenticated heartbeat and stamps
// FirstSeenAt. Idempotent: a rebooted agent re-receives the same token until
// it expires. Returns false when there is no live grant.
func (s *GitCredentialStore) Deliver(namespace, sessionName string) (GitGrant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked()

	grant, ok := s.grants[gitGrantKey(namespace, sessionName)]
	if !ok {
		return GitGrant{}, false
	}
	if grant.FirstSeenAt.IsZero() {
		grant.FirstSeenAt = s.now()
	}
	return *grant, true
}

// Status is the token-free view for GET (browser side); binds on subject too
// so a user can't probe another user's session for an active grant.
func (s *GitCredentialStore) Status(subject, namespace, sessionName string) GitGrantStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked()

	grant, ok := s.grants[gitGrantKey(namespace, sessionName)]
	if !ok || grant.Subject != subject {
		return GitGrantStatus{Active: false, SessionName: sessionName}
	}
	return statusFromGrant(*grant, s.now())
}

// Revoke is the user-driven path: refuses when subject does not match.
// Purges expired grants like every other store access (review fix: a DELETE
// on an expired-but-unpurged grant answered REVOKED where GET answered NONE).
func (s *GitCredentialStore) Revoke(subject, namespace, sessionName string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked()

	key := gitGrantKey(namespace, sessionName)
	grant, ok := s.grants[key]
	if !ok || grant.Subject != subject {
		return false
	}
	delete(s.byToken, grant.token)
	delete(s.grants, key)
	return true
}

// RevokeSession is the internal path (session stop/delete/idle-reclaim): no
// subject check, because the caller already established ownership. Purges
// expired grants for the same REVOKED/NONE consistency as Revoke.
func (s *GitCredentialStore) RevokeSession(namespace, sessionName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked()

	key := gitGrantKey(namespace, sessionName)
	if grant, ok := s.grants[key]; ok {
		delete(s.byToken, grant.token)
		delete(s.grants, key)
	}
}

// Introspect resolves a presented token; false for unknown/expired/revoked.
func (s *GitCredentialStore) Introspect(token string) (GitGrant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredLocked()

	key, ok := s.byToken[token]
	if !ok {
		return GitGrant{}, false
	}
	grant, ok := s.grants[key]
	if !ok {
		return GitGrant{}, false
	}
	return *grant, true
}

// Reset clears the store (tests only), mirroring ClearMockStore().
func (s *GitCredentialStore) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants = make(map[string]*GitGrant)
	s.byToken = make(map[string]string)
}
