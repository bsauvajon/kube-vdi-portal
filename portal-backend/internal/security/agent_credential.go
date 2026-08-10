package security

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ErrInvalidAgentToken is returned by ValidateAgentToken for any invalid,
// expired, malformed, or wrong-secret token, deliberately without detail
// (mirrors ErrInvalidTunnelToken) so callers can map it straight to a 401
// without leaking why validation failed.
var ErrInvalidAgentToken = errors.New("agent: invalid or expired token")

var dns1123Regexp = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

func isValidK8sName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	return dns1123Regexp.MatchString(name)
}

// AgentSecretLookup resolves the per-VM secret for a given VdiSession
// namespace/name, as created by SessionController.ensureAgentCredentialSecret
// (Story 2.6, Task 1). It is the caller's responsibility to supply a lookup
// backed by the live Kubernetes Secret (or the mock store's agentSecrets map
// in mock mode).
type AgentSecretLookup func(namespace, name string) (string, error)

// IssueAgentToken mints a short-lived signed token for the guest-VM agent
// belonging to the given session, keyed by that session's own per-VM secret
// (distinct from TunnelCredentialIssuer's single process-wide key: guest VMs
// are mutually untrusted, so each must only be able to mint/validate tokens
// scoped to its own secret).
func IssueAgentToken(namespace, name, secret string, ttl time.Duration) (string, error) {
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Subject:   namespace + "/" + name,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secret))
}

// ValidateAgentToken verifies a token's signature, expiry, and subject,
// resolving the verification key via lookup inside the jwt.ParseWithClaims
// keyfunc callback: the token's own (unverified) Subject claim names which
// session's secret to check the signature against, so a token forged with
// one VM's secret but claiming another VM's identity fails signature
// verification against the claimed session's real secret. Returns the
// session's namespace, name, and the resolved secret on success.
func ValidateAgentToken(tokenString string, lookup AgentSecretLookup) (namespace, name, secret string, err error) {
	var subject string
	var resolvedSecret string
	token, err := jwt.ParseWithClaims(tokenString, &jwt.RegisteredClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidAgentToken
		}
		claims, ok := t.Claims.(*jwt.RegisteredClaims)
		if !ok {
			return nil, ErrInvalidAgentToken
		}
		subject = claims.Subject
		ns, sessionName, ok := splitSubject(subject)
		if !ok {
			return nil, ErrInvalidAgentToken
		}
		sec, lookupErr := lookup(ns, sessionName)
		if lookupErr != nil || sec == "" {
			return nil, ErrInvalidAgentToken
		}
		resolvedSecret = sec
		return []byte(sec), nil
	})
	if err != nil || token == nil || !token.Valid {
		return "", "", "", ErrInvalidAgentToken
	}

	ns, sessionName, ok := splitSubject(subject)
	if !ok {
		return "", "", "", ErrInvalidAgentToken
	}
	return ns, sessionName, resolvedSecret, nil
}

func splitSubject(subject string) (namespace, name string, ok bool) {
	parts := strings.SplitN(subject, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if !isValidK8sName(parts[0]) || !isValidK8sName(parts[1]) {
		return "", "", false
	}
	return parts[0], parts[1], true
}
