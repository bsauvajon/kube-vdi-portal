package security

import (
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// tunnelTokenSubject identifies tokens issued for the workload-agent tunnel
// credential, distinguishing them from any other JWT this backend might
// parse (defense-in-depth against a token minted for another purpose being
// replayed here).
const tunnelTokenSubject = "kube-vdi-workload-agent"

// ErrInvalidTunnelToken is returned by ValidateToken for any invalid,
// expired, or wrong-subject token, deliberately without detail (mirrors
// VerifyToken's error handling) so the tunnel connect endpoint can map it
// straight to a 401 without leaking why validation failed.
var ErrInvalidTunnelToken = errors.New("tunnel: invalid or expired token")

// TunnelCredentialIssuer issues and validates the short-lived, rotating
// signed credential the kube-vdi-workload-agent presents to authenticate to
// the tunnel connect endpoint (AD-5). Modeled on JWTVerifier's visual-token
// pattern (in-memory, mutex-protected, expiry-based), but a real signed JWT
// per Task 3 rather than an opaque map key, since the agent must be able to
// present the credential to a stateless connect endpoint without the backend
// needing to have separately pre-registered it.
//
// The signing key is generated once, in memory, at process startup: only
// this backend process ever verifies tokens it issued itself, so there is no
// need for a pre-shared or persisted signing secret — introducing one would
// just be another static secret to leak, exactly what AD-5 exists to avoid.
type TunnelCredentialIssuer struct {
	mu         sync.RWMutex
	signingKey []byte
	ttl        time.Duration
}

// NewTunnelCredentialIssuer creates an issuer with a fresh random signing key
// and the given token lifetime (the rotation interval).
func NewTunnelCredentialIssuer(ttl time.Duration) (*TunnelCredentialIssuer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &TunnelCredentialIssuer{signingKey: key, ttl: ttl}, nil
}

// IssueToken mints a new short-lived signed token.
func (i *TunnelCredentialIssuer) IssueToken() (string, error) {
	i.mu.RLock()
	key := i.signingKey
	ttl := i.ttl
	i.mu.RUnlock()

	now := time.Now()
	claims := jwt.RegisteredClaims{
		Subject:   tunnelTokenSubject,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(key)
}

// ValidateToken verifies a token's signature, expiry, and subject.
func (i *TunnelCredentialIssuer) ValidateToken(tokenString string) error {
	i.mu.RLock()
	key := i.signingKey
	i.mu.RUnlock()

	token, err := jwt.ParseWithClaims(tokenString, &jwt.RegisteredClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidTunnelToken
		}
		return key, nil
	})
	if err != nil || token == nil || !token.Valid {
		return ErrInvalidTunnelToken
	}

	claims, ok := token.Claims.(*jwt.RegisteredClaims)
	if !ok || claims.Subject != tunnelTokenSubject {
		return ErrInvalidTunnelToken
	}
	return nil
}
