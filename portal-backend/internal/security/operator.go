package security

import (
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

// AuthSourceKey is the gin context key under which OIDCAuthMiddleware records
// which of its branches authenticated the request. Authorisation decisions that
// must not trust the client-controlled X-User-Id local-mode fallback, nor a VNC
// session cookie, read it before granting anything.
const AuthSourceKey = "authSource"

const (
	// AuthSourceToken means a bearer/query/cookie token was accepted with its
	// signature verified against the IdP's JWKS, or was this server's own
	// local-mode "mock-token-<subject>" (whose claims it synthesised itself).
	AuthSourceToken = "token"
	// AuthSourceUnverifiedToken means local mode parsed a JWT without checking
	// its signature. Good enough to identify a developer, worthless as proof:
	// every claim is whatever the caller encoded.
	AuthSourceUnverifiedToken = "unverified-token"
	// AuthSourceVisualToken means the caller presented a single-use VNC visual
	// token or the session cookie it minted. Scoped to one VDI session's VNC
	// stream and carrying no group claims — never operator material.
	AuthSourceVisualToken = "visual-token"
	// AuthSourceLocalFallback means no token at all was presented and local mode
	// synthesised an identity from the client-controlled X-User-Id header.
	AuthSourceLocalFallback = "local-fallback"
)

// OperatorConfig describes who is allowed to reach the operator console
// (/api/v1/operator/*). Three independent sources are supported because not
// every IdP configuration emits group claims — the demo sandbox's Dex
// staticPasswords connector, for instance, cannot (see Story 7.1 Dev Notes) —
// so email/subject allowlists remain a fallback where Group is unusable.
type OperatorConfig struct {
	// Group is the single group name that grants operator access when present
	// in the token's "groups" claim. Empty means "no group grants access".
	Group string
	// Emails is an allowlist matched case-insensitively against the "email" claim.
	Emails []string
	// Subjects is an allowlist matched against the token subject (sub).
	Subjects []string
}

// IsEmpty reports whether no operator identity source is configured at all.
// Such a configuration is fail-closed: nobody is an operator.
func (c OperatorConfig) IsEmpty() bool {
	return c.Group == "" && len(c.Emails) == 0 && len(c.Subjects) == 0
}

// splitAndTrimList parses a comma-separated env var into a slice, trimming
// whitespace around each entry and dropping empty ones.
func splitAndTrimList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// NewOperatorConfigFromEnv reads the operator allowlists from the environment.
// OIDC_OPERATOR_GROUP is deliberately NOT defaulted: an unconfigured deployment
// must lock the console, not open it to a guessable group name.
func NewOperatorConfigFromEnv() OperatorConfig {
	return OperatorConfig{
		Group:    strings.TrimSpace(os.Getenv("OIDC_OPERATOR_GROUP")),
		Emails:   splitAndTrimList(os.Getenv("OPERATOR_EMAILS")),
		Subjects: splitAndTrimList(os.Getenv("OPERATOR_SUBJECTS")),
	}
}

// IsOperator evaluates the identity that OIDCAuthMiddleware put on the context
// against the configured allowlists. It is fail-closed on an empty config.
func (c OperatorConfig) IsOperator(subject, email string, groups []string) bool {
	if c.IsEmpty() {
		return false
	}

	if c.Group != "" {
		for _, g := range groups {
			if g == c.Group {
				return true
			}
		}
	}

	if email != "" {
		for _, allowed := range c.Emails {
			if strings.EqualFold(allowed, email) {
				return true
			}
		}
	}

	if subject != "" {
		for _, allowed := range c.Subjects {
			if allowed == subject {
				return true
			}
		}
	}

	return false
}

// OperatorGroupsFromContext reads the "groups" value set by OIDCAuthMiddleware.
// It returns nil when the middleware branch that ran did not set it (visual
// token / local mode), which keeps those paths non-operator by construction.
func OperatorGroupsFromContext(c *gin.Context) []string {
	value, exists := c.Get("groups")
	if !exists {
		return nil
	}
	groups, ok := value.([]string)
	if !ok {
		return nil
	}
	return groups
}

// OperatorAuthMiddleware rejects any caller that is not an operator with a 403.
// It must run AFTER OIDCAuthMiddleware, whose context values it reads. It never
// falls back to the client-controlled X-User-Id header.
func (v *JWTVerifier) OperatorAuthMiddleware(cfg OperatorConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		subject := c.GetString("userId")
		groups := OperatorGroupsFromContext(c)

		// An unverified address cannot back an allowlist: on an IdP that lets
		// users edit their own email, matching it unchecked is a self-service
		// privilege escalation. OIDCAuthMiddleware only publishes "email" from a
		// signature-verified token, and "emailVerified" carries the IdP's word.
		email := ""
		if c.GetBool("emailVerified") {
			email = c.GetString("email")
		}

		// Only a token this server can vouch for makes an operator. Rejected
		// here: the client-controlled X-User-Id local-mode fallback, the
		// VNC-scoped visual token, and any JWT parsed without a signature check.
		if c.GetString(AuthSourceKey) != AuthSourceToken || !cfg.IsOperator(subject, email, groups) {
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "Accès réservé aux opérateurs.",
				},
			})
			c.Abort()
			return
		}

		c.Set("isOperator", true)
		c.Next()
	}
}
