package api

import (
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// Redaction of the signed-recording token from the gin access log.
//
// The content route `GET /api/v1/operator-recordings/content?token=…` carries
// its authorisation in the query string (an HMAC-SHA256 token valid 300 s,
// read-only, bound to one object key) so an HTML5 <video> element can consume
// it without an Authorization header. gin.Logger snapshots
// c.Request.URL.RawQuery BEFORE c.Next(), so the scrub MUST happen in a
// middleware mounted BEFORE gin.Logger — mounted after, the log line would
// still print the credential (the same trap the port-proxy redaction hit, see
// router.go). The handler then reads the token from the context stash.
//
// The parameter is REMOVED (not replaced by a placeholder): the guarantee
// documented in docs/audit.md is that no `?token=` reaches the logs at all.
// It is mounted unconditionally, unlike the port-proxy redaction, which is
// gated on PORT_PROXY_DOMAIN: a recordings token is a credential whenever the
// route is reachable, which is always.

const (
	// recordingsContentPath is the token-carrying content route.
	recordingsContentPath = "/api/v1/operator-recordings/content"

	// recordingsListPath is the operator listing/URL-issuance prefix. Its
	// query carries no credential today, but it is covered so a future
	// parameter cannot silently start leaking.
	recordingsListPath = "/api/v1/operator/recordings"

	// recordingsTokenStash is the gin context key under which the redaction
	// middleware stashes the ORIGINAL (URL-decoded) token value.
	recordingsTokenStash = "recordings.raw_token"
)

// isRecordingsPath reports whether path belongs to a recordings route whose
// query must never be logged with a `token` parameter.
func isRecordingsPath(path string) bool {
	return path == recordingsContentPath ||
		strings.HasPrefix(path, recordingsContentPath+"/") ||
		path == recordingsListPath ||
		strings.HasPrefix(path, recordingsListPath+"/")
}

// queryKey returns the URL-decoded parameter name of a raw query component.
// Decoding is required: `%74oken` is the same parameter as `token` for
// net/url (and therefore for gin's c.Query), so comparing the raw key would
// let the credential bypass the scrub and reach the access log.
func queryKey(part string) string {
	rawKey, _, _ := strings.Cut(part, "=")
	if decoded, err := url.QueryUnescape(rawKey); err == nil {
		return decoded
	}
	return rawKey
}

// stripQueryToken removes every `token` parameter (including a percent-encoded
// key that decodes to `token`) from a raw query string, leaving the other
// parameters (and their order) untouched. A key that merely ENDS in "token"
// (`pageToken`) is preserved.
func stripQueryToken(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if queryKey(p) == "token" {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, "&")
}

// queryToken returns the URL-decoded value of the `token` parameter of a raw
// query string, or "" when absent. It never fails: an undecodable value is
// returned as-is (the handler rejects it anyway).
func queryToken(rawQuery string) string {
	for _, p := range strings.Split(rawQuery, "&") {
		key, value, ok := strings.Cut(p, "=")
		if !ok || key == "" || queryKey(p) != "token" {
			continue
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			return decoded
		}
		return value
	}
	return ""
}

// redactRecordingsTokenMiddleware stashes the `token` query parameter of a
// recordings request on the gin context and removes it from the request URL,
// so neither gin.Logger nor any later reader of the URL can see the
// credential. Mounted BEFORE gin.Logger (see SetupRouter).
func redactRecordingsTokenMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.Request.URL.RawQuery
		if raw != "" && isRecordingsPath(c.Request.URL.Path) {
			if token := queryToken(raw); token != "" {
				c.Set(recordingsTokenStash, token)
			}
			c.Request.URL.RawQuery = stripQueryToken(raw)
		}
		c.Next()
	}
}

// recordingTokenFromRequest returns the signed recording token of the request,
// reading the stash left by redactRecordingsTokenMiddleware when the query was
// scrubbed for logging, and falling back to the raw query otherwise (a router
// built without the middleware, e.g. in a focused unit test).
func recordingTokenFromRequest(c *gin.Context) string {
	if v, ok := c.Get(recordingsTokenStash); ok {
		if token, ok := v.(string); ok {
			return token
		}
	}
	return c.Query("token")
}
