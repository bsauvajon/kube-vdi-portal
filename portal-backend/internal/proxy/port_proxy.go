// port_proxy.go implements the application-port proxy (issue #13 / CAP-14):
// exposing an arbitrary whitelisted TCP port of a user's VMI behind
// "https://<port>-<slug>.<PORT_PROXY_DOMAIN>/", served by this same backend
// process via a Gin middleware that intercepts requests by Host, before any
// /api/v1 route matching happens.
//
// Security invariant (read before touching auth logic in this file): the
// target namespace is ALWAYS security.HashUserNamespace(grant.UserID) - the
// authenticated identity carried by the port-session cookie. The slug parsed
// out of the request's Host header is NEVER used to look a user up; it is
// only cross-checked against the authenticated grant's own slug for
// consistency. Since the slug is a one-way hash, no code path can turn an
// attacker-controlled Host into someone else's namespace.
package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"kube-vdi/backend/internal/security"
)

const (
	portSessionCookieName = "vdi_port_session"
	portProxyAuthPath     = "/__vdi/auth"
	portProxyLogoutPath   = "/__vdi/logout"
	// portProxyReservedPrefix is never proxied to the VM: it is the proxy's
	// own control surface (auth/logout), reserved regardless of what path the
	// application inside the VM happens to serve at that prefix.
	portProxyReservedPrefix = "/__vdi/"

	defaultPortProxySessionTTL = 8 * time.Hour
	defaultPortProxyIdleTTL    = 30 * time.Minute
	defaultPortProxyTokenTTL   = 60 * time.Second
)

// MetricsSkipKey is the gin context key flagging routes whose response is not
// an HTTP request in the usual sense (hijacked WebSocket, SSE): their duration
// must not be recorded by metricsMiddleware (see internal/api/router.go's
// metricsSkipKey, an alias of this constant). Defined here - the port proxy
// sets it too - so the two packages can never drift on the spelling.
const MetricsSkipKey = "metrics.skip"

// PortProxyConfig is the snapshotted configuration of the application-port
// proxy, built once in SetupRouter (like security.OperatorConfig) so every
// request sees a consistent whitelist/domain for the lifetime of the process.
type PortProxyConfig struct {
	// Domain is PORT_PROXY_DOMAIN, lowercased, without a leading dot. Empty
	// means the feature is disabled (fail-closed): the middleware is not
	// mounted and the token-minting endpoint returns 503.
	Domain     string
	Policy     security.PortPolicy
	SessionTTL time.Duration
	IdleTTL    time.Duration
	TokenTTL   time.Duration
}

// NewPortProxyConfigFromEnv reads PORT_PROXY_DOMAIN, PORT_PROXY_ALLOWED_PORTS,
// PORT_PROXY_SESSION_TTL, PORT_PROXY_IDLE_TTL and PORT_PROXY_TOKEN_TTL.
func NewPortProxyConfigFromEnv() PortProxyConfig {
	domain := strings.ToLower(strings.TrimSpace(os.Getenv("PORT_PROXY_DOMAIN")))
	domain = strings.TrimPrefix(domain, ".")

	// PORT_PROXY_DOMAIN must be a bare registrable domain ("apps.example.com").
	// A wildcard ("*.apps.example.com" - a natural mistake given the Ingress
	// wildcard host) or an un-substituted deploy placeholder would activate
	// the feature on an absurd domain: fail-closed (review follow-up) - the
	// domain is cleared, which disables the middleware AND the token-minting
	// endpoint, exactly like an unset variable. The warning keeps the
	// diagnosis visible.
	if domain != "" {
		invalid := strings.ContainsAny(domain, "* /:") || strings.Contains(domain, "__")
		if invalid {
			slog.Warn("port-proxy: PORT_PROXY_DOMAIN looks invalid; expected a bare domain like " +
				"\"apps.example.com\" - DISABLING the port-proxy (fail-closed) instead of serving an absurd domain",
				"value", domain)
			domain = ""
		}
	}

	return PortProxyConfig{
		Domain:     domain,
		Policy:     security.NewPortPolicyFromEnv(),
		SessionTTL: durationEnvOrDefault("PORT_PROXY_SESSION_TTL", defaultPortProxySessionTTL),
		IdleTTL:    durationEnvOrDefault("PORT_PROXY_IDLE_TTL", defaultPortProxyIdleTTL),
		TokenTTL:   durationEnvOrDefault("PORT_PROXY_TOKEN_TTL", defaultPortProxyTokenTTL),
	}
}

func durationEnvOrDefault(name string, def time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		slog.Warn("port-proxy: invalid duration env var, using default", "var", name, "value", raw, "default", def)
		return def
	}
	return d
}

// Enabled reports whether the application-port proxy is active. Fail-closed:
// an empty domain (the zero value, e.g. an unconfigured deployment) disables
// both the middleware (never mounted) and token minting (503).
func (c PortProxyConfig) Enabled() bool {
	return c.Domain != ""
}

// portSessionAuthority is the subset of *security.JWTVerifier the port proxy
// needs, kept as a local interface (mirroring tunnelCredentialIssuer's DI
// shape in this same package) so this package stays testable with a fake
// without importing security's concrete type into every test.
type portSessionAuthority interface {
	ValidateAndConsumePortToken(token string) (security.PortGrant, bool)
	// RegisterPortSession returns false when the bounded session store is
	// full (fail-closed capacity error); the cookie is then NOT issued.
	RegisterPortSession(cookie string, g security.PortGrant, maxTTL, idleTTL time.Duration) bool
	ValidatePortSession(cookie string) (security.PortGrant, bool)
	RevokePortSession(cookie string)
}

var (
	portAuthorityMu sync.RWMutex
	portAuthority   portSessionAuthority
)

// SetPortSessionAuthority wires the token/session store used by
// /__vdi/auth, /__vdi/logout and the application-port traffic handler.
func SetPortSessionAuthority(a portSessionAuthority) {
	portAuthorityMu.Lock()
	defer portAuthorityMu.Unlock()
	portAuthority = a
}

func getPortSessionAuthority() portSessionAuthority {
	portAuthorityMu.RLock()
	defer portAuthorityMu.RUnlock()
	return portAuthority
}

// portHostLabelRegexp validates the "<port>-<slug>" label of a port-proxy
// hostname. The port group deliberately excludes leading zeros ("08888")
// and the slug group is exactly 32 lowercase hex characters (an md5 digest,
// see security.UserHostSlug) - anything else is not a port-proxy request.
var portHostLabelRegexp = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})-([0-9a-f]{32})$`)

// parsePortHost extracts the exposed port and the user slug from a
// port-proxy hostname of the form "<port>-<32-hex-slug>.<domain>[:<tcp-port>]".
// It is deliberately strict: anything else returns ok=false and the caller
// falls back to the normal portal router. The returned slug is NEVER used to
// look a user up - only to cross-check the authenticated grant's own slug.
func parsePortHost(host, domain string) (port int, slug string, ok bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || domain == "" {
		return 0, "", false
	}

	// Strip an optional TCP port suffix. net.SplitHostPort also accepts (and
	// would mis-split) a bracketed IPv6 literal such as "[::1]:8080" - reject
	// those outright, since a port-proxy host is never one.
	if strings.HasPrefix(host, "[") {
		return 0, "", false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	// A trailing dot denotes an absolute FQDN; harmless to strip.
	host = strings.TrimSuffix(host, ".")

	suffix := "." + domain
	if !strings.HasSuffix(host, suffix) {
		return 0, "", false
	}
	label := strings.TrimSuffix(host, suffix)
	if label == "" || strings.Contains(label, ".") {
		// "a.b.<domain>" is rejected outright: an extra label is not covered
		// by a single-level wildcard TLS certificate anyway.
		return 0, "", false
	}

	m := portHostLabelRegexp.FindStringSubmatch(label)
	if m == nil {
		return 0, "", false
	}

	portNum, err := strconv.Atoi(m[1])
	if err != nil || portNum < 1 || portNum > 65535 {
		return 0, "", false
	}

	return portNum, m[2], true
}

// hostBelongsToDomain reports whether host is a STRICT SUBDOMAIN of domain
// (ends with ".<domain>"). The apex domain itself is excluded: when
// PORT_PROXY_DOMAIN == __DOMAIN__ (the "recommended" config in
// ingress.yaml, delivered by local-k3s), requests to the portal's own apex
// host must keep reaching the portal router - aborting them with 404 would
// break every /api/v1 call of the portal (review follow-up). Only hosts
// strictly under the domain that do not parse as "<port>-<32hex>" are
// answered 404 by this middleware; the apex is let through to c.Next().
func hostBelongsToDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || domain == "" {
		return false
	}
	// Match parsePortHost's normalization: strip TCP port, then FQDN dot.
	if strings.HasPrefix(host, "[") {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return strings.HasSuffix(host, "."+domain)
}

// abortPortProxy writes the standard backend error envelope and stops
// further processing of this request.
func abortPortProxy(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
	c.Abort()
}

// PortProxyMiddleware intercepts requests whose Host matches
// "<port>-<slug>.<cfg.Domain>" and serves them as an authenticated reverse
// proxy to the owner's VM. A Host under cfg.Domain that does NOT parse
// (spoofed or unknown application host) is answered with 404 right here: the
// production Ingress routes the whole "*.<cfg.Domain>" wildcard to this
// backend, so letting such requests fall through would expose the portal
// router (/metrics, /api/v1/internal/*, /api/v1/operator/*) on application
// hosts. Only hosts OUTSIDE cfg.Domain (the portal's own) fall through to
// the normal portal routes (c.Next()). Must be mounted after CORS/Recovery/
// metrics and before route matching: the port proxy owns whole hostnames,
// not paths.
func PortProxyMiddleware(cfg PortProxyConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		port, slug, ok := parsePortHost(c.Request.Host, cfg.Domain)
		if !ok {
			if hostBelongsToDomain(c.Request.Host, cfg.Domain) {
				abortPortProxy(c, http.StatusNotFound, "NOT_FOUND", "Unknown application host.")
				return
			}
			c.Next()
			return
		}

		// Metrics exclusion ONLY for hijacked/long-lived application
		// connections (WebSocket, SSE, HMR), which would otherwise saturate
		// the HTTP duration histogram's DefBuckets. Deliberately NOT set for
		// plain HTTP (401/403/502/... proxied responses): those are real HTTP
		// requests whose status codes and rates are the observable surface -
		// hiding them from Prometheus would blind the dashboards exactly
		// where the proxy refuses traffic (review follow-up).
		if c.IsWebsocket() {
			c.Set(MetricsSkipKey, true)
		}

		switch {
		case c.Request.URL.Path == portProxyAuthPath:
			handlePortAuth(c, cfg, port, slug)
		case c.Request.URL.Path == portProxyLogoutPath:
			if c.Request.Method != http.MethodPost {
				abortPortProxy(c, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Logout requires POST.")
				return
			}
			handlePortLogout(c)
		case strings.HasPrefix(c.Request.URL.Path, portProxyReservedPrefix):
			abortPortProxy(c, http.StatusNotFound, "NOT_FOUND", "Unknown proxy control endpoint.")
		default:
			servePortProxy(c, cfg, port, slug)
		}
	}
}

// RedactPortAuthMiddleware is the exported wrapper used by internal/api's
// router (mounted BEFORE gin.Logger, see there). Scrubs the single-use
// token out of /__vdi/auth's URL so it never reaches the access log.
func RedactPortAuthMiddleware() gin.HandlerFunc {
	return redactPortAuthMiddleware()
}

// portAuthRawQueryStash is the gin context key under which
// redactPortAuthMiddleware stashes the ORIGINAL RawQuery of a /__vdi/auth
// request, so handlePortAuth can still read the real token after the
// request URL has been scrubbed for logging.
const portAuthRawQueryStash = "port_proxy.raw_query"

// redactPortAuthMiddleware scrubs the single-use token out of
// /__vdi/auth's URL BEFORE gin.Logger runs (CAP-14 review follow-up:
// gin.Logger snapshots RawQuery before c.Next(), so redacting later has no
// effect on the log line). The original query is stashed on the context
// for handlePortAuth; other paths pass through untouched.
func redactPortAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == portProxyAuthPath && strings.Contains(c.Request.URL.RawQuery, "token=") {
			c.Set(portAuthRawQueryStash, c.Request.URL.RawQuery)
			c.Request.URL.RawQuery = redactPortAuthQuery(c.Request.URL.RawQuery)
		}
		c.Next()
	}
}

// redactPortAuthQuery rewrites the RawQuery of a /__vdi/auth request so the
// single-use token never reaches the access log: every query parameter is
// preserved except "token", replaced by "REDACTED".
func redactPortAuthQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	changed := false
	for i, p := range parts {
		if key, _, ok := strings.Cut(p, "="); ok && key == "token" {
			parts[i] = "token=REDACTED"
			changed = true
		}
	}
	if !changed {
		return rawQuery
	}
	return strings.Join(parts, "&")
}

// extractQueryParam reads a single parameter out of a raw query string
// (URL-decoded). Used on the stashed original query, whose key order and
// encoding match what the client sent.
func extractQueryParam(rawQuery, key string) string {
	for _, p := range strings.Split(rawQuery, "&") {
		if k, v, ok := strings.Cut(p, "="); ok && k == key {
			if u, err := url.QueryUnescape(v); err == nil {
				return u
			}
			return v
		}
	}
	return ""
}

// secureCookie reports whether the connection reaching this handler is
// HTTPS, so the port-session cookie's Secure flag matches reality even
// though TLS terminates at the ingress, one hop upstream of this process.
func secureCookie(c *gin.Context) bool {
	return c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https"
}

// redirectTarget validates the "r" query parameter of /__vdi/auth as a
// same-origin relative path, to prevent it being used as an open redirect.
// Only a value starting with "/" and not "//" or "/\" is accepted.
// Review follow-up hardening: control characters (\r, \n - header injection
// and parser confusion) are rejected, and so are targets under the proxy's
// own reserved /__vdi/ prefix (an attacker-supplied r=/__vdi/auth would
// otherwise loop back into the control surface).
func redirectTarget(raw string) string {
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		return "/"
	}
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return "/"
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	if strings.HasPrefix(raw, portProxyReservedPrefix) {
		return "/"
	}
	return raw
}

// handlePortAuth exchanges a single-use port token (minted by
// POST /api/v1/vdi-sessions/:id/port-token) for a multi-use session cookie,
// then redirects into the application (D2).
func handlePortAuth(c *gin.Context, cfg PortProxyConfig, hostPort int, hostSlug string) {
	authority := getPortSessionAuthority()
	if authority == nil {
		abortPortProxy(c, http.StatusServiceUnavailable, "PORT_PROXY_NOT_CONFIGURED", "The application-port proxy is not available.")
		return
	}

	token := ""
	if v, ok := c.Get(portAuthRawQueryStash); ok {
		// The redactPortAuthMiddleware (mounted BEFORE gin.Logger) scrubbed
		// the URL for logging; read the original query it stashed.
		if raw, ok := v.(string); ok {
			token = extractQueryParam(raw, "token")
		}
	}
	if token == "" {
		token = extractQueryParam(c.Request.URL.RawQuery, "token")
	}
	rParam := c.Query("r")
	if token == "" {
		// Non-browser clients (scripts, the e2e suite) can avoid putting the
		// single-use token in the URL - where ingress access logs would carry
		// it - by sending it as "Authorization: Bearer <token>" instead.
		if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	if token == "" {
		abortPortProxy(c, http.StatusUnauthorized, "MISSING_PORT_TOKEN", "Missing access token.")
		return
	}
	// Consume-then-redact: gin.Logger (and metrics) run after the middleware
	// chain and read c.Request.URL, so removing the token from the query here
	// keeps the single-use credential out of the backend's own access logs.
	// Upstream (ingress) access logs still see the URL once - documented as a
	// known limitation in docs/usage/usage.md; use the Bearer form to avoid it.
	c.Request.URL.RawQuery = redactPortAuthQuery(c.Request.URL.RawQuery)

	grant, ok := authority.ValidateAndConsumePortToken(token)
	if !ok {
		abortPortProxy(c, http.StatusUnauthorized, "INVALID_PORT_TOKEN", "This access link is invalid or has expired. Reopen it from the portal.")
		return
	}

	if security.UserHostSlug(grant.UserID) != hostSlug {
		abortPortProxy(c, http.StatusForbidden, "FORBIDDEN", "This access link does not belong to this host.")
		return
	}
	if grant.Port != hostPort {
		abortPortProxy(c, http.StatusForbidden, "PORT_MISMATCH", "This access link is not valid for this port.")
		return
	}
	if !cfg.Policy.IsAllowed(hostPort) {
		abortPortProxy(c, http.StatusForbidden, "PORT_NOT_ALLOWED", "This port is not exposable.")
		return
	}

	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		abortPortProxy(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate the session cookie.")
		return
	}
	cookieVal := hex.EncodeToString(b[:])

	if !authority.RegisterPortSession(cookieVal, grant, cfg.SessionTTL, cfg.IdleTTL) {
		// Bounded session store full (fail-closed): do not issue a cookie the
		// backend would then reject on every subsequent request.
		abortPortProxy(c, http.StatusServiceUnavailable, "PORT_PROXY_STORE_FULL", "Too many active application sessions, try again in a few minutes.")
		return
	}

	http.SetCookie(c.Writer, &http.Cookie{ //nolint:gosec // G124: HttpOnly/SameSite are set below; Secure is computed by secureCookie (true behind TLS/X-Forwarded-Proto), not a hardcoded false
		Name:     portSessionCookieName,
		Value:    cookieVal,
		Path:     "/",
		MaxAge:   int(cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   secureCookie(c),
		// Strict, not Lax: the slug (md5 of the user ID) is computable, so a
		// Lax cookie would ride along on an attacker-initiated top-level
		// navigation and fire authenticated GETs at the victim's app. The
		// /__vdi/auth exchange itself never needs the cookie, so Strict costs
		// nothing here.
		SameSite: http.SameSiteStrictMode,
		// Domain deliberately left empty: a host-only cookie is never sent
		// to <other-port>-<slug>.<domain> nor to the portal's own domain.
	})

	c.Redirect(http.StatusFound, redirectTarget(rParam))
}

// handlePortLogout revokes the caller's port-proxy session cookie. POST-only
// (enforced in PortProxyMiddleware): SameSite=Strict already blocks most
// cross-site triggers, but a GET logout would still be CSRF-able via
// top-level navigations from other same-site subdomains.
func handlePortLogout(c *gin.Context) {
	authority := getPortSessionAuthority()
	if cookie, err := c.Request.Cookie(portSessionCookieName); err == nil && authority != nil {
		authority.RevokePortSession(cookie.Value)
	}
	http.SetCookie(c.Writer, &http.Cookie{ //nolint:gosec // G124: HttpOnly/SameSite are set below; Secure is computed by secureCookie (true behind TLS/X-Forwarded-Proto), not a hardcoded false
		Name:     portSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secureCookie(c),
		// Matches the session cookie issued by handlePortAuth (Strict).
		SameSite: http.SameSiteStrictMode,
	})
	c.Status(http.StatusNoContent)
}

// stripPortSessionCookie removes the proxy's own session cookie from the
// outgoing Cookie header before it reaches the VM: the application inside
// the VM has no business seeing this backend's credential.
//
// The removal is textual (the exact "name=" prefix inside the raw header)
// instead of rebuilding the header from r.Cookies(): the net/http parser
// drops cookies it cannot parse (and loses quoting on values), so a rebuild
// would silently delete cookies the application legitimately expects.
// The "name=" prefix cannot over-match: another cookie named
// "vdi_port_session_extra" does not start with "vdi_port_session=".
func stripPortSessionCookie(r *http.Request) {
	const pair = portSessionCookieName + "="
	raw := r.Header.Get("Cookie")
	if raw == "" || !strings.Contains(raw, pair) {
		return
	}

	var kept []string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == pair || strings.HasPrefix(part, pair) {
			continue // the proxy's own credential never reaches the VM
		}
		kept = append(kept, part)
	}

	switch len(kept) {
	case 0:
		r.Header.Del("Cookie")
	default:
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// sharedPortTransport pools keep-alive connections for same-cluster dials,
// mirroring sharedVncTransport. Plain HTTP: the whitelisted application
// ports (3000/8000/8080/8888) serve cleartext HTTP inside the VM; TLS
// termination happens at the ingress.
//
// DialContext with a 5s timeout (review follow-up): the default dialer
// blocks on the kernel's TCP SYN retransmit timeout (~2 min) when the VM
// is unreachable - without it, a page hitting a dead VM holds its request
// goroutine for minutes instead of failing fast into the 502 path. (The
// cross-cluster tunnel path is already bounded by DialSession's
// dialResponseTimeout.)
var sharedPortTransport = &http.Transport{
	Proxy:               nil, // never honor HTTP_PROXY/HTTPS_PROXY env vars
	MaxIdleConnsPerHost: 32,
	IdleConnTimeout:     90 * time.Second,
	DialContext: (&net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext,
	// 60s (not 30s): SSE/long-poll endpoints emit their headers only with the
	// first event, which can legitimately take tens of seconds; a tighter cap
	// turned their first hit into a 502.
	ResponseHeaderTimeout: 60 * time.Second,
}

// tunnelTransportCache pools cross-cluster tunnel transports by (session,
// port). An earlier version built a fresh http.Transport per request - never
// closed, no IdleConnTimeout - so every sub-request leaked one idle TCP
// connection on the agent plus one tunnelStream registered server-side,
// proportionally to traffic. The sessionId is minted per-dial inside
// DialContext (see portTransport), so a cached transport is both safe
// (concurrent dials never collide on a tunnel SessionId) and reusable across
// the requests of one page/app. IdleConnTimeout closes and removes pooled
// conns after 90s of inactivity, which releases the tunnelStream and the
// agent-side TCP conn; CloseIdleConnections on eviction handles entries whose
// last transport use predates the sweep.
type tunnelTransportKey struct {
	namespace string
	session   string
	ip        string
	port      int
}

var tunnelTransports = struct {
	sync.Mutex
	entries map[tunnelTransportKey]*http.Transport
	lastUse map[tunnelTransportKey]time.Time
}{
	entries: make(map[tunnelTransportKey]*http.Transport),
	lastUse: make(map[tunnelTransportKey]time.Time),
}

// tunnelTransportIdleEviction: entries unused for this long are evicted from
// the cache and their pooled idle connections closed.
const tunnelTransportIdleEviction = 10 * time.Minute

func getTunnelTransport(t sessionTarget, port int) *http.Transport {
	// Cache key includes the target IP (review follow-up): after a VM
	// restart the session gets a NEW IP; without it in the key, a cached
	// entry would keep dialing the old address indefinitely (possibly
	// recycled to another VM). Keying on (namespace, session, port, IP)
	// naturally creates a fresh transport for the new address, while the
	// idle-eviction sweep below reaps the stale entry.
	key := tunnelTransportKey{namespace: t.Namespace, session: t.Name, ip: t.IP, port: port}
	now := time.Now()

	tunnelTransports.Lock()
	// Eviction sweep runs on EVERY access (hit or miss, review follow-up):
	// swept only on miss, a hot cache would never release dead entries (a
	// VM-gone IP keeps its transport alive indefinitely) and the map would
	// grow without bound. The sweep is O(n) over the map, cheap at this
	// scale (one entry per active session/port).
	for k, last := range tunnelTransports.lastUse {
		if now.Sub(last) <= tunnelTransportIdleEviction {
			continue
		}
		if old, ok := tunnelTransports.entries[k]; ok {
			old.CloseIdleConnections()
		}
		delete(tunnelTransports.entries, k)
		delete(tunnelTransports.lastUse, k)
	}
	if tr, ok := tunnelTransports.entries[key]; ok {
		tunnelTransports.lastUse[key] = now
		tunnelTransports.Unlock()
		return tr
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Per-dial sessionId: N concurrent dials over the same cached
			// http.Transport never collide on one tunnel SessionId, which
			// the agent protocol associates with exactly one TCP connection.
			// (Bound: DialSession already caps the wait at
			// dialResponseTimeout=10s; no extra context deadline needed -
			// the agent answers DIAL_RESP/failed promptly.)
			sessionID := newTunnelSessionID(t.Name)
			stream, err := DialSession(sessionID, t.IP, int64(port))
			if err != nil {
				return nil, err
			}
			return tunnelNetConn{stream}, nil
		},
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	tunnelTransports.entries[key] = tr
	tunnelTransports.lastUse[key] = now
	tunnelTransports.Unlock()
	return tr
}

// portTransport returns the RoundTripper used to reach the VM: the pooled
// direct transport in same-cluster mode, or a cached per-(session, port)
// tunnel-dialing transport in cross-cluster mode (AD-1..AD-3), exactly like
// the VNC path.
//
// A fresh tunnel sessionId is minted INSIDE the DialContext closure (not
// once per request/transport) so that N concurrent dials over the same
// http.Transport - which a keep-alive-pooled ReverseProxy can trigger, e.g.
// a page opening several WebSockets at once - never collide on one
// tunnel_protocol.go SessionId, which the agent protocol associates with
// exactly one TCP connection.
func portTransport(t sessionTarget, port int) http.RoundTripper {
	if getDynamicClient() != nil && getCrossClusterMode() {
		return getTunnelTransport(t, port)
	}
	return sharedPortTransport
}

// servePortProxy authenticates the application-port session cookie and
// reverse-proxies both HTTP and WebSocket traffic to the owner's VM.
func servePortProxy(c *gin.Context, cfg PortProxyConfig, hostPort int, hostSlug string) {
	if !cfg.Policy.IsAllowed(hostPort) {
		abortPortProxy(c, http.StatusForbidden, "PORT_NOT_ALLOWED", "This port is not exposable.")
		return
	}

	authority := getPortSessionAuthority()
	if authority == nil {
		abortPortProxy(c, http.StatusServiceUnavailable, "PORT_PROXY_NOT_CONFIGURED", "The application-port proxy is not available.")
		return
	}

	cookie, err := c.Request.Cookie(portSessionCookieName)
	if err != nil || cookie.Value == "" {
		abortPortProxy(c, http.StatusUnauthorized, "PORT_SESSION_REQUIRED", "No active session for this application. Reopen it from the portal.")
		return
	}

	grant, ok := authority.ValidatePortSession(cookie.Value)
	if !ok {
		abortPortProxy(c, http.StatusUnauthorized, "PORT_SESSION_EXPIRED", "Your session for this application has expired. Reopen it from the portal.")
		return
	}

	// Isolation invariant: the slug/port in the Host are only cross-checked
	// against the authenticated grant, never used to resolve anything.
	if security.UserHostSlug(grant.UserID) != hostSlug {
		abortPortProxy(c, http.StatusForbidden, "FORBIDDEN", "This session does not belong to this host.")
		return
	}
	if grant.Port != hostPort {
		abortPortProxy(c, http.StatusForbidden, "PORT_MISMATCH", "This session is not valid for this port.")
		return
	}

	// Audit trace (review follow-up): one log per authenticated proxy
	// request carries who/what/where - user, session, VM port - and never
	// the cookie value or any token. Combined with the 401/403 rejection
	// lines now visible in metrics, this gives exploitability-level
	// traceability for the application-port surface.
	slog.Info("port-proxy: request",
		"user", grant.UserID, "session", grant.SessionID, "port", hostPort,
		"method", c.Request.Method, "path", c.Request.URL.Path)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	target, err := resolveSessionTarget(ctx, grant.UserID, grant.SessionID)
	cancel()
	if err != nil {
		switch {
		case errors.Is(err, errSessionNotFound):
			abortPortProxy(c, http.StatusNotFound, "SESSION_NOT_FOUND", "The VDI session no longer exists.")
		case errors.Is(err, errSessionForbidden):
			abortPortProxy(c, http.StatusForbidden, "FORBIDDEN", "You are not authorized to access this VDI session.")
		case errors.Is(err, errSessionNotRunning):
			abortPortProxy(c, http.StatusServiceUnavailable, "SESSION_NOT_RUNNING", "The VDI session is not currently running.")
		case errors.Is(err, errSessionNoIP):
			abortPortProxy(c, http.StatusServiceUnavailable, "VM_IP_NOT_FOUND", "The VDI session VM IP address has not been resolved yet.")
		default:
			abortPortProxy(c, http.StatusInternalServerError, "KUBERNETES_API_ERROR", "Error retrieving the session.")
		}
		return
	}

	targetURL := &url.URL{Scheme: "http", Host: net.JoinHostPort(target.IP, strconv.Itoa(hostPort))}
	rp := httputil.NewSingleHostReverseProxy(targetURL)
	rp.Transport = portTransport(target, hostPort)
	rp.FlushInterval = -1 // stream immediately: SSE, logs, HMR
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		slog.Error("port-proxy: dial/transport error", "error", err, "port", hostPort, "path", r.URL.Path)
		// 504 (gateway timeout) when the VM accepted the dial but never sent
		// response headers - a hung application; 502 for everything else
		// (connection refused, no listener, tunnel failure). A body at all is
		// an improvement over the previous bare WriteHeader: the blank page
		// gave the user nothing to act on. The two most common cases get an
		// actionable message.
		msg := "The application does not answer on this port. Check that it is running and listening on this port inside the VM."
		status := http.StatusBadGateway
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			status = http.StatusGatewayTimeout
			msg = "The application accepted the connection but did not answer in time."
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(msg + "\n"))
	}
	// Rewrite absolute Location (and canonical Location-form Content-Location)
	// response headers: the app sees Host = "<ip>:<port>" (rewritten below),
	// so a redirect it builds from Host would leak the VM's internal address
	// and break navigation. An intra-app redirect is rewritten to a
	// path-only URI; cross-host redirects are left untouched. The host
	// comparison (review follow-up) covers ALL absolute forms the app can
	// emit: "http://<ip>:<port>" AND "http://<ip>" (implicit port 80) AND
	// "https://..." schemes - anything whose host equals the target IP (or
	// the full ip:port target) is internal and must not reach the browser.
	rp.ModifyResponse = func(resp *http.Response) error {
		for _, hdr := range []string{"Location", "Content-Location"} {
			loc := resp.Header.Get(hdr)
			if loc == "" {
				continue
			}
			u, err := url.Parse(loc)
			if err != nil || !u.IsAbs() || u.Host == "" {
				continue
			}
			if u.Hostname() == target.IP && (u.Port() == "" || u.Port() == strconv.Itoa(hostPort)) {
				resp.Header.Set(hdr, u.RequestURI())
			}
		}
		return nil
	}

	// Defense-in-depth (review suggestion): SameSite=Strict is the primary
	// CSWSH boundary; additionally refuse cross-origin WebSocket upgrades
	// when the browser sent an Origin header (Origin host must equal the
	// application host). Non-browser clients (no Origin) are unaffected.
	// Must run BEFORE the Host rewrite below.
	if c.IsWebsocket() {
		if origin := c.GetHeader("Origin"); origin != "" {
			if u, err := url.Parse(origin); err == nil && u.Host != "" && u.Host != c.Request.Host {
				abortPortProxy(c, http.StatusForbidden, "FORBIDDEN_ORIGIN", "Cross-origin WebSocket connections are not allowed.")
				return
			}
		}
	}

	stripPortSessionCookie(c.Request)
	c.Request.Header.Set("X-Forwarded-Host", c.Request.Host)
	// X-Forwarded-Port is conventionally the port the CLIENT connected to
	// (the ingress's 443/80), not the VM's internal application port - apps
	// building absolute URLs from it would otherwise emit "https://host:8888".
	if secureCookie(c) {
		c.Request.Header.Set("X-Forwarded-Port", "443")
		c.Request.Header.Set("X-Forwarded-Proto", "https")
	} else {
		c.Request.Header.Set("X-Forwarded-Port", "80")
		c.Request.Header.Set("X-Forwarded-Proto", "http")
	}
	c.Request.Host = targetURL.Host

	// No route is registered for application-host paths, so the gin engine
	// pre-sets its NoRoute status (404, see serveError) before this middleware
	// runs. A WebSocket upgrade hijacks the connection and writes the 101
	// straight onto it - never through gin's writer - so without this hint
	// every successful WS request would be *logged* as 404. Hinting the
	// writer is safe: gin's WriteHeader only records the status (WriteHeaderNow
	// is what flushes bytes), so the Hijack() inside ReverseProxy still works.
	if c.IsWebsocket() {
		c.Writer.WriteHeader(http.StatusSwitchingProtocols)
	}

	// rp.ServeHTTP needs c.Writer directly (not wrapped, unlike the VNC
	// path's plainResponseWriter): ReverseProxy requires the ResponseWriter
	// to implement http.Hijacker to handle a 101 Switching Protocols
	// (WebSocket) upgrade, which gin.ResponseWriter does but a wrapper
	// struct embedding only http.ResponseWriter would not.
	rp.ServeHTTP(c.Writer, c.Request)
}
