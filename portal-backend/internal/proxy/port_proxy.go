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
	RegisterPortSession(cookie string, g security.PortGrant, maxTTL, idleTTL time.Duration)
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

// abortPortProxy writes the standard backend error envelope and stops
// further processing of this request.
func abortPortProxy(c *gin.Context, status int, code, message string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
	c.Abort()
}

// PortProxyMiddleware intercepts requests whose Host matches
// "<port>-<slug>.<cfg.Domain>" and serves them as an authenticated reverse
// proxy to the owner's VM. Every other Host falls through to the normal
// portal routes (c.Next()). Must be mounted after CORS/Recovery/metrics and
// before route matching: the port proxy owns whole hostnames, not paths.
func PortProxyMiddleware(cfg PortProxyConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		port, slug, ok := parsePortHost(c.Request.Host, cfg.Domain)
		if !ok {
			c.Next()
			return
		}

		// Hijacked/long-lived application connections (WebSocket, SSE, HMR)
		// would otherwise saturate the HTTP duration histogram's DefBuckets -
		// see router.go's metricsSkipKey / skipMetrics doc comment.
		c.Set("metrics.skip", true)

		switch {
		case c.Request.URL.Path == portProxyAuthPath:
			handlePortAuth(c, cfg, port, slug)
		case c.Request.URL.Path == portProxyLogoutPath:
			handlePortLogout(c)
		case strings.HasPrefix(c.Request.URL.Path, portProxyReservedPrefix):
			abortPortProxy(c, http.StatusNotFound, "NOT_FOUND", "Unknown proxy control endpoint.")
		default:
			servePortProxy(c, cfg, port, slug)
		}
	}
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

	token := c.Query("token")
	if token == "" {
		abortPortProxy(c, http.StatusUnauthorized, "MISSING_PORT_TOKEN", "Missing access token.")
		return
	}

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

	authority.RegisterPortSession(cookieVal, grant, cfg.SessionTTL, cfg.IdleTTL)

	http.SetCookie(c.Writer, &http.Cookie{ //nolint:gosec // G124: HttpOnly/SameSite are set below; Secure is computed by secureCookie (true behind TLS/X-Forwarded-Proto), not a hardcoded false
		Name:     portSessionCookieName,
		Value:    cookieVal,
		Path:     "/",
		MaxAge:   int(cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   secureCookie(c),
		SameSite: http.SameSiteLaxMode,
		// Domain deliberately left empty: a host-only cookie is never sent
		// to <other-port>-<slug>.<domain> nor to the portal's own domain.
	})

	c.Redirect(http.StatusFound, redirectTarget(c.Query("r")))
}

// handlePortLogout revokes the caller's port-proxy session cookie.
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
		SameSite: http.SameSiteLaxMode,
	})
	c.Status(http.StatusNoContent)
}

// stripPortSessionCookie removes the proxy's own session cookie from the
// outgoing Cookie header before it reaches the VM: the application inside
// the VM has no business seeing this backend's credential.
func stripPortSessionCookie(r *http.Request) {
	cookies := r.Cookies()
	if len(cookies) == 0 {
		return
	}

	kept := make([]string, 0, len(cookies))
	for _, ck := range cookies {
		if ck.Name == portSessionCookieName {
			continue
		}
		kept = append(kept, ck.Name+"="+ck.Value)
	}

	if len(kept) == 0 {
		r.Header.Del("Cookie")
		return
	}
	r.Header.Set("Cookie", strings.Join(kept, "; "))
}

// sharedPortTransport pools keep-alive connections for same-cluster dials,
// mirroring sharedVncTransport. Plain HTTP: the whitelisted application
// ports (3000/8000/8080/8888) serve cleartext HTTP inside the VM; TLS
// termination happens at the ingress.
var sharedPortTransport = &http.Transport{
	Proxy:                 nil, // never honor HTTP_PROXY/HTTPS_PROXY env vars
	MaxIdleConnsPerHost:   32,
	IdleConnTimeout:       90 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
}

// portTransport returns the RoundTripper used to reach the VM: the pooled
// direct transport in same-cluster mode, or a per-dial tunnel-dialing
// transport in cross-cluster mode (AD-1..AD-3), exactly like the VNC path.
//
// A fresh tunnel sessionId is minted INSIDE the DialContext closure (not
// once per request/transport) so that N concurrent dials over the same
// http.Transport - which a keep-alive-pooled ReverseProxy can trigger, e.g.
// a page opening several WebSockets at once - never collide on one
// tunnel_protocol.go SessionId, which the agent protocol associates with
// exactly one TCP connection.
func portTransport(t sessionTarget, port int) http.RoundTripper {
	if getDynamicClient() != nil && getCrossClusterMode() {
		return &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				sessionID := newTunnelSessionID(t.Name)
				stream, err := DialSession(sessionID, t.IP, int64(port))
				if err != nil {
					return nil, err
				}
				return tunnelNetConn{stream}, nil
			},
		}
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
		w.WriteHeader(http.StatusBadGateway)
	}

	stripPortSessionCookie(c.Request)
	c.Request.Header.Set("X-Forwarded-Host", c.Request.Host)
	c.Request.Header.Set("X-Forwarded-Port", strconv.Itoa(hostPort))
	if secureCookie(c) {
		c.Request.Header.Set("X-Forwarded-Proto", "https")
	} else {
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
