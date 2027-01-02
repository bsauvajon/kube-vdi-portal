package api

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/internal/proxy"
	"kube-vdi/backend/internal/security"
)

// parseAllowedOrigins builds an allowlist from a comma-separated env var.
// Always includes the two dev-server origins: http://localhost:5173 for the
// user portal and http://localhost:5174 for the operator console.
func parseAllowedOrigins(raw string) map[string]bool {
	origins := map[string]bool{
		"http://localhost:5173": true,
		"http://localhost:5174": true,
	}
	for _, o := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(o); s != "" {
			origins[s] = true
		}
	}
	return origins
}

// configureTrustedProxies sets Gin's trusted-proxy list from TRUSTED_PROXIES
// (comma-separated IPs/CIDRs of the ingress/LB in front of the backend).
// SNDS imputability requires the logged `ip` to be unforgeable: with Gin's
// default (trust all) any client reaching the backend directly can spoof its
// IP via X-Forwarded-For. Fail-safe default: when TRUSTED_PROXIES is unset,
// trust NO proxy (ClientIP returns RemoteAddr — the connecting peer, never
// spoofable, but the LB address when behind one). Deployments behind an LB
// MUST set TRUSTED_PROXIES so the real client IP is logged. An invalid value
// falls back to trust-none rather than trust-all.
func configureTrustedProxies(r *gin.Engine) {
	raw := strings.TrimSpace(os.Getenv("TRUSTED_PROXIES"))
	if raw == "" {
		if err := r.SetTrustedProxies(nil); err != nil {
			log.Printf("audit: failed to disable trusted proxies: %v", err)
		}
		return
	}
	var proxies []string
	for _, p := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(p); s != "" {
			proxies = append(proxies, s)
		}
	}
	if err := r.SetTrustedProxies(proxies); err != nil {
		log.Printf("audit: invalid TRUSTED_PROXIES %q: %v — trusting no proxy (spoof-safe, RemoteAddr)", raw, err)
		if err2 := r.SetTrustedProxies(nil); err2 != nil {
			log.Printf("audit: failed to disable trusted proxies: %v", err2)
		}
	}
}

// TokenVerifier holds the OIDC token verifier instance.
var TokenVerifier *security.JWTVerifier

// CrossClusterModeEnabled reports whether the cross-cluster VNC tunnel
// (AD-1) is active for this deployment. It gates tunnel route registration
// here, tunnel-server/credential-issuer startup in cmd/server/main.go, and
// the NetworkPolicy ingress selector in k8s.go — all three must stay in
// sync (Task 7).
func CrossClusterModeEnabled() bool {
	return os.Getenv("CROSS_CLUSTER_MODE") == "true"
}

// metricsSkipKey marks routes whose response is not an HTTP request in the
// usual sense: hijacked WebSocket (VNC) and SSE (build/batch job logs)
// handlers only return when the connection closes, so their durations are
// minutes-to-hours long and would saturate the histogram's DefBuckets (max
// 10s) - see the review of the Chantier 4 PR. Aliased from proxy.MetricsSkipKey
// so the port-proxy middleware and this package share one spelling.
const metricsSkipKey = proxy.MetricsSkipKey

// skipMetrics flags a route so metricsMiddleware does not record it.
func skipMetrics() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(metricsSkipKey, true)
		c.Next()
	}
}

// metricsMiddleware records vdi_http_requests_total/vdi_http_request_duration_seconds
// for every request. It uses c.FullPath() (the matched route *template*, e.g.
// "/api/v1/vdi-sessions/:id"), never the raw request path — the raw path
// carries unbounded-cardinality session/user IDs that would blow up
// Prometheus's label cardinality. c.FullPath() is empty until Gin resolves a
// route, which also covers the true-404 case, so both map to "unmatched".
//
// The post-Next() block runs in a defer so a handler panic - recovered by
// gin.Recovery(), which is registered AFTER this middleware and therefore
// sets the 500 status before this defer reads it - still gets counted.
// Without the defer, the block after c.Next() never runs on a panic and the
// request vanishes from vdi_http_requests_total.
func metricsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()

		defer func() {
			route := c.FullPath()
			if route == "" {
				route = "unmatched"
			}
			// Self-scrape exclusion: the middleware would otherwise count
			// every /metrics scrape in vdi_http_requests_total, inflating it
			// by one series every scrape interval.
			if route == "/metrics" {
				return
			}
			// Hijacked/streaming routes (see skipMetrics) are excluded.
			if c.GetBool(metricsSkipKey) {
				return
			}
			code := strconv.Itoa(c.Writer.Status())
			metrics.ObserveHTTPRequest(c.Request.Method, route, code, time.Since(start).Seconds())
		}()
	}
}

// metricsHandlerCache memoizes the promhttp handler: HandlerFor rebuilds the
// (small) handler chain on every call, and a scrape every 15s does not need
// a fresh allocation each time. The registry pointer is versioned so that
// metrics.Reset() in tests - which replaces the Registry var - is always
// reflected by the next request.
var metricsHandlerCache struct {
	sync.Mutex
	registry *prometheus.Registry
	handler  http.Handler
}

func metricsHandler() http.Handler {
	metricsHandlerCache.Lock()
	defer metricsHandlerCache.Unlock()
	if metricsHandlerCache.handler == nil || metricsHandlerCache.registry != metrics.Registry {
		metricsHandlerCache.registry = metrics.Registry
		metricsHandlerCache.handler = promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{})
	}
	return metricsHandlerCache.handler
}

// SetupRouter initializes and configures the Gin routing engine.
func SetupRouter() *gin.Engine {
	// Initialize proxy variables to avoid import cycle
	proxy.SetDynamicClient(DynamicClient)
	proxy.SetGetMockSession(func(namespace, name string) (map[string]interface{}, bool) {
		store.mu.RLock()
		defer store.mu.RUnlock()
		sess, exists := store.sessions[namespace+"/"+name]
		return sess, exists
	})

	// Initialize OIDC JWT Verifier
	jwksURL := os.Getenv("OIDC_JWKS_URL")
	issuer := os.Getenv("OIDC_ISSUER")
	audience := os.Getenv("OIDC_AUDIENCE")
	localMode := os.Getenv("VDI_LOCAL_MODE") == "true" || os.Getenv("OIDC_LOCAL_MODE") == "true" || jwksURL == ""
	TokenVerifier = security.NewJWTVerifier(jwksURL, issuer, audience, localMode)

	allowedOrigins := parseAllowedOrigins(os.Getenv("PORTAL_ALLOWED_ORIGINS"))
	// Snapshotted here, like allowedOrigins: tests that change the operator
	// allowlists must rebuild the router for the change to take effect.
	operatorCfg := security.NewOperatorConfigFromEnv()

	// Application-port proxy (issue #13 / CAP-14). Snapshotted the same way,
	// so GeneratePortAccessToken/GetPortProxyConfig and the proxy middleware
	// always agree on the same domain/whitelist for the process lifetime.
	portProxyCfg := proxy.NewPortProxyConfigFromEnv()
	PortProxyDomain = portProxyCfg.Domain
	PortProxyPolicy = portProxyCfg.Policy
	PortProxyTokenTTL = portProxyCfg.TokenTTL
	// gin.New() + explicit middleware order instead of gin.Default():
	// metricsMiddleware must run OUTSIDE gin.Recovery so that on a handler
	// panic Recovery sets the 500 status BEFORE the middleware's deferred
	// post-Next() block reads it - otherwise panicked requests would be
	// counted as 200 (or not at all).
	r := gin.New()
	// SNDS imputability: the audited `ip` must not be spoofable via
	// X-Forwarded-For — trust only the configured ingress/LB (or none).
	configureTrustedProxies(r)
	r.Use(metricsMiddleware())
	r.Use(auditMiddleware(GetAuditWriter()))
	// Redact the single-use /__vdi/auth token from the access log (CAP-14
	// review fix, follow-up of the follow-up): gin.Logger snapshots
	// c.Request.URL.RawQuery BEFORE c.Next(), so this middleware MUST be
	// mounted BEFORE gin.Logger - mounted after, the redaction had no
	// effect on the log line (caught by the reviewer's second pass). The
	// handler still receives the original query via the context stash.
	if portProxyCfg.Enabled() {
		r.Use(proxy.RedactPortAuthMiddleware())
	}
	// Chantier 3 (F1): the signed recording token is a 300 s read credential
	// carried in the query string. Unconditional, unlike the port-proxy
	// redaction above: the route is always mounted, so the leak would always
	// exist. The handler reads the token from the stash this middleware sets.
	r.Use(redactRecordingsTokenMiddleware())
	r.Use(gin.Logger())
	r.Use(gin.Recovery())

	// Application-port proxy (issue #13 / CAP-14): owns whole hostnames, not
	// paths ("<port>-<slug>.<PORT_PROXY_DOMAIN>"), so it must run before any
	// /api/v1 route matching. It is mounted BEFORE the CORS middleware: the
	// CORS handler would otherwise (a) short-circuit every OPTIONS to the
	// portal's 204 - breaking preflights between two exposed application
	// ports, which are cross-origin to each other - and (b) stamp
	// Access-Control-Allow-* onto proxied responses, duplicating the
	// application's own CORS headers (two Allow-Origin values => the browser
	// rejects the whole response). The port proxy answers portal-host requests
	// with c.Next(), so the CORS middleware still runs for the portal itself.
	// It falls through (c.Next()) for the portal's own Host, so mounting it
	// unconditionally would be harmless, but it is gated on Enabled() anyway:
	// fail-closed when PORT_PROXY_DOMAIN is unset.
	if portProxyCfg.Enabled() {
		proxy.SetPortSessionAuthority(TokenVerifier)
		r.Use(proxy.PortProxyMiddleware(portProxyCfg))
	}

	// CORS Middleware
	r.Use(func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")
		if origin != "" && allowedOrigins[origin] {
			c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
			c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, accept, origin, Cache-Control, X-Requested-With, X-User-Id")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE, PATCH")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}

		c.Next()
	})

	// Health Check Group
	r.GET("/api/v1/health", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"status":    "UP",
			"message":   "Kube-VDI API Server is running",
			"timestamp": time.Now().Format(time.RFC3339),
		})
	})

	// Prometheus scrape endpoint. Unauthenticated by design, like /health:
	// it carries no per-user data (only aggregate KPI counters/histograms),
	// and OIDC-gating it would require distributing a token to Prometheus
	// itself. Access is instead bounded at the network layer — see
	// deploy/production/networkpolicy.yaml's allow-prometheus-scrape rule —
	// and docs/observability.md documents this posture.
	//
	// The handler is memoized (metricsHandler) and rebuilt only when
	// metrics.Reset() swaps the Registry in tests.
	r.GET("/metrics", func(c *gin.Context) {
		metricsHandler().ServeHTTP(c.Writer, c.Request)
	})

	// VDI Group
	v1 := r.Group("/api/v1")
	{
		// Public / internally authenticated routes (no OIDC token required)
		v1.POST("/vdi-sessions/:id/heartbeat", HeartbeatVdiSession)
		v1.GET("/transfers/:id/download", StreamTransferDownload)

		// Guest-VM agent routes (Story 2.6): the per-VM kube-vdi-agent,
		// not a browser or the workload-agent, is the caller here.
		// Unlike the internal/tunnel/* routes below, these are NOT
		// trusted by network position alone — guest VMs are mutually
		// untrusted within a namespace's zero-trust model, so each
		// request must prove possession of that specific VM's own
		// per-session credential (Task 3), checked inside the handlers.
		v1.POST("/internal/agent/heartbeat", HandleAgentHeartbeat)
		v1.POST("/internal/agent/token", HandleAgentToken)
		// Chantier 3: segment upload from the per-VM guest agent. Same
		// per-session credential as the heartbeat (checked inside the
		// handler); the body is the raw MP4 stream.
		v1.POST("/internal/agent/recordings", HandleAgentRecordingUpload)
		// Unauthenticated by design: fetched by cloud-init before the
		// guest agent has any credential of its own.
		v1.GET("/internal/agent/binary", HandleAgentBinaryDownload)

		// Cross-cluster VNC tunnel routes (AD-1..AD-7): the
		// kube-vdi-workload-agent, not a browser, is the caller here, so
		// these are trusted by network position like the routes above, not
		// by OIDC. /connect itself is additionally protected by the agent's
		// own rotating credential (Task 3), checked inside
		// HandleTunnelConnect.
		if CrossClusterModeEnabled() {
			v1.POST("/internal/tunnel/token", proxy.HandleTunnelToken)
			v1.GET("/internal/tunnel/connect", proxy.HandleTunnelConnect)
		}

		// Git credential introspection (CAP-25, §2.8): the accroche point for
		// a future git remote to validate a presented token, trusted by
		// network position like the tunnel routes above. Off by default - it
		// is an availability oracle for a bearer token.
		if GitCredentialIntrospectionEnabled() {
			v1.POST("/internal/git-credential/introspect", IntrospectGitCredential)
		}

		// Stream-authenticated routes (uses dedicated StreamAuthMiddleware).
		// Both log streams are SSE: the handler returns only when the client
		// disconnects, so they are excluded from HTTP duration metrics
		// (skipMetrics) to keep the histogram's DefBuckets meaningful.
		v1.GET("/custom-images/:id/logs", skipMetrics(), TokenVerifier.StreamAuthMiddleware(), StreamBuildLogs)
		v1.GET("/batch-jobs/:id/logs", skipMetrics(), TokenVerifier.StreamAuthMiddleware(), StreamBatchJobLogs)

		// OIDC-protected user routes
		secured := v1.Group("")
		secured.Use(TokenVerifier.OIDCAuthMiddleware())
		{
			secured.GET("/whoami", Whoami)
			secured.GET("/vdi-profiles", GetVdiProfiles)
			secured.GET("/size-profiles", GetSizeProfiles)
			secured.POST("/vdi-sessions", CreateVdiSession)
			secured.GET("/vdi-sessions", GetVdiSessions)
			secured.DELETE("/vdi-sessions/:id", DeleteVdiSession)
			secured.GET("/vdi-sessions/:id/status", GetVdiSessionStatus)
			secured.POST("/vdi-sessions/:id/start", StartVdiSession)
			secured.POST("/vdi-sessions/:id/stop", StopVdiSession)
			secured.POST("/vdi-sessions/:id/restart", RestartVdiSession)
			secured.POST("/vdi-sessions/:id/tier", UpdateVdiSessionTier)
			secured.POST("/vdi-sessions/:id/vnc-token", GenerateVncSessionToken)
			secured.POST("/vdi-sessions/:id/git-token", GenerateGitToken)
			secured.GET("/vdi-sessions/:id/git-token", GetGitTokenStatus)
			secured.DELETE("/vdi-sessions/:id/git-token", RevokeGitToken)
			secured.POST("/vdi-sessions/:id/port-token", GeneratePortAccessToken)
			secured.GET("/port-proxy/config", GetPortProxyConfig)
			secured.GET("/approved-snippets", GetApprovedSnippets)
			secured.POST("/custom-images", CreateCustomImage)
			secured.GET("/custom-images", GetCustomImages)
			secured.DELETE("/custom-images/:id", DeleteCustomImage)
			secured.POST("/custom-images/:id/log-token", GenerateBuildLogToken)
			secured.GET("/vdi-sessions/:id/vnc", skipMetrics(), proxy.HijackVncConnection)
			secured.GET("/vdi-sessions/:id/vnc/*any", skipMetrics(), proxy.HijackVncConnection)
			secured.GET("/nfs-quota", GetNfsQuota)
			secured.POST("/user-secrets", CreateUserSecret)
			secured.GET("/user-secrets", GetUserSecrets)
			secured.DELETE("/user-secrets/:name", DeleteUserSecret)
			secured.POST("/batch-jobs", CreateVdiBatchJob)
			secured.GET("/batch-jobs", GetVdiBatchJobs)
			secured.DELETE("/batch-jobs/:id", DeleteVdiBatchJob)
			secured.POST("/batch-jobs/:id/log-token", GenerateBatchJobLogToken)
			secured.GET("/schedule-info", GetScheduleInfo)
			secured.GET("/files", ListFiles)
			secured.POST("/files/upload", UploadFile)
			secured.GET("/transfer-cases", GetTransferCases)
			secured.POST("/transfers/:id/download-token", RequestDownloadToken)
		}

		// Operator console routes (Epic 7). Registered after `secured` so route
		// matching stays unambiguous. Every route here is double-gated: OIDC
		// first, then an explicit operator identity check that is fail-closed
		// on an unconfigured deployment.
		operator := v1.Group("/operator")
		operator.Use(TokenVerifier.OIDCAuthMiddleware(), TokenVerifier.OperatorAuthMiddleware(operatorCfg))
		{
			operator.GET("/whoami", OperatorWhoami)
			operator.GET("/transfer-cases", ListOperatorTransferCases)
			operator.POST("/transfer-cases/:namespace/:name/approve", ApproveOperatorTransferCase)
			operator.POST("/transfer-cases/:namespace/:name/reject", RejectOperatorTransferCase)
			operator.GET("/size-profiles", ListOperatorSizeProfiles)
			operator.POST("/size-profiles", CreateOperatorSizeProfile)
			operator.PUT("/size-profiles/:name", UpdateOperatorSizeProfile)
			operator.DELETE("/size-profiles/:name", DeleteOperatorSizeProfile)
			operator.GET("/gpo", GetOperatorGPO)
			operator.PUT("/gpo", UpdateOperatorGPO)
			operator.GET("/gpo/sync-state", GetOperatorGPOSyncState)
			// Chantier 3: consultation des enregistrements de session.
			// *id is the full object key (recordings/<ns>/<session>/<file>),
			// hence the wildcard: a key contains slashes.
			operator.GET("/recordings", ListOperatorRecordings)
			operator.GET("/recordings/*id", GenerateOperatorRecordingURL)
		}

		// Chantier 3: flux de contenu d'un enregistrement. Volontairement
		// hors du préfixe /operator authentifié : le jeton HMAC (TTL 300 s,
		// lecture seule, lié à la clé d'objet) porte l'autorisation, ce qui
		// permet au lecteur vidéo HTML5 de la console de le consommer sans
		// en-tête Authorization.
		v1.GET("/operator-recordings/content", StreamOperatorRecordingContent)
	}

	return r
}
