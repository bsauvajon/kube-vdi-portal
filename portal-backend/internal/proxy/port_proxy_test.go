package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

func init() {
	gin.SetMode(gin.TestMode)
}

const testDomain = "vdi.test"

func testHostSlug(userID string) string {
	return security.UserHostSlug(userID)
}

// --- parsePortHost -----------------------------------------------------

func TestParsePortHost(t *testing.T) {
	slug := "0123456789abcdef0123456789abcdef" // 32 hex chars

	tests := []struct {
		name     string
		host     string
		domain   string
		wantPort int
		wantSlug string
		wantOK   bool
	}{
		{"basic", "8888-" + slug + "." + testDomain, testDomain, 8888, slug, true},
		{"with tcp port", "8888-" + slug + "." + testDomain + ":8080", testDomain, 8888, slug, true},
		{"trailing dot FQDN", "8888-" + slug + "." + testDomain + ".", testDomain, 8888, slug, true},
		{"uppercase host", strings.ToUpper("8888-" + slug + "." + testDomain), testDomain, 8888, slug, true},
		{"wrong domain", "8888-" + slug + ".other.test", testDomain, 0, "", false},
		{"extra label", "8888-" + slug + ".a.b." + testDomain, testDomain, 0, "", false},
		{"slug 31 chars", "8888-" + slug[:31] + "." + testDomain, testDomain, 0, "", false},
		{"slug 33 chars", "8888-" + slug + "a." + testDomain, testDomain, 0, "", false},
		{"slug non hex", "8888-" + strings.Repeat("g", 32) + "." + testDomain, testDomain, 0, "", false},
		{"port zero", "0-" + slug + "." + testDomain, testDomain, 0, "", false},
		{"port leading zero", "08888-" + slug + "." + testDomain, testDomain, 0, "", false},
		{"port too large", "65536-" + slug + "." + testDomain, testDomain, 0, "", false},
		{"port max valid", "65535-" + slug + "." + testDomain, testDomain, 65535, slug, true},
		{"port non numeric", "abc-" + slug + "." + testDomain, testDomain, 0, "", false},
		{"label without hyphen", slug + "888" + "." + testDomain, testDomain, 0, "", false},
		{"empty port before hyphen", "-" + slug + "." + testDomain, testDomain, 0, "", false},
		{"ipv6 literal", "[::1]:8080", testDomain, 0, "", false},
		{"empty host", "", testDomain, 0, "", false},
		{"portal domain itself", testDomain, testDomain, 0, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, slugGot, ok := parsePortHost(tt.host, tt.domain)
			if ok != tt.wantOK {
				t.Fatalf("parsePortHost(%q, %q) ok = %v, want %v", tt.host, tt.domain, ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if port != tt.wantPort {
				t.Errorf("port = %d, want %d", port, tt.wantPort)
			}
			if slugGot != tt.wantSlug {
				t.Errorf("slug = %q, want %q", slugGot, tt.wantSlug)
			}
		})
	}
}

// --- test fixtures -------------------------------------------------------

// newPortProxyTestServer wires a gin router with PortProxyMiddleware mounted
// ahead of a stub "portal" route, exactly like router.go does, and returns a
// running httptest.Server (a real server is required: ReverseProxy needs a
// ResponseWriter implementing http.Hijacker for WebSocket upgrades, which
// httptest.NewRecorder does not provide).
func newPortProxyTestServer(t *testing.T, cfg PortProxyConfig) *httptest.Server {
	t.Helper()
	r := gin.New()
	r.Use(PortProxyMiddleware(cfg))
	r.GET("/api/v1/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "UP"})
	})
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

func setupMockSession(t *testing.T, userID, name, status, ip string, vncPort int64) {
	t.Helper()
	namespace := security.HashUserNamespace(userID)
	SetDynamicClient(nil)
	SetGetMockSession(func(ns, n string) (map[string]interface{}, bool) {
		if ns != namespace || n != name {
			return nil, false
		}
		return map[string]interface{}{
			"user":     userID,
			"status":   status,
			"ip":       ip,
			"vncPort":  vncPort,
			"vncToken": "irrelevant-for-port-proxy",
		}, true
	})
	t.Cleanup(func() { SetGetMockSession(nil) })
}

func hostFor(port int, userID string) string {
	return fmt.Sprintf("%d-%s.%s", port, testHostSlug(userID), testDomain)
}

// --- middleware passthrough ----------------------------------------------

func TestPortProxyMiddleware_PassesThroughPortalHost(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888})}
	srv := newPortProxyTestServer(t, cfg)

	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/health", nil)
	req.Host = "portal.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 from the passthrough portal route, got %d", resp.StatusCode)
	}
}

// --- /__vdi/auth -----------------------------------------------------------

func newTestAuthority(t *testing.T) *security.JWTVerifier {
	t.Helper()
	v := security.NewJWTVerifier("", "", "", true)
	SetPortSessionAuthority(v)
	t.Cleanup(func() { SetPortSessionAuthority(nil) })
	return v
}

func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestPortProxyAuth_SetsCookieAndRedirects(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	v.RegisterPortToken("tok1", "alice", "sess1", 8888, time.Minute)

	req, _ := http.NewRequest("GET", srv.URL+"/__vdi/auth?token=tok1", nil)
	req.Host = hostFor(8888, "alice")
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302, got %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("expected Location=/, got %q", loc)
	}

	var found *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == portSessionCookieName {
			found = ck
		}
	}
	if found == nil {
		t.Fatal("expected a vdi_port_session cookie to be set")
	}
	if !found.HttpOnly {
		t.Error("expected HttpOnly cookie")
	}
	if found.Path != "/" {
		t.Errorf("expected Path=/, got %q", found.Path)
	}
	if found.SameSite != http.SameSiteStrictMode {
		t.Errorf("expected SameSite=Strict, got %v", found.SameSite)
	}
	if found.Domain != "" {
		t.Errorf("expected host-only cookie (empty Domain), got %q", found.Domain)
	}
}

// TestPortProxyMiddleware_UnknownAppHostIs404 locks the review fix: the
// production Ingress routes the whole "*.<domain>" wildcard to this backend,
// so a Host under the domain that does not parse as "<port>-<32hex>" must be
// answered 404 by the middleware - falling through would expose /metrics,
// /api/v1/internal/* and /api/v1/operator/* on spoofed application hosts.
func TestPortProxyMiddleware_UnknownAppHostIs404(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888})}
	srv := newPortProxyTestServer(t, cfg)

	// Hosts under the domain that must NEVER reach the portal router:
	for _, host := range []string{
		"foo." + testDomain,            // subdomain, not a port host
		"metrics." + testDomain,        // inviting name, still unknown
		hostFor(8888, "bob") + ".evil", // suffix-insensitive parsing must not match
	} {
		req, _ := http.NewRequest("GET", srv.URL+"/metrics", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request failed for host %q: %v", host, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("host %q: expected 404, got %d (portal router leaked?)", host, resp.StatusCode)
		}
	}

	// The portal's own Host (outside the domain) still falls through:
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/health", nil)
	req.Host = "portal.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("portal passthrough request failed: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("portal host: expected 200, got %d", resp.StatusCode)
	}
}

// TestPortProxyAuth_TokenAcceptedViaBearerHeader covers the alternative
// token transport that keeps the single-use credential out of URLs (and
// therefore out of ingress access logs).
func TestPortProxyAuth_TokenAcceptedViaBearerHeader(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	v.RegisterPortToken("tok1", "alice", "sess1", 8888, time.Minute)

	req, _ := http.NewRequest("POST", srv.URL+"/__vdi/auth?r=%2F", nil)
	req.Host = hostFor(8888, "alice")
	req.Header.Set("Authorization", "Bearer tok1")
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302, got %d", resp.StatusCode)
	}
}

// TestPortProxyAuth_TokenRedactedFromQuery verifies the consume-then-redact
// behavior: after /__vdi/auth reads the token, the query string it leaves in
// c.Request.URL (what gin.Logger and metrics print) must not contain it.
func TestPortProxyAuth_TokenRedactedFromQuery(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)

	// Drive the middleware through a raw httptest recorder to inspect the
	// request state as the logger would see it.
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest("GET", "/__vdi/auth?token=secret-value&r=%2F", nil)
	req.Host = hostFor(8888, "alice")
	c.Request = req
	SetPortSessionAuthority(v)
	t.Cleanup(func() { SetPortSessionAuthority(nil) })
	v.RegisterPortToken("secret-value", "alice", "sess1", 8888, time.Minute)

	PortProxyMiddleware(cfg)(c)

	if got := req.URL.RawQuery; strings.Contains(got, "secret-value") {
		t.Errorf("token still present in RawQuery after auth: %q", got)
	}
	if !strings.Contains(req.URL.RawQuery, "token=REDACTED") {
		t.Errorf("expected token=REDACTED in RawQuery, got %q", req.URL.RawQuery)
	}
	if rec.Code != http.StatusFound {
		t.Errorf("expected 302, got %d", rec.Code)
	}
}

// TestPortProxyLogout_RequiresPost covers the POST-only logout (GET must not
// be able to log a user out cross-site).
func TestPortProxyLogout_RequiresPost(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	v.RegisterPortSession("cookie1", security.PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}, time.Hour, time.Hour)

	getReq, _ := http.NewRequest("GET", srv.URL+"/__vdi/logout", nil)
	getReq.Host = hostFor(8888, "alice")
	getReq.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET logout failed: %v", err)
	}
	io.Copy(io.Discard, getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /__vdi/logout: expected 405, got %d", getResp.StatusCode)
	}

	postReq, _ := http.NewRequest("POST", srv.URL+"/__vdi/logout", nil)
	postReq.Host = hostFor(8888, "alice")
	postReq.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatalf("POST logout failed: %v", err)
	}
	io.Copy(io.Discard, postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusNoContent {
		t.Errorf("POST /__vdi/logout: expected 204, got %d", postResp.StatusCode)
	}
	if _, ok := v.ValidatePortSession("cookie1"); ok {
		t.Error("POST logout must revoke the port session")
	}
}

// TestStripPortSessionCookie_KeepsUnparsableAndQuotedCookies locks the
// textual-removal behavior: cookies the net/http parser drops or unquotes
// must survive the removal of the proxy's own cookie.
func TestStripPortSessionCookie_KeepsUnparsableAndQuotedCookies(t *testing.T) {
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Cookie", `app_session="quoted value"; vdi_port_session=secret; other=1`)
	stripPortSessionCookie(r)
	got := r.Header.Get("Cookie")
	if strings.Contains(got, "vdi_port_session") {
		t.Errorf("proxy cookie must be removed, got %q", got)
	}
	if !strings.Contains(got, `app_session="quoted value"`) {
		t.Errorf("quoted cookie value must be preserved verbatim, got %q", got)
	}
	if !strings.Contains(got, "other=1") {
		t.Errorf("ordinary cookie must survive, got %q", got)
	}
}

func TestPortProxyAuth_TokenIsSingleUse(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	v.RegisterPortToken("tok1", "alice", "sess1", 8888, time.Minute)

	client := noRedirectClient()
	req1, _ := http.NewRequest("GET", srv.URL+"/__vdi/auth?token=tok1", nil)
	req1.Host = hostFor(8888, "alice")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("request 1 failed: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusFound {
		t.Fatalf("first use: expected 302, got %d", resp1.StatusCode)
	}

	req2, _ := http.NewRequest("GET", srv.URL+"/__vdi/auth?token=tok1", nil)
	req2.Host = hostFor(8888, "alice")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("request 2 failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replay: expected 401, got %d", resp2.StatusCode)
	}
}

func TestPortProxyAuth_RejectsForeignSlug(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	v.RegisterPortToken("tok1", "alice", "sess1", 8888, time.Minute)

	req, _ := http.NewRequest("GET", srv.URL+"/__vdi/auth?token=tok1", nil)
	req.Host = hostFor(8888, "bob") // token minted for alice, presented on bob's host
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

func TestPortProxyAuth_RejectsPortMismatch(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888, 3000}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	v.RegisterPortToken("tok1", "alice", "sess1", 8888, time.Minute)

	req, _ := http.NewRequest("GET", srv.URL+"/__vdi/auth?token=tok1", nil)
	req.Host = hostFor(3000, "alice") // token minted for 8888
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

func TestPortProxyAuth_RejectsOpenRedirect(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	payloads := []string{"//evil.tld", "https://evil.tld", `/\evil`}
	for i, r := range payloads {
		token := fmt.Sprintf("tok-%d", i)
		v.RegisterPortToken(token, "alice", "sess1", 8888, time.Minute)

		req, _ := http.NewRequest("GET", srv.URL+"/__vdi/auth?token="+token+"&r="+url.QueryEscape(r), nil)
		req.Host = hostFor(8888, "alice")
		resp, err := noRedirectClient().Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("payload %q: expected 302, got %d", r, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "/" {
			t.Errorf("payload %q: expected redirect to /, got %q (open redirect)", r, loc)
		}
	}
}

// --- application traffic ---------------------------------------------------

func TestPortProxy_NoCookieIs401(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888})}
	newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = hostFor(8888, "alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}

func TestPortProxy_ForeignCookieIs403(t *testing.T) {
	var dialCount int32
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&dialCount, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer stub.Close()
	stubPort := stubTCPPort(t, stub)

	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{stubPort}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)
	setupMockSession(t, "bob", "sess1", v1alpha1.VdiSessionStatusRunning, "127.0.0.1", int64(stubPort))

	// Cookie was minted for alice, presented on bob's host.
	v.RegisterPortSession("cookie1", security.PortGrant{UserID: "alice", SessionID: "sess1", Port: stubPort}, time.Hour, time.Hour)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = hostFor(stubPort, "bob")
	req.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&dialCount); got != 0 {
		t.Errorf("expected no outbound dial to the stub VM, got %d", got)
	}
}

func TestPortProxy_PortNotAllowedIs403(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888})}
	newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)

	for _, port := range []int{22, 9999} {
		req, _ := http.NewRequest("GET", srv.URL+"/", nil)
		req.Host = hostFor(port, "alice")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("port %d: request failed: %v", port, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("port %d: expected 403, got %d", port, resp.StatusCode)
		}
	}
}

func TestPortProxy_HTTPRoundTrip(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie(portSessionCookieName); err == nil {
			http.Error(w, "leaked proxy cookie", http.StatusInternalServerError)
			return
		}
		if got := r.Header.Get("X-Forwarded-Host"); got == "" {
			http.Error(w, "missing X-Forwarded-Host", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Echo-Path", r.URL.Path+"?"+r.URL.RawQuery)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-from-vm"))
	}))
	defer stub.Close()
	stubPort := stubTCPPort(t, stub)

	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{stubPort}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)
	setupMockSession(t, "alice", "sess1", v1alpha1.VdiSessionStatusRunning, "127.0.0.1", int64(stubPort))
	v.RegisterPortSession("cookie1", security.PortGrant{UserID: "alice", SessionID: "sess1", Port: stubPort}, time.Hour, time.Hour)

	req, _ := http.NewRequest("GET", srv.URL+"/app/page?x=1", nil)
	req.Host = hostFor(stubPort, "alice")
	req.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	req.AddCookie(&http.Cookie{Name: "other", Value: "kept"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Echo-Path"); got != "/app/page?x=1" {
		t.Errorf("expected path+query preserved, got %q", got)
	}
}

func TestPortProxy_SessionNotRunning(t *testing.T) {
	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{8888}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)
	setupMockSession(t, "alice", "sess1", "Stopped", "127.0.0.1", 8888)
	v.RegisterPortSession("cookie1", security.PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}, time.Hour, time.Hour)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = hostFor(8888, "alice")
	req.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", resp.StatusCode)
	}
}

func TestPortProxy_TargetUnreachable(t *testing.T) {
	// Bind a listener to grab a genuinely free port, then close it before the
	// test issues the request so the port is (almost certainly) refusing
	// connections.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve a port: %v", err)
	}
	closedPort := l.Addr().(*net.TCPAddr).Port
	l.Close()

	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{closedPort}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)
	setupMockSession(t, "alice", "sess1", v1alpha1.VdiSessionStatusRunning, "127.0.0.1", int64(closedPort))
	v.RegisterPortSession("cookie1", security.PortGrant{UserID: "alice", SessionID: "sess1", Port: closedPort}, time.Hour, time.Hour)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = hostFor(closedPort, "alice")
	req.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp.StatusCode)
	}
}

func TestPortProxy_WebSocketEcho(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		mt, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.WriteMessage(mt, append([]byte("echo: "), msg...))
	}))
	defer stub.Close()
	stubPort := stubTCPPort(t, stub)

	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{stubPort}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)
	setupMockSession(t, "alice", "sess1", v1alpha1.VdiSessionStatusRunning, "127.0.0.1", int64(stubPort))
	v.RegisterPortSession("cookie1", security.PortGrant{UserID: "alice", SessionID: "sess1", Port: stubPort}, time.Hour, time.Hour)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	header := http.Header{}
	header.Set("Cookie", portSessionCookieName+"=cookie1")
	// The client dials the real httptest server address (from wsURL) but
	// gorilla's dialer treats a "Host" entry in requestHeader specially,
	// overriding req.Host with it - exactly what is needed to present the
	// virtual port-proxy host on a request physically sent to srv.URL.
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	header.Set("Host", hostFor(stubPort, "alice"))
	conn, _, err := dialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("client dial failed: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	mt, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if mt != websocket.TextMessage || string(msg) != "echo: ping" {
		t.Errorf("unexpected echo response: %d %q", mt, msg)
	}
}

// --- cross-cluster tunnel ---------------------------------------------------

func newFakeCrossClusterSession(namespace, name, userID, ip string, vncPort int64) *fake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{gvr.Session: "VdiSessionList"}
	sess := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vdi.corp.internal/v1alpha1",
		"kind":       "VdiSession",
		"metadata":   map[string]interface{}{"name": name, "namespace": namespace},
		"spec":       map[string]interface{}{"user": userID},
		"status": map[string]interface{}{
			"status":  v1alpha1.VdiSessionStatusRunning,
			"ip":      ip,
			"vncPort": vncPort,
		},
	}}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, sess)
}

func TestPortProxy_CrossClusterUsesTunnel(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("via-tunnel"))
	}))
	defer stub.Close()
	u, _ := net.ResolveTCPAddr("tcp", strings.TrimPrefix(stub.URL, "http://"))
	stubIP := u.IP.String()
	stubPort := u.Port

	SetCrossClusterMode(true)
	defer SetCrossClusterMode(false)

	tunnelSrv := newTestTunnelServer(t)
	agent := dialFakeAgent(t, tunnelSrv)
	time.Sleep(50 * time.Millisecond)

	var gotDialTarget string
	go func() {
		req := readPacket(t, agent)
		if req.Type != PacketDialReq {
			return
		}
		gotDialTarget = string(req.Payload)
		targetConn, err := net.Dial("tcp", string(req.Payload))
		if err != nil {
			writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId, Payload: []byte(err.Error())})
			return
		}
		defer targetConn.Close()
		writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId})

		go func() {
			buf := make([]byte, 4096)
			for {
				n, rerr := targetConn.Read(buf)
				if n > 0 {
					payload := make([]byte, n)
					copy(payload, buf[:n])
					if sendErr := sendPacketRaw(agent, Packet{Type: PacketData, SessionId: req.SessionId, Payload: payload}); sendErr != nil {
						return
					}
				}
				if rerr != nil {
					_ = sendPacketRaw(agent, Packet{Type: PacketClose, SessionId: req.SessionId})
					return
				}
			}
		}()
		for {
			p, rerr := receivePacketRaw(agent)
			if rerr != nil {
				return
			}
			switch p.Type {
			case PacketData:
				if _, werr := targetConn.Write(p.Payload); werr != nil {
					return
				}
			case PacketClose:
				return
			}
		}
	}()

	userID := "alice"
	namespace := security.HashUserNamespace(userID)
	fakeClient := newFakeCrossClusterSession(namespace, "sess1", userID, stubIP, int64(stubPort))
	SetDynamicClient(fakeClient)
	defer SetDynamicClient(nil)

	cfg := PortProxyConfig{Domain: testDomain, Policy: security.NewPortPolicy([]int{stubPort}), SessionTTL: time.Hour, IdleTTL: time.Hour}
	v := newTestAuthority(t)
	srv := newPortProxyTestServer(t, cfg)
	v.RegisterPortSession("cookie1", security.PortGrant{UserID: userID, SessionID: "sess1", Port: stubPort}, time.Hour, time.Hour)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = hostFor(stubPort, userID)
	req.AddCookie(&http.Cookie{Name: portSessionCookieName, Value: "cookie1"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	wantTarget := fmt.Sprintf("%s:%d", stubIP, stubPort)
	if gotDialTarget != wantTarget {
		t.Errorf("agent received DIAL_REQ for %q, want %q", gotDialTarget, wantTarget)
	}
}

func TestPortTransport_CrossClusterConcurrentDialsGetDistinctSessionIDs(t *testing.T) {
	SetCrossClusterMode(true)
	defer SetCrossClusterMode(false)

	tunnelSrv := newTestTunnelServer(t)
	agent := dialFakeAgent(t, tunnelSrv)
	time.Sleep(50 * time.Millisecond)

	const dials = 2
	seenSessionIDs := make(chan string, dials)
	go func() {
		for i := 0; i < dials; i++ {
			req := readPacket(t, agent)
			if req.Type != PacketDialReq {
				continue
			}
			seenSessionIDs <- req.SessionId
			writePacket(t, agent, Packet{Type: PacketDialResp, SessionId: req.SessionId})
		}
	}()

	// Any non-nil dynamic client flips portTransport into cross-cluster mode.
	fakeClient := newFakeCrossClusterSession("vdi-x", "sess", "x", "127.0.0.1", 9999)
	SetDynamicClient(fakeClient)
	defer SetDynamicClient(nil)

	target := sessionTarget{IP: "127.0.0.1", Name: "sess"}
	rt := portTransport(target, 9999)
	tr, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport in cross-cluster mode, got %T", rt)
	}

	var wg sync.WaitGroup
	for i := 0; i < dials; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := tr.DialContext(context.Background(), "tcp", "ignored:9999")
			if err != nil {
				t.Errorf("DialContext failed: %v", err)
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	close(seenSessionIDs)

	var ids []string
	for id := range seenSessionIDs {
		ids = append(ids, id)
	}
	if len(ids) != dials {
		t.Fatalf("expected %d dials to reach the agent, got %d", dials, len(ids))
	}
	if ids[0] == ids[1] {
		t.Errorf("expected distinct tunnel session IDs for concurrent dials, got %q twice", ids[0])
	}
}

// --- small local helpers ---------------------------------------------------

func stubTCPPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	u, err := net.ResolveTCPAddr("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("failed to resolve stub server address: %v", err)
	}
	return u.Port
}
