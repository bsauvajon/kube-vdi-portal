package api

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const operatorWhoamiPath = "/api/v1/operator/whoami"

// operatorTestIdP spins up a JWKS endpoint backed by a freshly generated RSA
// key and points the OIDC env vars at it, so SetupRouter() builds a verifier in
// real (non-local) mode. It returns a signer producing RS256 tokens for it.
//
// Env vars are set with t.Setenv and the router must be built *after* this call:
// SetupRouter() snapshots both the verifier config and the operator allowlists.
func operatorTestIdP(t *testing.T) func(claims jwt.MapClaims) string {
	t.Helper()

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test RSA key: %v", err)
	}

	const kid = "operator-test-key"
	nStr := base64.RawURLEncoding.EncodeToString(privKey.N.Bytes())
	eStr := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.E)).Bytes())

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": nStr, "e": eStr},
			},
		})
	}))
	t.Cleanup(jwks.Close)

	t.Setenv("OIDC_JWKS_URL", jwks.URL)
	t.Setenv("OIDC_ISSUER", "https://idp.test")
	t.Setenv("OIDC_AUDIENCE", "kube-vdi")
	t.Setenv("VDI_LOCAL_MODE", "false")
	t.Setenv("OIDC_LOCAL_MODE", "false")

	return func(claims jwt.MapClaims) string {
		claims["iss"] = "https://idp.test"
		claims["aud"] = "kube-vdi"
		claims["exp"] = time.Now().Add(1 * time.Hour).Unix()

		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = kid
		signed, err := token.SignedString(privKey)
		if err != nil {
			t.Fatalf("failed to sign test token: %v", err)
		}
		return signed
	}
}

// callWhoami issues a GET on the operator whoami endpoint, optionally
// authenticated with a bearer token.
func callWhoami(t *testing.T, bearer string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest(http.MethodGet, operatorWhoamiPath, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func decodeEnvelope(t *testing.T, w *httptest.ResponseRecorder) map[string]map[string]any {
	t.Helper()
	var resp map[string]map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("expected a JSON envelope, got %q (%v)", w.Body.String(), err)
	}
	return resp
}

func TestOperatorWhoami_UnauthenticatedIs401(t *testing.T) {
	operatorTestIdP(t)
	t.Setenv("OPERATOR_SUBJECTS", "alice")

	w := callWhoami(t, "", nil)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a missing token, got %d (%s)", w.Code, w.Body.String())
	}
	if code := decodeEnvelope(t, w)["error"]["code"]; code != "UNAUTHORIZED" {
		t.Fatalf("expected UNAUTHORIZED, got %v", code)
	}
}

func TestOperatorWhoami_EmptyConfigIsFailClosed(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "")

	w := callWhoami(t, "mock-token-alice", nil)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with no operator source configured, got %d (%s)", w.Code, w.Body.String())
	}
	resp := decodeEnvelope(t, w)
	if resp["error"]["code"] != "FORBIDDEN" {
		t.Fatalf("expected FORBIDDEN, got %v", resp["error"]["code"])
	}
	if resp["error"]["message"] != "Accès réservé aux opérateurs." {
		t.Fatalf("unexpected message %v", resp["error"]["message"])
	}
}

func TestOperatorWhoami_SubjectAllowlistGrantsAccess(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "alice")

	w := callWhoami(t, "mock-token-alice", nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for an allowlisted subject, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["userId"] != "alice" {
		t.Fatalf("expected userId alice, got %v", data["userId"])
	}
	if data["isOperator"] != true {
		t.Fatalf("expected isOperator true, got %v", data["isOperator"])
	}
}

// The local-mode branch of OIDCAuthMiddleware synthesises an identity from the
// client-controlled X-User-Id header when no token is presented. That identity
// must never satisfy the operator allowlists.
func TestOperatorWhoami_XUserIdHeaderNeverGrantsAccess(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OPERATOR_SUBJECTS", "alice")

	w := callWhoami(t, "", map[string]string{"X-User-Id": "alice"})

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for an X-User-Id-derived identity, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestOperatorWhoami_GroupClaimGrantsAccess(t *testing.T) {
	sign := operatorTestIdP(t)
	t.Setenv("OIDC_OPERATOR_GROUP", "vdi-operators")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "")

	token := sign(jwt.MapClaims{
		"sub":                "CgVhbGljZRIFbG9jYWw",
		"preferred_username": "alice",
		"groups":             []string{"users", "vdi-operators"},
	})

	w := callWhoami(t, token, nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for a group match, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["username"] != "alice" {
		t.Fatalf("expected username alice, got %v", data["username"])
	}
	if data["isOperator"] != true {
		t.Fatalf("expected isOperator true, got %v", data["isOperator"])
	}
}

func TestOperatorWhoami_WrongGroupIs403(t *testing.T) {
	sign := operatorTestIdP(t)
	t.Setenv("OIDC_OPERATOR_GROUP", "vdi-operators")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "")

	token := sign(jwt.MapClaims{"sub": "bob", "groups": []string{"users"}})

	w := callWhoami(t, token, nil)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a non-operator group, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestOperatorWhoami_EmailAllowlistIsCaseInsensitive(t *testing.T) {
	sign := operatorTestIdP(t)
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "Dev@VDI.local")
	t.Setenv("OPERATOR_SUBJECTS", "")

	token := sign(jwt.MapClaims{"sub": "CgNkZXYSBWxvY2Fs", "email": "dev@vdi.LOCAL", "email_verified": true})

	w := callWhoami(t, token, nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for a case-insensitive email match, got %d (%s)", w.Code, w.Body.String())
	}
}

// An IdP that lets users edit their own address would otherwise turn
// OPERATOR_EMAILS into self-service privilege escalation.
func TestOperatorWhoami_UnverifiedEmailIs403(t *testing.T) {
	sign := operatorTestIdP(t)
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "dev@vdi.local")
	t.Setenv("OPERATOR_SUBJECTS", "")

	for _, tc := range []struct {
		name   string
		claims jwt.MapClaims
	}{
		{"email_verified false", jwt.MapClaims{"sub": "mallory", "email": "dev@vdi.local", "email_verified": false}},
		{"email_verified absent", jwt.MapClaims{"sub": "mallory", "email": "dev@vdi.local"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := callWhoami(t, sign(tc.claims), nil)
			if w.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for an unverified email, got %d (%s)", w.Code, w.Body.String())
			}
		})
	}
}

// Local mode parses any JWT without checking its signature. Those claims must
// not reach the operator allowlists, or an empty OIDC_JWKS_URL would hand the
// console to anyone able to base64 a JSON object.
func TestOperatorWhoami_LocalModeForgedTokenIs403(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "vdi-operators")
	t.Setenv("OPERATOR_EMAILS", "ops@corp.internal")
	t.Setenv("OPERATOR_SUBJECTS", "")

	// Signed with a symmetric key nobody trusts — local mode never checks it.
	forged := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":            "mallory",
		"groups":         []string{"vdi-operators"},
		"email":          "ops@corp.internal",
		"email_verified": true,
		"exp":            time.Now().Add(1 * time.Hour).Unix(),
	})
	tokenStr, err := forged.SignedString([]byte("attacker-chosen"))
	if err != nil {
		t.Fatalf("failed to build forged token: %v", err)
	}

	w := callWhoami(t, tokenStr, nil)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for an unsigned/forged token in local mode, got %d (%s)", w.Code, w.Body.String())
	}
}

// The counterpart of the test above: local development must still work through
// the server's own mock-token, whose subject it synthesised itself.
func TestOperatorWhoami_LocalModeMockTokenStillWorks(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("OIDC_OPERATOR_GROUP", "")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "brice")

	w := callWhoami(t, "mock-token-brice", nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for the local-mode mock token, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestParseAllowedOriginsIncludesBothDevServers(t *testing.T) {
	origins := parseAllowedOrigins("https://vdi.corp.internal")

	for _, want := range []string{"http://localhost:5173", "http://localhost:5174", "https://vdi.corp.internal"} {
		if !origins[want] {
			t.Errorf("expected %q to be an allowed origin", want)
		}
	}
}
