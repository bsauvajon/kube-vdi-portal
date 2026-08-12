package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const portalWhoamiPath = "/api/v1/whoami"

// callPortalWhoami issues a GET on the user-portal whoami endpoint, optionally
// authenticated with a bearer token and/or extra headers.
func callPortalWhoami(t *testing.T, bearer string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	ClearMockStore()
	r := SetupRouter()

	req, _ := http.NewRequest(http.MethodGet, portalWhoamiPath, nil)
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

func TestWhoami_UnauthenticatedIs401(t *testing.T) {
	operatorTestIdP(t)

	w := callPortalWhoami(t, "", nil)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a missing token, got %d (%s)", w.Code, w.Body.String())
	}
	if code := decodeEnvelope(t, w)["error"]["code"]; code != "UNAUTHORIZED" {
		t.Fatalf("expected UNAUTHORIZED, got %v", code)
	}
}

func TestWhoami_MockTokenLocalMode(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")

	w := callPortalWhoami(t, "mock-token-alice", nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for a local-mode mock token, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["userId"] != "alice" {
		t.Fatalf("expected userId alice, got %v", data["userId"])
	}
	if data["username"] != "alice" {
		t.Fatalf("expected username alice, got %v", data["username"])
	}
	if data["displayName"] != "alice" {
		t.Fatalf("expected displayName to fall back to alice, got %v", data["displayName"])
	}
	if data["uid"] != float64(1000) || data["gid"] != float64(1000) {
		t.Fatalf("expected uid/gid 1000, got %v/%v", data["uid"], data["gid"])
	}
	if data["email"] != "" {
		t.Fatalf("expected empty email for a mock token, got %v", data["email"])
	}
	if data["picture"] != "" {
		t.Fatalf("expected empty picture for a mock token, got %v", data["picture"])
	}
}

// The local-mode branch of OIDCAuthMiddleware synthesises an identity from the
// client-controlled X-User-Id header when no token is presented. The portal
// whoami serves that identity back (display-only; it can never grant operator
// rights, as TestOperatorWhoami_XUserIdHeaderNeverGrantsAccess proves).
func TestWhoami_LocalFallbackUsesHeader(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")

	w := callPortalWhoami(t, "", map[string]string{"X-User-Id": "sophie"})

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for the local-fallback identity, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["userId"] != "sophie" {
		t.Fatalf("expected userId sophie, got %v", data["userId"])
	}
	if data["displayName"] != "sophie" {
		t.Fatalf("expected displayName sophie, got %v", data["displayName"])
	}
	if data["isOperator"] != false {
		t.Fatalf("expected isOperator false, got %v", data["isOperator"])
	}
}

// The central security property of this PR: in local mode, a JWT whose
// signature is never checked (ProvenanceUnverified) is still accepted so the
// portal keeps working, but its email/picture claims must never be published
// — only ProvenanceVerified claims earn that. Counterpart of
// TestOperatorWhoami_LocalModeForgedTokenIs403 for the user portal, which
// returns 200 (display-only) instead of 403 (privilege gate) for the same
// forged input.
func TestWhoami_ForgedTokenWithholdsEmailAndPicture(t *testing.T) {
	t.Setenv("OIDC_JWKS_URL", "")

	// Signed with a symmetric key nobody trusts — local mode never checks it.
	forged := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":            "mallory",
		"name":           "Mallory Attacker",
		"email":          "mallory@evil.example",
		"email_verified": true,
		"picture":        "https://evil.example/avatar.png",
		"exp":            time.Now().Add(1 * time.Hour).Unix(),
	})
	tokenStr, err := forged.SignedString([]byte("attacker-chosen"))
	if err != nil {
		t.Fatalf("failed to build forged token: %v", err)
	}

	w := callPortalWhoami(t, tokenStr, nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for an unsigned/forged token in local mode, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["email"] != "" {
		t.Fatalf("expected email withheld for an unverified token, got %v", data["email"])
	}
	if data["picture"] != "" {
		t.Fatalf("expected picture withheld for an unverified token, got %v", data["picture"])
	}
	// displayName is not gated by Provenance, so it still reflects the forged claim.
	if data["displayName"] != "Mallory Attacker" {
		t.Fatalf("expected displayName \"Mallory Attacker\", got %v", data["displayName"])
	}
}

// A JWKS-verified token carrying the full profile scope publishes every field
// the header profile menu needs: login, display name, email, uid, gid, avatar.
func TestWhoami_VerifiedTokenPublishesProfile(t *testing.T) {
	sign := operatorTestIdP(t)

	token := sign(jwt.MapClaims{
		"sub":                "CgVhbGljZRIFbG9jYWw",
		"preferred_username": "alice",
		"name":               "Alice Martin",
		"email":              "alice@corp.internal",
		"email_verified":     true,
		"uid_number":         int64(4242),
		"gid_number":         int64(4243),
		"picture":            "https://idp.test/avatars/alice.png",
	})

	w := callPortalWhoami(t, token, nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for a verified token, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["userId"] != "CgVhbGljZRIFbG9jYWw" {
		t.Fatalf("expected the opaque subject as userId, got %v", data["userId"])
	}
	if data["username"] != "alice" {
		t.Fatalf("expected username alice, got %v", data["username"])
	}
	if data["displayName"] != "Alice Martin" {
		t.Fatalf("expected displayName \"Alice Martin\", got %v", data["displayName"])
	}
	if data["email"] != "alice@corp.internal" {
		t.Fatalf("expected email alice@corp.internal, got %v", data["email"])
	}
	if data["uid"] != float64(4242) || data["gid"] != float64(4243) {
		t.Fatalf("expected uid/gid 4242/4243, got %v/%v", data["uid"], data["gid"])
	}
	if data["picture"] != "https://idp.test/avatars/alice.png" {
		t.Fatalf("expected the picture claim, got %v", data["picture"])
	}
	if data["isOperator"] != false {
		t.Fatalf("expected isOperator false on the user portal, got %v", data["isOperator"])
	}
}

// A verified token carrying only the subject degrades to sane defaults:
// uid/gid 1000 and displayName/username derived from the sanitized subject.
func TestWhoami_VerifiedTokenFallsBackToDefaults(t *testing.T) {
	sign := operatorTestIdP(t)

	w := callPortalWhoami(t, sign(jwt.MapClaims{"sub": "alice"}), nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["username"] != "alice" || data["displayName"] != "alice" {
		t.Fatalf("expected username/displayName alice, got %v/%v", data["username"], data["displayName"])
	}
	if data["email"] != "" || data["picture"] != "" {
		t.Fatalf("expected empty email/picture, got %v/%v", data["email"], data["picture"])
	}
	if data["uid"] != float64(1000) || data["gid"] != float64(1000) {
		t.Fatalf("expected uid/gid 1000, got %v/%v", data["uid"], data["gid"])
	}
}

// The operator whoami shares the same payload builder, so the operator console
// gets the same enriched profile fields for its header menu.
func TestOperatorWhoami_PublishesProfileFields(t *testing.T) {
	sign := operatorTestIdP(t)
	t.Setenv("OIDC_OPERATOR_GROUP", "vdi-operators")
	t.Setenv("OPERATOR_EMAILS", "")
	t.Setenv("OPERATOR_SUBJECTS", "")

	token := sign(jwt.MapClaims{
		"sub":                "CgVhbGljZRIFbG9jYWw",
		"preferred_username": "alice",
		"name":               "Alice Martin",
		"email":              "alice@corp.internal",
		"email_verified":     true,
		"uid_number":         int64(4242),
		"gid_number":         int64(4243),
		"picture":            "https://idp.test/avatars/alice.png",
		"groups":             []string{"vdi-operators"},
	})

	w := callWhoami(t, token, nil)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for a group-matched operator, got %d (%s)", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w)["data"]
	if data["isOperator"] != true {
		t.Fatalf("expected isOperator true, got %v", data["isOperator"])
	}
	if data["displayName"] != "Alice Martin" {
		t.Fatalf("expected displayName \"Alice Martin\", got %v", data["displayName"])
	}
	if data["email"] != "alice@corp.internal" {
		t.Fatalf("expected email alice@corp.internal, got %v", data["email"])
	}
	if data["uid"] != float64(4242) || data["gid"] != float64(4243) {
		t.Fatalf("expected uid/gid 4242/4243, got %v/%v", data["uid"], data["gid"])
	}
	if data["picture"] != "https://idp.test/avatars/alice.png" {
		t.Fatalf("expected the picture claim, got %v", data["picture"])
	}
}
