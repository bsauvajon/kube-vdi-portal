package security

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// setupTestKeys generates an RSA key pair and encodes public parts for testing.
func setupTestKeys(t *testing.T) (*rsa.PrivateKey, string, string) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test RSA key: %v", err)
	}

	nStr := base64.RawURLEncoding.EncodeToString(privKey.N.Bytes())
	eBytes := big.NewInt(int64(privKey.E)).Bytes()
	eStr := base64.RawURLEncoding.EncodeToString(eBytes)

	return privKey, nStr, eStr
}

func TestVerifyToken_MockMode(t *testing.T) {
	verifier := NewJWTVerifier("", "test-issuer", "test-audience", true)

	// Test mock token format
	claims, err := verifier.VerifyToken("mock-token-brice")
	if err != nil {
		t.Fatalf("expected no error in mock mode: %v", err)
	}
	if claims.Subject != "brice" {
		t.Errorf("expected subject to be 'brice', got '%s'", claims.Subject)
	}

	// Test decoding valid JWT without signature check in mock mode
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "alice",
		"iss": "test-issuer",
		"aud": "test-audience",
	})
	tokenStr, _ := token.SignedString([]byte("some-secret"))

	claims2, err := verifier.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("expected mock mode to decode without signature checking: %v", err)
	}
	if claims2.Subject != "alice" {
		t.Errorf("expected claims Subject to be 'alice', got '%s'", claims2.Subject)
	}
}

func TestVerifyToken_CryptoRS256(t *testing.T) {
	privKey, nStr, eStr := setupTestKeys(t)
	kid := "test-key-id"

	verifier := NewJWTVerifier("http://unused.url", "test-issuer", "test-audience", false)

	// Inject the mock key into cached keys
	verifier.cachedKeys[kid] = &privKey.PublicKey
	verifier.lastFetched = time.Now()

	// Helper function to sign tokens in our test suite
	signToken := func(claims Claims, keyID string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = keyID
		str, err := token.SignedString(privKey)
		if err != nil {
			t.Fatalf("failed to sign test token: %v", err)
		}
		return str
	}

	// Case 1: Success validation
	uid := int64(2001)
	gid := int64(2002)
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "brice",
			Issuer:    "test-issuer",
			Audience:  jwt.ClaimStrings{"test-audience"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
		},
		PosixUID: &uid,
		PosixGID: &gid,
	}
	tokenStr := signToken(claims, kid)

	verifiedClaims, err := verifier.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("expected successful token validation, got err: %v", err)
	}
	if verifiedClaims.Subject != "brice" {
		t.Errorf("expected subject to be 'brice', got '%s'", verifiedClaims.Subject)
	}

	// Case 2: Expired token
	expiredClaims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "brice",
			Issuer:    "test-issuer",
			Audience:  jwt.ClaimStrings{"test-audience"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
		},
	}
	expiredTokenStr := signToken(expiredClaims, kid)
	_, err = verifier.VerifyToken(expiredTokenStr)
	if err == nil {
		t.Error("expected expired token to fail validation")
	}

	// Case 3: Wrong issuer
	wrongIssClaims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "brice",
			Issuer:    "wrong-issuer",
			Audience:  jwt.ClaimStrings{"test-audience"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
		},
	}
	wrongIssStr := signToken(wrongIssClaims, kid)
	_, err = verifier.VerifyToken(wrongIssStr)
	if err == nil {
		t.Error("expected wrong issuer token to fail validation")
	}

	// Case 4: Wrong audience
	wrongAudClaims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "brice",
			Issuer:    "test-issuer",
			Audience:  jwt.ClaimStrings{"wrong-audience"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
		},
	}
	wrongAudStr := signToken(wrongAudClaims, kid)
	_, err = verifier.VerifyToken(wrongAudStr)
	if err == nil {
		t.Error("expected wrong audience token to fail validation")
	}

	// Case 5: Missing kid or incorrect kid
	tokenNoKid := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tokenNoKidStr, _ := tokenNoKid.SignedString(privKey)
	_, err = verifier.VerifyToken(tokenNoKidStr)
	if err == nil {
		t.Error("expected missing kid token to fail validation")
	}

	// Case 6: RSAPublicKey decoding utility test
	pubDecoded, err := decodeRSAPublicKey(nStr, eStr)
	if err != nil {
		t.Fatalf("failed to decode RSA public key: %v", err)
	}
	if pubDecoded.N.Cmp(privKey.PublicKey.N) != 0 || pubDecoded.E != privKey.PublicKey.E {
		t.Error("decoded RSA public key mismatch")
	}
}

func TestVisualTokenRegistry(t *testing.T) {
	verifier := NewJWTVerifier("", "test-issuer", "test-audience", true)

	token := "temp-vnc-token-xyz"
	userID := "brice"
	sessionID := "my-session"

	// 1. Validate absent token
	if _, ok := verifier.ValidateAndConsumeVisualToken(token, sessionID); ok {
		t.Error("expected non-existent token validation to fail")
	}

	// 2. Register token
	verifier.RegisterVisualToken(token, userID, sessionID, 50*time.Millisecond)

	// 3. Validate with incorrect session ID (must fail but NOT delete/consume the token)
	if _, ok := verifier.ValidateAndConsumeVisualToken(token, "wrong-session"); ok {
		t.Error("expected token validation with wrong session ID to fail")
	}

	// 3b. Verify token was NOT consumed on session ID mismatch (prevents DoS)
	resolvedUserNoConsume, ok := verifier.ValidateVisualTokenNoConsume(token, sessionID)
	if !ok || resolvedUserNoConsume != userID {
		t.Error("expected token to still be valid after wrong-session attempt")
	}

	// 4. Validate successfully and verify single-use consumption
	resolvedUser, ok := verifier.ValidateAndConsumeVisualToken(token, sessionID)
	if !ok {
		t.Fatal("expected token validation to succeed")
	}
	if resolvedUser != userID {
		t.Errorf("expected resolved user to be '%s', got '%s'", userID, resolvedUser)
	}

	// 5. Verify token is gone (consumed)
	if _, ok := verifier.ValidateAndConsumeVisualToken(token, sessionID); ok {
		t.Error("expected token to be consumed/single-use but it was validated again")
	}

	// 6. Test expiration
	expiredToken := "expired-vnc-token"
	verifier.RegisterVisualToken(expiredToken, userID, sessionID, -1*time.Second)
	if _, ok := verifier.ValidateAndConsumeVisualToken(expiredToken, sessionID); ok {
		t.Error("expected expired token to fail validation")
	}
}

func TestActiveSessionsRegistry(t *testing.T) {
	verifier := NewJWTVerifier("", "test-issuer", "test-audience", true)

	cookieVal := "session-cookie-xyz"
	userID := "lucas"
	sessionID := "active-session"

	// 1. Register active session
	verifier.RegisterActiveSession(cookieVal, userID, sessionID, 50*time.Millisecond)

	// 2. Validate session (read-only) with incorrect session ID
	if _, ok := verifier.ValidateActiveSession(cookieVal, "wrong-session"); ok {
		t.Error("expected session validation with wrong session ID to fail")
	}

	// 3. Validate session successfully (must not consume/delete it)
	resolvedUser, ok := verifier.ValidateActiveSession(cookieVal, sessionID)
	if !ok || resolvedUser != userID {
		t.Error("expected active session validation to succeed")
	}

	// Verify it still exists
	resolvedUser2, ok := verifier.ValidateActiveSession(cookieVal, sessionID)
	if !ok || resolvedUser2 != userID {
		t.Error("expected active session to still exist after validation")
	}

	// 4. Consume session (WebSocket upgrade simulation)
	resolvedUserConsume, ok := verifier.ConsumeActiveSession(cookieVal, sessionID)
	if !ok || resolvedUserConsume != userID {
		t.Error("expected active session consumption to succeed")
	}

	// Verify it is now gone (consumed)
	if _, ok := verifier.ValidateActiveSession(cookieVal, sessionID); ok {
		t.Error("expected active session to be gone after consumption")
	}

	// 5. Test expiration
	expiredCookie := "expired-session-cookie"
	verifier.RegisterActiveSession(expiredCookie, userID, sessionID, -1*time.Second)
	if _, ok := verifier.ValidateActiveSession(expiredCookie, sessionID); ok {
		t.Error("expected expired active session to fail validation")
	}
}

func TestClaims_PosixIDs_DefaultsWhenAbsent(t *testing.T) {
	claims := Claims{}
	uid, gid := claims.PosixIDs()
	if uid != 1000 || gid != 1000 {
		t.Errorf("expected default POSIX ids 1000/1000, got %d/%d", uid, gid)
	}
}

func TestClaims_PosixIDs_UsesClaimValuesWhenPresent(t *testing.T) {
	wantUID := int64(2001)
	wantGID := int64(2002)
	claims := Claims{PosixUID: &wantUID, PosixGID: &wantGID}
	uid, gid := claims.PosixIDs()
	if uid != wantUID || gid != wantGID {
		t.Errorf("expected POSIX ids %d/%d, got %d/%d", wantUID, wantGID, uid, gid)
	}
}

func TestOIDCAuthMiddleware_SetsPosixIDsOnContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	verifier := NewJWTVerifier("", "test-issuer", "test-audience", true)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/api/v1/files", nil)
	c.Request.Header.Set("Authorization", "Bearer mock-token-alice")

	verifier.OIDCAuthMiddleware()(c)
	gotUID, gotGID := UserPosixIDs(c)

	if w.Code != 0 && w.Code != http.StatusOK {
		t.Fatalf("expected middleware to allow the request, got status %d", w.Code)
	}
	if gotUID != 1000 || gotGID != 1000 {
		t.Errorf("expected default POSIX ids 1000/1000 on context, got %d/%d", gotUID, gotGID)
	}
}

func TestRequiredUserPosixIDs_ReportsMissingWhenContextEmpty(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	_, _, ok := RequiredUserPosixIDs(c)
	if ok {
		t.Fatal("expected missing POSIX ids to be reported")
	}
}

func TestRequiredUserPosixIDs_ReturnsContextValues(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("posixUid", int64(2001))
	c.Set("posixGid", int64(2002))

	uid, gid, ok := RequiredUserPosixIDs(c)
	if !ok {
		t.Fatal("expected POSIX ids to be present")
	}
	if uid != 2001 || gid != 2002 {
		t.Errorf("expected POSIX ids 2001/2002, got %d/%d", uid, gid)
	}
}

func TestUserPosixIDs_DefaultsWhenContextEmpty(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	uid, gid := UserPosixIDs(c)
	if uid != 1000 || gid != 1000 {
		t.Errorf("expected default POSIX ids 1000/1000, got %d/%d", uid, gid)
	}
}

func TestVerifyToken_MockMode_DefaultsPosixIDs(t *testing.T) {
	verifier := NewJWTVerifier("", "test-issuer", "test-audience", true)

	claims, err := verifier.VerifyToken("mock-token-brice")
	if err != nil {
		t.Fatalf("expected no error in mock mode: %v", err)
	}
	uid, gid := claims.PosixIDs()
	if uid != 1000 || gid != 1000 {
		t.Errorf("expected mock token to default POSIX ids to 1000/1000, got %d/%d", uid, gid)
	}
}
