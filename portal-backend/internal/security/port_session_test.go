package security

import (
	"fmt"
	"testing"
	"time"
)

func TestUserHostSlug_MatchesHashUserNamespace(t *testing.T) {
	tests := []string{"brice", "alice@example.com", "user-123", ""}
	for _, userId := range tests {
		got := "vdi-" + UserHostSlug(userId)
		want := HashUserNamespace(userId)
		if userId == "" {
			// The "" -> "vdi-empty" special case is NOT derived from
			// UserHostSlug("") - HashUserNamespace short-circuits it.
			if want != "vdi-empty" {
				t.Fatalf("HashUserNamespace(\"\") = %q, want vdi-empty", want)
			}
			continue
		}
		if got != want {
			t.Errorf("UserHostSlug(%q) based namespace = %q, want %q (HashUserNamespace)", userId, got, want)
		}
	}
}

func TestUserHostSlug_IsDNSSafeHex32(t *testing.T) {
	slug := UserHostSlug("someone@example.com")
	if len(slug) != 32 {
		t.Fatalf("expected 32 hex chars, got %d: %q", len(slug), slug)
	}
	for _, r := range slug {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			t.Fatalf("slug contains non-hex character: %q", slug)
		}
	}
}

func TestPortToken_SingleUse(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	if !v.RegisterPortToken("tok1", "alice", "sess1", 8888, time.Minute) {
		t.Fatal("expected registration to succeed")
	}

	grant, ok := v.ValidateAndConsumePortToken("tok1")
	if !ok {
		t.Fatal("expected first consumption to succeed")
	}
	if grant.UserID != "alice" || grant.SessionID != "sess1" || grant.Port != 8888 {
		t.Errorf("unexpected grant: %+v", grant)
	}

	_, ok = v.ValidateAndConsumePortToken("tok1")
	if ok {
		t.Fatal("expected replay to fail: token must be single-use")
	}
}

func TestPortToken_Expiration(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	v.RegisterPortToken("tok1", "alice", "sess1", 8888, -time.Second) // already expired

	_, ok := v.ValidateAndConsumePortToken("tok1")
	if ok {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestPortToken_Unknown(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	_, ok := v.ValidateAndConsumePortToken("does-not-exist")
	if ok {
		t.Fatal("expected unknown token to be rejected")
	}
}

func TestPortSession_MultiUse(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	grant := PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}
	v.RegisterPortSession("cookie1", grant, time.Hour, 30*time.Minute)

	for i := 0; i < 10; i++ {
		got, ok := v.ValidatePortSession("cookie1")
		if !ok {
			t.Fatalf("validation %d: expected success", i)
		}
		if got.UserID != "alice" || got.Port != 8888 {
			t.Fatalf("validation %d: unexpected grant %+v", i, got)
		}
	}
}

func TestPortSession_HardExpiry(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	grant := PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}
	v.RegisterPortSession("cookie1", grant, -time.Second, time.Hour) // already expired

	_, ok := v.ValidatePortSession("cookie1")
	if ok {
		t.Fatal("expected hard-expired session to be rejected")
	}
}

func TestPortSession_IdleExpiry(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	grant := PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}
	v.RegisterPortSession("cookie1", grant, time.Hour, 10*time.Millisecond)

	time.Sleep(50 * time.Millisecond)

	_, ok := v.ValidatePortSession("cookie1")
	if ok {
		t.Fatal("expected idle-expired session to be rejected")
	}
}

func TestPortSession_SlidingIdleWindow(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	grant := PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}
	v.RegisterPortSession("cookie1", grant, time.Hour, 100*time.Millisecond)

	// Keep validating faster than the idle window - each call refreshes
	// lastSeen, so the session should never idle out.
	for i := 0; i < 5; i++ {
		time.Sleep(40 * time.Millisecond)
		if _, ok := v.ValidatePortSession("cookie1"); !ok {
			t.Fatalf("validation %d: expected sliding window to keep session alive", i)
		}
	}
}

func TestPortSession_UnknownCookie(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	_, ok := v.ValidatePortSession("nope")
	if ok {
		t.Fatal("expected unknown cookie to be rejected")
	}
}

func TestPortSession_Revoke(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	grant := PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}
	v.RegisterPortSession("cookie1", grant, time.Hour, time.Hour)

	if _, ok := v.ValidatePortSession("cookie1"); !ok {
		t.Fatal("expected session to be valid before revocation")
	}

	v.RevokePortSession("cookie1")

	if _, ok := v.ValidatePortSession("cookie1"); ok {
		t.Fatal("expected session to be invalid after revocation")
	}
}

// TestPortToken_StoreCapFailClosed locks the bounded-map review fix: once
// maxPortTokens live tokens are held, registration fails (returns false)
// instead of growing the map without limit. Expired entries are freed by the
// lazy GC, so consuming one token re-opens a slot.
func TestPortToken_StoreCapFailClosed(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)

	for i := 0; i < maxPortTokens; i++ {
		token := fmt.Sprintf("tok-%04d", i)
		if !v.RegisterPortToken(token, "alice", "sess1", 8888, time.Minute) {
			t.Fatalf("token %d: expected registration to succeed before the cap", i)
		}
	}
	if v.RegisterPortToken("overflow", "alice", "sess1", 8888, time.Minute) {
		t.Error("expected registration to fail once the token store is full")
	}
	if _, ok := v.ValidateAndConsumePortToken("tok-0000"); !ok {
		t.Fatal("expected a previously registered token to remain usable")
	}
	if !v.RegisterPortToken("after-gc", "alice", "sess1", 8888, time.Minute) {
		t.Error("expected registration to succeed again after a slot was freed")
	}
}

// TestPortSession_StoreCapFailClosed is the session-map counterpart: the
// bounded session store must also refuse (return false) instead of growing
// without limit - each granted cookie lives up to the session TTL.
func TestPortSession_StoreCapFailClosed(t *testing.T) {
	v := NewJWTVerifier("", "", "", true)
	grant := PortGrant{UserID: "alice", SessionID: "sess1", Port: 8888}

	for i := 0; i < maxPortSessions; i++ {
		cookie := fmt.Sprintf("cookie-%04d", i)
		if !v.RegisterPortSession(cookie, grant, time.Hour, time.Hour) {
			t.Fatalf("session %d: expected registration to succeed before the cap", i)
		}
	}
	if v.RegisterPortSession("overflow", grant, time.Hour, time.Hour) {
		t.Error("expected registration to fail once the session store is full")
	}
	v.RevokePortSession("cookie-0000")
	if !v.RegisterPortSession("after-revoke", grant, time.Hour, time.Hour) {
		t.Error("expected registration to succeed again after a slot was freed")
	}
}
