package security

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestGitCredentialStore(start time.Time) *GitCredentialStore {
	s := NewGitCredentialStore()
	s.now = func() time.Time { return start }
	return s
}

func TestGitCredentialStore_Issue_BindingAndShape(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	status, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice")
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if !status.Active {
		t.Fatalf("Issue() status.Active = false, want true")
	}
	if status.SessionName != "session-1" || status.Username != "vdi-alice" {
		t.Errorf("Issue() status = %+v, unexpected session/username", status)
	}
	wantExpiry := start.Add(15 * time.Minute)
	if !status.ExpiresAt.Equal(wantExpiry) {
		t.Errorf("Issue() ExpiresAt = %v, want %v", status.ExpiresAt, wantExpiry)
	}
	if status.RemainingSeconds != int64(15*time.Minute/time.Second) {
		t.Errorf("Issue() RemainingSeconds = %d, want %d", status.RemainingSeconds, int64(15*time.Minute/time.Second))
	}
	if status.DeliveredToGuest {
		t.Errorf("Issue() DeliveredToGuest = true before any Deliver call")
	}

	grant, ok := s.Deliver("vdi-abc123", "session-1")
	if !ok {
		t.Fatalf("Deliver() ok = false, want true")
	}
	if len(grant.Token()) != 64 {
		t.Errorf("Deliver() token length = %d, want 64 (32 bytes hex)", len(grant.Token()))
	}
	for _, c := range grant.Token() {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("Deliver() token %q is not lowercase hex", grant.Token())
		}
	}
	if grant.Subject != "alice-sub" || grant.Namespace != "vdi-abc123" || grant.SessionName != "session-1" {
		t.Errorf("Deliver() grant binding = %+v, unexpected", grant)
	}
}

func TestGitCredentialStore_TTL_ExpiresAfterInjectedClock(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	grant, ok := s.Deliver("vdi-abc123", "session-1")
	if !ok {
		t.Fatalf("Deliver() before expiry: ok = false, want true")
	}
	token := grant.Token()

	s.now = func() time.Time { return start.Add(15*time.Minute + time.Second) }

	if _, ok := s.Deliver("vdi-abc123", "session-1"); ok {
		t.Errorf("Deliver() after TTL: ok = true, want false")
	}
	status := s.Status("alice-sub", "vdi-abc123", "session-1")
	if status.Active {
		t.Errorf("Status() after TTL: Active = true, want false")
	}
	if _, ok := s.Introspect(token); ok {
		t.Errorf("Introspect() after TTL: ok = true, want false")
	}

	s.mu.Lock()
	_, stillPresent := s.grants[gitGrantKey("vdi-abc123", "session-1")]
	s.mu.Unlock()
	if stillPresent {
		t.Errorf("expired grant was not purged from the store")
	}
}

func TestGitCredentialStore_Revoke_RequiresMatchingSubject(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	if ok := s.Revoke("mallory-sub", "vdi-abc123", "session-1"); ok {
		t.Errorf("Revoke() with wrong subject: ok = true, want false")
	}
	if _, ok := s.Deliver("vdi-abc123", "session-1"); !ok {
		t.Errorf("grant was revoked despite subject mismatch")
	}

	if ok := s.Revoke("alice-sub", "vdi-abc123", "session-1"); !ok {
		t.Errorf("Revoke() with correct subject: ok = false, want true")
	}
	if _, ok := s.Deliver("vdi-abc123", "session-1"); ok {
		t.Errorf("Deliver() after Revoke: ok = true, want false")
	}
}

func TestGitCredentialStore_RevokeSession_NoSubjectCheck(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	s.RevokeSession("vdi-abc123", "session-1")

	if _, ok := s.Deliver("vdi-abc123", "session-1"); ok {
		t.Errorf("Deliver() after RevokeSession: ok = true, want false")
	}
}

func TestGitCredentialStore_Issue_RotationInvalidatesPreviousToken(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("first Issue() error = %v", err)
	}
	first, ok := s.Deliver("vdi-abc123", "session-1")
	if !ok {
		t.Fatalf("Deliver() after first Issue: ok = false")
	}
	firstToken := first.Token()

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("second (rotating) Issue() error = %v", err)
	}

	if _, ok := s.Introspect(firstToken); ok {
		t.Errorf("Introspect() of the rotated-out token: ok = true, want false")
	}

	second, ok := s.Deliver("vdi-abc123", "session-1")
	if !ok {
		t.Fatalf("Deliver() after rotation: ok = false")
	}
	if second.Token() == firstToken {
		t.Errorf("rotation minted the same token twice")
	}
	if _, ok := s.Introspect(second.Token()); !ok {
		t.Errorf("Introspect() of the new token: ok = false, want true")
	}
}

func TestGitCredentialStore_Deliver_BindsToNamespaceAndSession(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-a", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	if _, ok := s.Deliver("vdi-abc123", "session-b"); ok {
		t.Errorf("Deliver() for a different session name in the same namespace: ok = true, want false")
	}
	if _, ok := s.Deliver("vdi-other999", "session-a"); ok {
		t.Errorf("Deliver() for the same session name in a different namespace: ok = true, want false")
	}
	if _, ok := s.Deliver("vdi-abc123", "session-a"); !ok {
		t.Errorf("Deliver() for the correct namespace/session: ok = false, want true")
	}
}

func TestGitGrant_String_RedactsToken(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	grant, ok := s.Deliver("vdi-abc123", "session-1")
	if !ok {
		t.Fatalf("Deliver() ok = false")
	}

	rendered := fmt.Sprintf("%v", grant)
	if strings.Contains(rendered, grant.Token()) {
		t.Errorf("%%v of a GitGrant leaked the token: %s", rendered)
	}
	renderedPlus := fmt.Sprintf("%+v", grant)
	if strings.Contains(renderedPlus, grant.Token()) {
		t.Errorf("%%+v of a GitGrant leaked the token: %s", renderedPlus)
	}
	if !strings.Contains(rendered, "redacted") {
		t.Errorf("String() does not mention redaction: %s", rendered)
	}
}

func TestGitCredentialStore_Concurrent_IssueRevokeIntrospect(t *testing.T) {
	s := NewGitCredentialStore() // real clock: this test exercises concurrency, not TTL

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		i := i
		wg.Add(3)
		go func() {
			defer wg.Done()
			sessionName := fmt.Sprintf("session-%d", i%5)
			_, _ = s.Issue("subject", "vdi-concurrent", sessionName, "vdi-user")
		}()
		go func() {
			defer wg.Done()
			sessionName := fmt.Sprintf("session-%d", i%5)
			s.RevokeSession("vdi-concurrent", sessionName)
		}()
		go func() {
			defer wg.Done()
			sessionName := fmt.Sprintf("session-%d", i%5)
			if grant, ok := s.Deliver("vdi-concurrent", sessionName); ok {
				_, _ = s.Introspect(grant.Token())
			}
		}()
	}
	wg.Wait()
}

func TestGitCredentialStore_Status_RequiresMatchingSubject(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	status := s.Status("mallory-sub", "vdi-abc123", "session-1")
	if status.Active {
		t.Errorf("Status() with wrong subject: Active = true, want false")
	}

	status = s.Status("alice-sub", "vdi-abc123", "session-1")
	if !status.Active {
		t.Errorf("Status() with correct subject: Active = false, want true")
	}
}

func TestGitCredentialStore_Reset_ClearsGrants(t *testing.T) {
	start := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	s := newTestGitCredentialStore(start)

	if _, err := s.Issue("alice-sub", "vdi-abc123", "session-1", "vdi-alice"); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	s.Reset()

	if _, ok := s.Deliver("vdi-abc123", "session-1"); ok {
		t.Errorf("Deliver() after Reset: ok = true, want false")
	}
}
