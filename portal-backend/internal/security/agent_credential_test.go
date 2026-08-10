package security

import (
	"errors"
	"testing"
	"time"
)

func lookupFunc(secrets map[string]string) func(namespace, name string) (string, error) {
	return func(namespace, name string) (string, error) {
		v, ok := secrets[namespace+"/"+name]
		if !ok {
			return "", errors.New("secret not found")
		}
		return v, nil
	}
}

func TestIssueAgentToken_ValidTokenRoundTrips(t *testing.T) {
	secrets := map[string]string{"vdi-abc123/session-1": "top-secret-value"}

	token, err := IssueAgentToken("vdi-abc123", "session-1", secrets["vdi-abc123/session-1"], time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	namespace, name, secret, err := ValidateAgentToken(token, lookupFunc(secrets))
	if err != nil {
		t.Fatalf("ValidateAgentToken() error = %v, want nil", err)
	}
	if namespace != "vdi-abc123" || name != "session-1" {
		t.Errorf("ValidateAgentToken() = (%q, %q), want (vdi-abc123, session-1)", namespace, name)
	}
	if secret != "top-secret-value" {
		t.Errorf("ValidateAgentToken() resolved secret = %q, want top-secret-value", secret)
	}
}

func TestValidateAgentToken_ExpiredTokenRejected(t *testing.T) {
	secrets := map[string]string{"vdi-abc123/session-1": "top-secret-value"}

	token, err := IssueAgentToken("vdi-abc123", "session-1", secrets["vdi-abc123/session-1"], -time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	if _, _, _, err := ValidateAgentToken(token, lookupFunc(secrets)); err != ErrInvalidAgentToken {
		t.Errorf("ValidateAgentToken() error = %v, want ErrInvalidAgentToken", err)
	}
}

func TestValidateAgentToken_MalformedTokenRejected(t *testing.T) {
	secrets := map[string]string{"vdi-abc123/session-1": "top-secret-value"}

	if _, _, _, err := ValidateAgentToken("not-a-jwt", lookupFunc(secrets)); err != ErrInvalidAgentToken {
		t.Errorf("ValidateAgentToken() error = %v, want ErrInvalidAgentToken", err)
	}
}

func TestValidateAgentToken_UnknownSessionRejected(t *testing.T) {
	secrets := map[string]string{"vdi-abc123/session-1": "top-secret-value"}

	token, err := IssueAgentToken("vdi-abc123", "session-1", secrets["vdi-abc123/session-1"], time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	// Lookup that knows nothing about this session (e.g. session deleted).
	if _, _, _, err := ValidateAgentToken(token, lookupFunc(map[string]string{})); err != ErrInvalidAgentToken {
		t.Errorf("ValidateAgentToken() error = %v, want ErrInvalidAgentToken", err)
	}
}

// TestValidateAgentToken_CrossSessionForgeryRejected is the critical test per
// Story 2.6 AC3: a VM possessing its own valid agent secret must not be able
// to forge a token that validates as a *different* VM's session, even though
// it can freely set the Subject claim to any namespace/name it likes. The
// signature is only valid under the secret belonging to the claimed session,
// which the forging VM does not possess.
func TestValidateAgentToken_CrossSessionForgeryRejected(t *testing.T) {
	secrets := map[string]string{
		"vdi-abc123/session-a": "secret-a",
		"vdi-abc123/session-b": "secret-b",
	}

	// VM for session-a signs a token but claims to be session-b.
	forged, err := IssueAgentToken("vdi-abc123", "session-b", secrets["vdi-abc123/session-a"], time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	if _, _, _, err := ValidateAgentToken(forged, lookupFunc(secrets)); err != ErrInvalidAgentToken {
		t.Errorf("ValidateAgentToken() error = %v, want ErrInvalidAgentToken (forged cross-session token)", err)
	}
}

func TestValidateAgentToken_WrongSecretRejected(t *testing.T) {
	secrets := map[string]string{"vdi-abc123/session-1": "correct-secret"}

	token, err := IssueAgentToken("vdi-abc123", "session-1", "wrong-secret", time.Minute)
	if err != nil {
		t.Fatalf("IssueAgentToken() error = %v", err)
	}

	if _, _, _, err := ValidateAgentToken(token, lookupFunc(secrets)); err != ErrInvalidAgentToken {
		t.Errorf("ValidateAgentToken() error = %v, want ErrInvalidAgentToken", err)
	}
}

func TestValidateAgentToken_PathTraversalRejected(t *testing.T) {
	secrets := map[string]string{"vdi-abc123/session-1": "correct-secret"}

	// Subject containing path traversal or invalid characters.
	invalidSubjects := []struct {
		ns   string
		name string
	}{
		{"vdi-abc123", "../session-1"},
		{"vdi-abc123/..", "session-1"},
		{"vdi-system", "session-1"}, // if we only want vdi-<hash> namespaces or default K8s names
		{"vdi-abc123", "session-1/extra"},
		{"vdi-abc@123", "session-1"},
	}

	for _, tc := range invalidSubjects {
		token, err := IssueAgentToken(tc.ns, tc.name, "correct-secret", time.Minute)
		if err != nil {
			// Issue might allow it if it just prints it, but validation MUST reject it.
			continue
		}
		if _, _, _, err := ValidateAgentToken(token, lookupFunc(secrets)); err != ErrInvalidAgentToken {
			t.Errorf("ValidateAgentToken(%s/%s) error = %v, want ErrInvalidAgentToken", tc.ns, tc.name, err)
		}
	}
}
