package security

import (
	"testing"
	"time"
)

func TestTunnelCredentialIssuer_ValidTokenAccepted(t *testing.T) {
	issuer, err := NewTunnelCredentialIssuer(15 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}

	token, err := issuer.IssueToken()
	if err != nil {
		t.Fatalf("IssueToken() error = %v", err)
	}

	if err := issuer.ValidateToken(token); err != nil {
		t.Errorf("ValidateToken() error = %v, want nil", err)
	}
}

func TestTunnelCredentialIssuer_ExpiredTokenRejected(t *testing.T) {
	issuer, err := NewTunnelCredentialIssuer(-1 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}

	token, err := issuer.IssueToken()
	if err != nil {
		t.Fatalf("IssueToken() error = %v", err)
	}

	if err := issuer.ValidateToken(token); err != ErrInvalidTunnelToken {
		t.Errorf("ValidateToken() error = %v, want ErrInvalidTunnelToken", err)
	}
}

func TestTunnelCredentialIssuer_MalformedTokenRejected(t *testing.T) {
	issuer, err := NewTunnelCredentialIssuer(15 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}

	if err := issuer.ValidateToken("not-a-jwt"); err != ErrInvalidTunnelToken {
		t.Errorf("ValidateToken() error = %v, want ErrInvalidTunnelToken", err)
	}
}

func TestTunnelCredentialIssuer_TokenFromDifferentIssuerRejected(t *testing.T) {
	issuerA, err := NewTunnelCredentialIssuer(15 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}
	issuerB, err := NewTunnelCredentialIssuer(15 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}

	token, err := issuerA.IssueToken()
	if err != nil {
		t.Fatalf("IssueToken() error = %v", err)
	}

	if err := issuerB.ValidateToken(token); err != ErrInvalidTunnelToken {
		t.Errorf("ValidateToken() error = %v, want ErrInvalidTunnelToken (different signing key)", err)
	}
}

func TestTunnelCredentialIssuer_RotationProducesNewValidatableToken(t *testing.T) {
	// "Rotation" per Task 3/AD-5 means a fresh issuer (new signing key) is
	// swapped in periodically; simulate that by issuing from two distinct
	// issuers and confirming each only validates its own tokens, and a
	// freshly-issued token after "rotation" (issuerB) still validates.
	issuerA, err := NewTunnelCredentialIssuer(15 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}
	tokenA, err := issuerA.IssueToken()
	if err != nil {
		t.Fatalf("IssueToken() error = %v", err)
	}
	if err := issuerA.ValidateToken(tokenA); err != nil {
		t.Fatalf("pre-rotation ValidateToken() error = %v, want nil", err)
	}

	issuerB, err := NewTunnelCredentialIssuer(15 * time.Minute)
	if err != nil {
		t.Fatalf("NewTunnelCredentialIssuer() error = %v", err)
	}
	tokenB, err := issuerB.IssueToken()
	if err != nil {
		t.Fatalf("IssueToken() error = %v", err)
	}
	if err := issuerB.ValidateToken(tokenB); err != nil {
		t.Errorf("post-rotation ValidateToken() error = %v, want nil", err)
	}
}
