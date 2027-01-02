package proxy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNewTunnelTransport_SkipsTLSVerification(t *testing.T) {
	tr := NewTunnelTransport(5 * time.Second)
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected InsecureSkipVerify TLS config, got %+v", tr.TLSClientConfig)
	}
}

func TestNewTunnelTransport_DialsThroughDialSession(t *testing.T) {
	tr := NewTunnelTransport(5 * time.Second)
	_, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:6901")
	if !errors.Is(err, ErrNoAgentConnected) {
		t.Fatalf("expected ErrNoAgentConnected from tunnel dial, got %v", err)
	}
}

func TestNewTunnelTransport_RejectsAddrWithoutPort(t *testing.T) {
	tr := NewTunnelTransport(5 * time.Second)
	_, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1")
	if err == nil {
		t.Fatal("expected SplitHostPort error for addr without port")
	}
	if !strings.Contains(err.Error(), "missing port") {
		t.Fatalf("unexpected error: %v", err)
	}
}
