package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"kube-vdi/backend/internal/proxy"
)

func TestNewSelkiesClient_Fields(t *testing.T) {
	t.Setenv("CROSS_CLUSTER_MODE", "")
	c := newSelkiesClient("10.0.0.5", 6901, "master-tok", selkiesSubfolder("my-session"))
	if c.Origin != "https://10.0.0.5:6901" {
		t.Errorf("Origin = %q, want https://10.0.0.5:6901", c.Origin)
	}
	if c.Subfolder != "/api/v1/vdi-sessions/my-session/vnc" {
		t.Errorf("Subfolder = %q, want /api/v1/vdi-sessions/my-session/vnc", c.Subfolder)
	}
	if c.MasterToken != "master-tok" {
		t.Errorf("MasterToken = %q, want master-tok", c.MasterToken)
	}
	if c.HTTP == nil {
		t.Fatal("HTTP client is nil")
	}
	if c.HTTP.Timeout != 10*time.Second {
		t.Errorf("HTTP.Timeout = %v, want 10s", c.HTTP.Timeout)
	}
	tr, ok := c.HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport = %T, want *http.Transport", c.HTTP.Transport)
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("expected InsecureSkipVerify TLS config, got %+v", tr.TLSClientConfig)
	}
}

func TestSelkiesSubfolder_EscapesName(t *testing.T) {
	got := selkiesSubfolder("a b")
	want := "/api/v1/vdi-sessions/a%20b/vnc"
	if got != want {
		t.Errorf("selkiesSubfolder = %q, want %q", got, want)
	}
}

func TestNewSelkiesClient_CrossClusterUsesTunnelTransport(t *testing.T) {
	t.Setenv("CROSS_CLUSTER_MODE", "true")
	c := newSelkiesClient("10.0.0.5", 6901, "master-tok", selkiesSubfolder("my-session"))
	tr, ok := c.HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport = %T, want *http.Transport", c.HTTP.Transport)
	}
	_, err := tr.DialContext(context.Background(), "tcp", "10.0.0.5:6901")
	if !errors.Is(err, proxy.ErrNoAgentConnected) {
		t.Fatalf("expected tunnel DialSession error ErrNoAgentConnected, got %v", err)
	}
}
