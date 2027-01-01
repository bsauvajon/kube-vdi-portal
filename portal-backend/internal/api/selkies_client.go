package api

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"kube-vdi/backend/internal/desktop/selkies"
	"kube-vdi/backend/internal/proxy"
)

// newSelkiesClient construit un client HTTP vers l'API opérateur du serveur
// Selkies de la session invitée. En mode cross-cluster, le transport passe par
// le tunnel workload-agent (même choix que le proxy VNC).
func newSelkiesClient(ip string, port int64, masterToken, subfolder string) *selkies.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // trust réseau/NetworkPolicy (invité, certificat auto-signé)
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	if CrossClusterModeEnabled() {
		tr = proxy.NewTunnelTransport(5 * time.Second)
	}
	return &selkies.Client{
		Origin:      fmt.Sprintf("https://%s:%d", ip, port),
		Subfolder:   subfolder,
		MasterToken: masterToken,
		HTTP:        &http.Client{Timeout: 10 * time.Second, Transport: tr},
	}
}

func selkiesSubfolder(name string) string {
	return "/api/v1/vdi-sessions/" + url.PathEscape(name) + "/vnc"
}

// generateSelkiesSessionToken returns a random 32-hex-character session token.
func generateSelkiesSessionToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
