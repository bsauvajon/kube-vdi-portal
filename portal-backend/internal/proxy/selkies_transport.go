package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"time"
)

// NewTunnelTransport retourne un transport HTTP qui diale chaque connexion via
// le tunnel workload-agent (DialSession), comme la branche cross-cluster de
// HijackVncConnection. TLS non vérifié (certificat auto-signé de l'invité).
func NewTunnelTransport(timeout time.Duration) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			stream, err := DialSession(newTunnelSessionID(host), host, int64(port))
			if err != nil {
				return nil, err
			}
			return tunnelNetConn{stream}, nil
		},
	}
}
