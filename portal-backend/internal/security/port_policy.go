package security

import (
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
)

// DefaultAllowedPortProxyPorts is the v1 whitelist (issue #13, D3).
var DefaultAllowedPortProxyPorts = []int{3000, 8000, 8080, 8888}

// deniedPortProxyPorts can never be exposed, whatever PORT_PROXY_ALLOWED_PORTS
// says - a defense-in-depth denylist that the port-proxy config cannot
// override, since it also gates internal/api's token-minting handler.
var deniedPortProxyPorts = map[int]struct{}{22: {}}

// isDeniedPort reports whether port is on the hard denylist (e.g. SSH).
func isDeniedPort(port int) bool {
	_, denied := deniedPortProxyPorts[port]
	return denied
}

// PortPolicy is an immutable, snapshotted allowlist of exposable VM ports,
// shared by the token-minting handler (internal/api) and the reverse proxy
// (internal/proxy) so both sides of the application-port proxy always agree.
type PortPolicy struct {
	allowed map[int]struct{}
}

// NewPortPolicy builds a policy from an explicit list (tests, callers). Ports
// outside 1..65535 are dropped; the hard denylist always applies.
func NewPortPolicy(ports []int) PortPolicy {
	allowed := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		if _, denied := deniedPortProxyPorts[p]; denied {
			continue
		}
		allowed[p] = struct{}{}
	}
	return PortPolicy{allowed: allowed}
}

// NewPortPolicyFromEnv reads PORT_PROXY_ALLOWED_PORTS ("3000,8000,...").
// Empty/unset falls back to DefaultAllowedPortProxyPorts. Invalid entries are
// skipped with a warning; denied ports are always removed regardless of what
// the environment says.
func NewPortPolicyFromEnv() PortPolicy {
	raw := os.Getenv("PORT_PROXY_ALLOWED_PORTS")
	if strings.TrimSpace(raw) == "" {
		return NewPortPolicy(append([]int(nil), DefaultAllowedPortProxyPorts...))
	}

	var ports []int
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 {
			slog.Warn("port-policy: ignoring invalid entry in PORT_PROXY_ALLOWED_PORTS", "entry", s)
			continue
		}
		if isDeniedPort(p) {
			// Audible counterpart to the invalid-entry warning: an operator
			// listing e.g. "22,3000" must see WHY 22 never becomes exposable
			// instead of discovering it through silent 502s.
			slog.Warn("port-policy: PORT_PROXY_ALLOWED_PORTS explicitly lists a hard-denied port; it will never be exposable", "port", p)
			continue
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		slog.Warn("port-policy: PORT_PROXY_ALLOWED_PORTS produced an empty allowlist (all entries invalid or denied); no application port can be exposed", "value", raw)
	}
	return NewPortPolicy(ports)
}

// IsAllowed reports whether port may be exposed through the application-port
// proxy: present in the allowlist and not in the hard denylist.
func (p PortPolicy) IsAllowed(port int) bool {
	_, ok := p.allowed[port]
	return ok
}

// List returns a sorted copy of the allowed ports, for the /port-proxy/config
// API response - never the internal map, so callers cannot mutate the policy.
func (p PortPolicy) List() []int {
	out := make([]int, 0, len(p.allowed))
	for port := range p.allowed {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}
