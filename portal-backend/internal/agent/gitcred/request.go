package gitcred

import (
	"bufio"
	"io"
	"strings"
)

// CredentialRequest is the parsed git-credential(1) stdin block: the keys
// git feeds a helper on its "get" call. Only the fields this helper reasons
// about are modelled; everything else (path, url, wwwauth[]) is ignored.
type CredentialRequest struct {
	Protocol string
	Host     string
	Path     string
}

// ParseCredentialRequest reads the key=value block git writes to a helper's
// stdin (one per line, until EOF). Unknown keys and the capability exchange
// (`capability[]=` lines, protocol v2) are ignored.
func ParseCredentialRequest(in io.Reader) CredentialRequest {
	var req CredentialRequest
	if in == nil {
		return req
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "protocol":
			req.Protocol = value
		case "host":
			req.Host = value
		case "path":
			req.Path = value
		}
	}
	return req
}

// RequestAllowed implements the review fix: the helper must NEVER answer for
// an arbitrary remote. A credential is offered only for protocol=https AND a
// host on the configured forge allowlist (AllowedGitHosts; empty list =
// never answer).
func RequestAllowed(req CredentialRequest, allowedHosts []string) bool {
	if req.Protocol != "https" {
		return false
	}
	if req.Host == "" {
		return false
	}
	for _, h := range allowedHosts {
		if strings.EqualFold(strings.TrimSpace(h), req.Host) {
			return true
		}
	}
	return false
}
