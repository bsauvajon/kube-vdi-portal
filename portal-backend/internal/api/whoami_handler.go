package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// identityPayload builds the shared identity envelope served by both whoami
// endpoints (user portal and operator console). Every field comes from the gin
// context that OIDCAuthMiddleware populated from a token it accepted — never
// from client-controlled input. The frontends render the header profile menu
// from it, so it must stay cheap and touch no Kubernetes resource.
func identityPayload(c *gin.Context, isOperator bool) gin.H {
	payload := gin.H{
		"userId":        c.GetString("userId"),
		"username":      c.GetString("username"),
		"displayName":   c.GetString("displayName"),
		"email":         c.GetString("email"),
		"picture":       c.GetString("picture"),
		"emailVerified": c.GetBool("emailVerified"),
		"isOperator":    isOperator,
	}
	// Only publish uid/gid when the middleware actually set them, so the
	// contract (`uid?: number` / `gid?: number` in TypeScript) is real: a
	// caller that never went through a branch populating POSIX claims must
	// not see a fabricated 0.
	if v, ok := c.Get("posixUid"); ok {
		payload["uid"] = v
	}
	if v, ok := c.Get("posixGid"); ok {
		payload["gid"] = v
	}
	return payload
}

// Whoami reports the caller's identity as authenticated by OIDCAuthMiddleware.
// The user portal probes it on load to render the profile menu in the header
// (Story: "afficher les informations du profil utilisateur"). Like the operator
// whoami, it deliberately serves the server-authorised identity rather than
// claims the browser could edit.
func Whoami(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"data": identityPayload(c, false)})
}
