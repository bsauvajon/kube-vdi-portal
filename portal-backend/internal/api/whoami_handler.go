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
	return gin.H{
		"userId":      c.GetString("userId"),
		"username":    c.GetString("username"),
		"displayName": c.GetString("displayName"),
		"email":       c.GetString("email"),
		"picture":     c.GetString("picture"),
		"uid":         c.GetInt64("posixUid"),
		"gid":         c.GetInt64("posixGid"),
		"isOperator":  isOperator,
	}
}

// Whoami reports the caller's identity as authenticated by OIDCAuthMiddleware.
// The user portal probes it on load to render the profile menu in the header
// (Story: "afficher les informations du profil utilisateur"). Like the operator
// whoami, it deliberately serves the server-authorised identity rather than
// claims the browser could edit.
func Whoami(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"data": identityPayload(c, false)})
}
