package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// gitSessionPreamble resolves + authorises the session for GenerateGitToken,
// GetGitTokenStatus, and RevokeGitToken, dual-mode (live CRD / mock store).
// It mirrors GenerateVncSessionToken's checks: valid userId, valid DNS name,
// session exists, spec.user == userId, status Running. Writes the error
// response itself and returns ok=false on failure.
func gitSessionPreamble(c *gin.Context) (userId, namespace, name string, ok bool) {
	userIdVal, exists := c.Get("userId")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": gin.H{
				"code":    "UNAUTHORIZED",
				"message": "Utilisateur non authentifié.",
			},
		})
		return "", "", "", false
	}
	userId = userIdVal.(string)
	namespace = HashUserNamespace(userId)
	name = c.Param("id")

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return "", "", "", false
	}

	if !isValidK8sName(name) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide.",
			},
		})
		return "", "", "", false
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{
					"error": gin.H{
						"code":    "SESSION_NOT_FOUND",
						"message": fmt.Sprintf("La session VDI '%s' n'existe pas.", name),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Erreur lors de la récupération de la session.",
					},
				})
			}
			return "", "", "", false
		}

		specUser, found, _ := unstructured.NestedString(session.Object, "spec", "user")
		if !found || specUser != userId {
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "Vous n'êtes pas autorisé à accéder à cette session VDI.",
				},
			})
			return "", "", "", false
		}

		statusStr, found, _ := unstructured.NestedString(session.Object, "status", "status")
		if !found || statusStr != v1alpha1.VdiSessionStatusRunning {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_RUNNING",
					"message": "La session VDI n'est pas démarrée.",
				},
			})
			return "", "", "", false
		}

		return userId, namespace, name, true
	}

	store.mu.RLock()
	sess, exists := store.sessions[namespace+"/"+name]
	store.mu.RUnlock()

	if !exists {
		c.JSON(http.StatusNotFound, gin.H{
			"error": gin.H{
				"code":    "SESSION_NOT_FOUND",
				"message": fmt.Sprintf("La session VDI '%s' n'existe pas.", name),
			},
		})
		return "", "", "", false
	}

	sessUser, _ := sess["user"].(string)
	if sessUser != userId {
		c.JSON(http.StatusForbidden, gin.H{
			"error": gin.H{
				"code":    "FORBIDDEN",
				"message": "Vous n'êtes pas autorisé à accéder à cette session VDI.",
			},
		})
		return "", "", "", false
	}

	statusStr, _ := sess["status"].(string)
	if statusStr != v1alpha1.VdiSessionStatusRunning {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": gin.H{
				"code":    "SESSION_NOT_RUNNING",
				"message": "La session VDI n'est pas démarrée.",
			},
		})
		return "", "", "", false
	}

	return userId, namespace, name, true
}

// gitGrantStatusJSON renders a security.GitGrantStatus into the browser-facing
// shape - deliberately never includes the token (D2: the browser triggers
// issuance, it never sees the secret).
func gitGrantStatusJSON(sessionId string, status security.GitGrantStatus) gin.H {
	data := gin.H{
		"sessionId": sessionId,
		"status":    "NONE",
	}
	if status.Active {
		data["status"] = "ACTIVE"
		data["username"] = status.Username
		data["expiresAt"] = status.ExpiresAt.UTC().Format(time.RFC3339)
		data["remainingSeconds"] = status.RemainingSeconds
		data["deliveredToGuest"] = status.DeliveredToGuest
	}
	return data
}

// GenerateGitToken handles POST /api/v1/vdi-sessions/:id/git-token: mints
// (or rotates) a transient git credential grant for the session (CAP-25).
// The token itself is never returned here - only the heartbeat leg
// (HandleAgentHeartbeat) ever delivers it, to the session's own
// agent-authenticated guest VM.
func GenerateGitToken(c *gin.Context) {
	userId, namespace, name, ok := gitSessionPreamble(c)
	if !ok {
		return
	}

	// Distinguish activation (201 Created) from rotation (200 OK): see the
	// response selection below.
	hadActive := security.GitCredentials.Status(userId, namespace, name).Active

	username := "vdi-" + ResolveUsername(c)
	status, err := security.GitCredentials.Issue(userId, namespace, name, username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "GIT_TOKEN_ISSUE_FAILED",
				"message": "Impossible d'émettre le jeton d'accès Git.",
			},
		})
		return
	}

	// Review fix: POST on an existing grant is a ROTATION (the store
	// invalidates the previous token and mints a new one) - 200 OK, not 201
	// Created. The UI can distinguish "activated" from "regenerated" via the
	// delivered flag in the returned status.
	w := http.StatusOK
	if !hadActive {
		w = http.StatusCreated
	}
	c.JSON(w, gin.H{"data": gitGrantStatusJSON(name, status)})
}

// GetGitTokenStatus handles GET /api/v1/vdi-sessions/:id/git-token.
func GetGitTokenStatus(c *gin.Context) {
	userId, namespace, name, ok := gitSessionPreamble(c)
	if !ok {
		return
	}

	status := security.GitCredentials.Status(userId, namespace, name)
	c.JSON(http.StatusOK, gin.H{"data": gitGrantStatusJSON(name, status)})
}

// RevokeGitToken handles DELETE /api/v1/vdi-sessions/:id/git-token.
func RevokeGitToken(c *gin.Context) {
	userId, namespace, name, ok := gitSessionPreamble(c)
	if !ok {
		return
	}

	if !security.GitCredentials.Revoke(userId, namespace, name) {
		c.JSON(http.StatusNotFound, gin.H{
			"error": gin.H{
				"code":    "GIT_GRANT_NOT_FOUND",
				"message": "Aucun accès Git actif pour cette session.",
			},
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": gin.H{"sessionId": name, "status": "REVOKED"}})
}

// GitCredentialIntrospectionEnabled mirrors CrossClusterModeEnabled(): the
// introspection endpoint is an availability oracle for a bearer token, so it
// is off unless a deployment actually fronts a git remote with it.
func GitCredentialIntrospectionEnabled() bool {
	return os.Getenv("GIT_CREDENTIAL_INTROSPECTION") == "true"
}

// introspectGitCredentialRequest is the body IntrospectGitCredential expects.
type introspectGitCredentialRequest struct {
	Token string `json:"token" binding:"required"`
}

// gitCredentialInvalid mirrors unauthorizedAgent's non-leaking error shape:
// unknown, expired, and revoked tokens all get the same generic response, so
// a caller can't distinguish why introspection refused.
func gitCredentialInvalid(c *gin.Context) {
	c.JSON(http.StatusUnauthorized, gin.H{
		"error": gin.H{
			"code":    "GIT_CREDENTIAL_INVALID",
			"message": "Jeton Git invalide ou expiré.",
		},
	})
}

// IntrospectGitCredential handles POST /api/v1/internal/git-credential/introspect
// (gated by GitCredentialIntrospectionEnabled, §2.8): resolves a git
// credential token presented by a remote fronting a git server, without
// exposing the token itself. Disabled by default in router.go - only
// registered when GIT_CREDENTIAL_INTROSPECTION=true.
func IntrospectGitCredential(c *gin.Context) {
	var req introspectGitCredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Token == "" {
		gitCredentialInvalid(c)
		return
	}

	grant, ok := security.GitCredentials.Introspect(req.Token)
	if !ok {
		gitCredentialInvalid(c)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"active":    true,
			"subject":   grant.Subject,
			"sessionId": grant.SessionName,
			"expiresAt": grant.ExpiresAt.UTC().Format(time.RFC3339),
		},
	})
}
