package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// PortProxyDomain / PortProxyPolicy / PortProxyTokenTTL are snapshotted from
// the environment by SetupRouter, exactly like operatorCfg, so this handler
// and the proxy middleware (internal/proxy) always agree on the same domain
// and whitelist.
var (
	PortProxyDomain   string
	PortProxyPolicy   security.PortPolicy
	PortProxyTokenTTL time.Duration
)

// Port has no binding:"required" tag on purpose: 0 is both Go's int zero
// value and an already-invalid port, so the explicit 1..65535 range check
// below covers it directly and reports INVALID_PORT rather than a generic
// binding error.
type portTokenRequest struct {
	Port int `json:"port"`
}

// GeneratePortAccessToken handles POST /api/v1/vdi-sessions/:id/port-token.
// Mirrors GenerateVncSessionToken (ownership + Running checks, single-use
// short-lived token) and additionally enforces the port allowlist (D3).
func GeneratePortAccessToken(c *gin.Context) {
	userIdVal, exists := c.Get("userId")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": gin.H{
				"code":    "UNAUTHORIZED",
				"message": "Utilisateur non authentifié.",
			},
		})
		return
	}
	userId := userIdVal.(string)

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	name := c.Param("id")
	if !isValidK8sName(name) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide.",
			},
		})
		return
	}

	if PortProxyDomain == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": gin.H{
				"code":    "PORT_PROXY_NOT_CONFIGURED",
				"message": "Le proxy de port applicatif n'est pas configuré sur ce déploiement.",
			},
		})
		return
	}

	var req portTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": err.Error(),
			},
		})
		return
	}

	if req.Port < 1 || req.Port > 65535 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PORT",
				"message": "Le port doit être compris entre 1 et 65535.",
			},
		})
		return
	}

	if !PortProxyPolicy.IsAllowed(req.Port) {
		c.JSON(http.StatusForbidden, gin.H{
			"error": gin.H{
				"code":    "PORT_NOT_ALLOWED",
				"message": fmt.Sprintf("Le port %d n'est pas exposable. Ports autorisés : %v.", req.Port, PortProxyPolicy.List()),
			},
		})
		return
	}

	namespace := HashUserNamespace(userId)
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
			return
		}

		specUser, found, _ := unstructured.NestedString(session.Object, "spec", "user")
		if !found || specUser != userId {
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "Vous n'êtes pas autorisé à accéder à cette session VDI.",
				},
			})
			return
		}

		statusStr, found, _ := unstructured.NestedString(session.Object, "status", "status")
		if !found || statusStr != v1alpha1.VdiSessionStatusRunning {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_RUNNING",
					"message": "La session VDI n'est pas démarrée.",
				},
			})
			return
		}
	} else {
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
			return
		}

		sessUser, _ := sess["user"].(string)
		if sessUser != userId {
			c.JSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"code":    "FORBIDDEN",
					"message": "Vous n'êtes pas autorisé à accéder à cette session VDI.",
				},
			})
			return
		}

		statusStr, _ := sess["status"].(string)
		if statusStr != v1alpha1.VdiSessionStatusRunning {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_RUNNING",
					"message": "La session VDI n'est pas démarrée.",
				},
			})
			return
		}
	}

	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "INTERNAL_ERROR",
				"message": "Erreur lors de la génération du jeton de sécurité.",
			},
		})
		return
	}
	token := hex.EncodeToString(b)

	if !TokenVerifier.RegisterPortToken(token, userId, name, req.Port, PortProxyTokenTTL) {
		// Bounded token store full (fail-closed): refuse to mint rather than
		// silently drop the grant.
		slog.Warn("port-token: token store at capacity, refusing to mint", "user", userId, "session", name, "port", req.Port)
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": gin.H{
				"code":    "PORT_TOKEN_STORE_FULL",
				"message": "Trop de jetons d'accès actifs, réessayez dans quelques instants.",
			},
		})
		return
	}

	slug := security.UserHostSlug(userId)
	host := fmt.Sprintf("%d-%s.%s", req.Port, slug, PortProxyDomain)
	// Derive the access-URL scheme from the request, like secureCookie does
	// for the cookie's Secure flag: the production ingress always sets
	// X-Forwarded-Proto (=> https), while plain-HTTP dev deployments (mock /
	// k3d, documented in docs/deployment/local.md) get a usable http:// URL.
	scheme := "https"
	if proto := c.GetHeader("X-Forwarded-Proto"); proto == "http" || proto == "https" {
		scheme = proto
	} else if c.Request.TLS != nil {
		scheme = "https"
	} else {
		// No proxy hints and no TLS: plain-HTTP dev. The minted URL would be
		// unusable in https form - and the cookie is issued without Secure on
		// this path anyway (see proxy.secureCookie).
		scheme = "http"
	}
	accessURL := fmt.Sprintf("%s://%s/__vdi/auth?token=%s&r=%s", scheme, host, token, url.QueryEscape("/"))

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"token":     token,
			"url":       accessURL,
			"host":      host,
			"expiresIn": int(PortProxyTokenTTL.Seconds()),
		},
	})
}

// GetPortProxyConfig handles GET /api/v1/port-proxy/config: what the UI needs
// to render the "open a port" control (enabled, domain, allowed ports, and
// the caller's own host slug).
func GetPortProxyConfig(c *gin.Context) {
	userIdVal, exists := c.Get("userId")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": gin.H{
				"code":    "UNAUTHORIZED",
				"message": "Utilisateur non authentifié.",
			},
		})
		return
	}
	userId, _ := userIdVal.(string)

	enabled := PortProxyDomain != ""
	resp := gin.H{
		"enabled":      enabled,
		"domain":       PortProxyDomain,
		"allowedPorts": PortProxyPolicy.List(),
		"hostTemplate": "<port>-<slug>." + PortProxyDomain,
	}
	if enabled && userId != "" {
		resp["slug"] = security.UserHostSlug(userId)
	} else {
		resp["slug"] = ""
	}

	c.JSON(http.StatusOK, gin.H{"data": resp})
}
