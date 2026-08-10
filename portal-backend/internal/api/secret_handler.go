package api

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// SecretGVR definitions for Secrets GVR
var SecretGVR = schema.GroupVersionResource{
	Group:    "",
	Version:  "v1",
	Resource: "secrets",
}

// CreateSecretRequest defines the JSON payload for creating/updating a secret
type CreateSecretRequest struct {
	Name  string `json:"name" binding:"required"`
	Value string `json:"value" binding:"required"`
	Type  string `json:"type" binding:"required"` // "ssh" | "env"
}

// UserSecretResponse defines the response metadata for a secret without exposing the sensitive value
type UserSecretResponse struct {
	Name      string    `json:"name"`
	Type      string    `json:"type"` // "ssh" | "env"
	CreatedAt time.Time `json:"createdAt"`
}

// In-memory mock storage for secrets during local development
type mockSecretStorage struct {
	mu      sync.RWMutex
	secrets map[string]map[string]interface{} // key format: namespace/secretName
}

var secretStore = &mockSecretStorage{
	secrets: make(map[string]map[string]interface{}),
}

// ClearSecretMockStore clears all mock secrets (mainly for testing)
func ClearSecretMockStore() {
	secretStore.mu.Lock()
	secretStore.secrets = make(map[string]map[string]interface{})
	secretStore.mu.Unlock()
}

// CreateUserSecret handles POST /api/v1/user-secrets
func CreateUserSecret(c *gin.Context) {
	userId := c.GetHeader("X-User-Id")
	if userId == "" {
		userId = "brice"
	}
	namespace := HashUserNamespace(userId)

	var req CreateSecretRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": err.Error(),
			},
		})
		return
	}

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	if !isValidK8sName(req.Name) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_SECRET_NAME",
				"message": "Le nom du secret doit être un nom DNS valide.",
			},
		})
		return
	}

	if req.Type != "ssh" && req.Type != "env" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_SECRET_TYPE",
				"message": "Le type de secret spécifié est invalide. Valeurs autorisées : ssh, env.",
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	if DynamicClient != nil {
		// Ensure namespace exists first
		err := EnsureNamespace(ctx, namespace, userId)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de provisionner le namespace utilisateur.",
				},
			})
			return
		}

		// Build Kubernetes Secret unstructured resource
		secret := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata": map[string]interface{}{
					"name":      req.Name,
					"namespace": namespace,
					"labels": map[string]interface{}{
						"vdi.corp.internal/secret-type": "user-secret",
					},
					"annotations": map[string]interface{}{
						"vdi.corp.internal/secret-key-type": req.Type,
					},
				},
				"stringData": map[string]interface{}{
					"value": req.Value,
				},
			},
		}

		// Try to Get first, to check if it exists so we do update or create
		existingSecret, getErr := DynamicClient.Resource(SecretGVR).Namespace(namespace).Get(ctx, req.Name, metav1.GetOptions{})
		if getErr == nil {
			// Update existing secret
			secret.SetResourceVersion(existingSecret.GetResourceVersion())
			_, err = DynamicClient.Resource(SecretGVR).Namespace(namespace).Update(ctx, secret, metav1.UpdateOptions{})
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": fmt.Sprintf("Erreur lors de la mise à jour du secret : %v", err),
					},
				})
				return
			}
		} else if apierrors.IsNotFound(getErr) {
			// Create new secret
			_, err = DynamicClient.Resource(SecretGVR).Namespace(namespace).Create(ctx, secret, metav1.CreateOptions{})
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": fmt.Sprintf("Erreur lors de la création du secret : %v", err),
					},
				})
				return
			}
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": fmt.Sprintf("Erreur de communication avec le cluster : %v", getErr),
				},
			})
			return
		}

		c.JSON(http.StatusCreated, gin.H{
			"data": gin.H{
				"name":   req.Name,
				"status": "Created",
			},
		})
	} else {
		// Mock Mode fallback
		compositeKey := fmt.Sprintf("%s/%s", namespace, req.Name)
		secretStore.mu.Lock()
		secretStore.secrets[compositeKey] = map[string]interface{}{
			"name":      req.Name,
			"namespace": namespace,
			"type":      req.Type,
			"value":     req.Value,
			"createdAt": time.Now(),
		}
		secretStore.mu.Unlock()

		c.JSON(http.StatusCreated, gin.H{
			"data": gin.H{
				"name":   req.Name,
				"status": "Created",
			},
		})
	}
}

// GetUserSecrets handles GET /api/v1/user-secrets
func GetUserSecrets(c *gin.Context) {
	userId := c.GetHeader("X-User-Id")
	if userId == "" {
		userId = "brice"
	}
	namespace := HashUserNamespace(userId)

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(SecretGVR).Namespace(namespace).List(ctx, metav1.ListOptions{
			LabelSelector: "vdi.corp.internal/secret-type=user-secret",
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": fmt.Sprintf("Impossible de lister les secrets depuis le cluster : %v", err),
				},
			})
			return
		}

		secrets := make([]UserSecretResponse, 0)
		for _, item := range list.Items {
			name := item.GetName()
			annotations := item.GetAnnotations()
			secType := "env"
			if annotations != nil {
				if t, ok := annotations["vdi.corp.internal/secret-key-type"]; ok {
					secType = t
				}
			}
			secrets = append(secrets, UserSecretResponse{
				Name:      name,
				Type:      secType,
				CreatedAt: item.GetCreationTimestamp().Time,
			})
		}

		c.JSON(http.StatusOK, gin.H{
			"data": secrets,
		})
	} else {
		// Mock Mode fallback
		secretStore.mu.RLock()
		secrets := make([]UserSecretResponse, 0)
		for _, s := range secretStore.secrets {
			if s["namespace"] == namespace {
				createdAt, _ := s["createdAt"].(time.Time)
				secrets = append(secrets, UserSecretResponse{
					Name:      s["name"].(string),
					Type:      s["type"].(string),
					CreatedAt: createdAt,
				})
			}
		}
		secretStore.mu.RUnlock()

		c.JSON(http.StatusOK, gin.H{
			"data": secrets,
		})
	}
}

// DeleteUserSecret handles DELETE /api/v1/user-secrets/:name
func DeleteUserSecret(c *gin.Context) {
	userId := c.GetHeader("X-User-Id")
	if userId == "" {
		userId = "brice"
	}
	namespace := HashUserNamespace(userId)
	name := c.Param("name")

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	if !isValidK8sName(name) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_SECRET_NAME",
				"message": "Le nom du secret doit être un nom DNS valide.",
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		err := DynamicClient.Resource(SecretGVR).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{
					"error": gin.H{
						"code":    "SECRET_NOT_FOUND",
						"message": fmt.Sprintf("Le secret '%s' n'existe pas.", name),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": fmt.Sprintf("Erreur lors de la suppression du secret : %v", err),
					},
				})
			}
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"name":   name,
				"status": "Deleted",
			},
		})
	} else {
		// Mock Mode fallback
		compositeKey := fmt.Sprintf("%s/%s", namespace, name)
		secretStore.mu.Lock()
		_, exists := secretStore.secrets[compositeKey]
		if exists {
			delete(secretStore.secrets, compositeKey)
			secretStore.mu.Unlock()
			c.JSON(http.StatusOK, gin.H{
				"data": gin.H{
					"name":   name,
					"status": "Deleted",
				},
			})
		} else {
			secretStore.mu.Unlock()
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "SECRET_NOT_FOUND",
					"message": fmt.Sprintf("Le secret '%s' n'existe pas.", name),
				},
			})
		}
	}
}
