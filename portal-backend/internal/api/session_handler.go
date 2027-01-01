package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"

	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/desktop/selkies"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// GVR definitions for Custom Resources
var (
	ProfileGVR = schema.GroupVersionResource{
		Group:    "vdi.corp.internal",
		Version:  "v1alpha1",
		Resource: "vdiprofiles",
	}
)

// DNS-1123 label regex validator for Kubernetes names
var dns1123Regexp = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
var userIdRegex = regexp.MustCompile(`^[a-zA-Z0-9.@\-_]+$`)

// NfsMountPath is the path to the central NFS volume mount.
var NfsMountPath string

// NfsServerAddr is the NFS server host/IP that guest VMIs mount their home
// directory from - the zero-trust NetworkPolicy egress whitelist must admit
// this address, since guest kernel NFS mounts bypass the portal-backend pod
// entirely and go straight from the VMI pod to the NFS server.
var NfsServerAddr string

func isValidK8sName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	return dns1123Regexp.MatchString(name)
}

func isValidUserID(userId string) bool {
	return userIdRegex.MatchString(userId)
}

// generateMockAgentSecret mints a mock-mode stand-in for the per-VM agent
// credential Story 2.6 (AC3) generates in live mode via
// SessionController.ensureAgentCredentialSecret. Real random bytes (not a
// hardcoded literal) so mock-mode tests of the heartbeat/token-recovery
// handlers can exercise genuine mismatch cases.
func generateMockAgentSecret() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "mock-agent-secret-fallback"
	}
	return hex.EncodeToString(b)
}

// copyMap copies nested maps so callers can safely mutate a session snapshot.
func copyMap(src map[string]interface{}) map[string]interface{} {
	if src == nil {
		return nil
	}
	dst := make(map[string]interface{})
	for k, v := range src {
		if subMap, ok := v.(map[string]interface{}); ok {
			dst[k] = copyMap(subMap)
		} else {
			dst[k] = v
		}
	}
	return dst
}

// copyMockSessionForResponse snapshots a mock session for frontend responses.
// selkiesMasterToken is stored on the mock session map for the heartbeat mock
// path only and must never reach any frontend-facing response (same rule as
// status.desktopStack never carrying the token in live mode).
func copyMockSessionForResponse(src map[string]interface{}) map[string]interface{} {
	dst := copyMap(src)
	delete(dst, "selkiesMasterToken")
	return dst
}

// CreateSessionRequest defines the input payload for creating VDI sessions.
type CreateSessionRequest struct {
	Name            string `json:"name" binding:"required"`
	ProfileName     string `json:"profileName" binding:"required"`
	ResourceTier    string `json:"resourceTier" binding:"required"` // "Light" | "Standard" | "GPU"
	CustomImageName string `json:"customImageName"`
}

// InMemory mock storage for local development fallback
type mockStorage struct {
	mu            sync.RWMutex
	sessions      map[string]map[string]interface{}
	profiles      map[string]map[string]interface{}
	snippets      map[string]map[string]interface{}
	customImages  map[string]map[string]interface{}
	buildJobs     map[string]map[string]interface{}
	batchJobs     map[string]map[string]interface{}
	transferCases map[string]map[string]interface{}
	sizeProfiles  map[string]map[string]interface{}
	// agentSecrets holds each session's per-VM agent credential (Story 2.6
	// AC3), keyed by "namespace/name". Kept out of the sessions map
	// entirely (not just off "status") since live mode stores it as its own
	// Secret object, never inside the VdiSession, and mock mode mirrors that
	// separation rather than the sessions map's flat/status shape.
	agentSecrets map[string]string
}

var store = &mockStorage{
	sessions:      make(map[string]map[string]interface{}),
	transferCases: make(map[string]map[string]interface{}),
	agentSecrets:  make(map[string]string),
	profiles: map[string]map[string]interface{}{
		"cuda-python-scientific": {
			"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
			"displayName": "Environnement Deep Learning GPU",
			"description": "Ubuntu VDI with CUDA runtime, Python, and PyTorch",
			"defaultResources": map[string]interface{}{
				"cpu": "4",
				"ram": "8Gi",
				"gpu": "1",
			},
		},
		"golang-dev-standard": {
			"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
			"displayName": "Base Go & Docker Dev Tools",
			"description": "Ubuntu VDI with Go 1.22 compiler, git, and make",
			"defaultResources": map[string]interface{}{
				"cpu": "2",
				"ram": "4Gi",
			},
		},
		"light-python-dev": {
			"image":       "kasmweb/ubuntu-sharing-desktop:1.14.0",
			"displayName": "Lightweight Python Dev",
			"description": "Standard base VM with Python 3.10",
			"defaultResources": map[string]interface{}{
				"cpu": "1",
				"ram": "2Gi",
			},
		},
	},
	snippets: map[string]map[string]interface{}{
		"git-cli": {
			"displayName": "Git CLI",
			"type":        "apt",
			"description": "Installs Git CLI version control system",
			"script":      "git",
		},
		"htop-utility": {
			"displayName": "htop",
			"type":        "apt",
			"description": "Interactive process viewer for Unix",
			"script":      "htop",
		},
		"numpy-scientific": {
			"displayName": "NumPy",
			"type":        "pip",
			"description": "Scientific computing library for Python",
			"script":      "numpy",
		},
		"pandas-analysis": {
			"displayName": "Pandas",
			"type":        "pip",
			"description": "Data analysis toolkit for Python",
			"script":      "pandas",
		},
	},
	customImages: make(map[string]map[string]interface{}),
	buildJobs:    make(map[string]map[string]interface{}),
	batchJobs:    make(map[string]map[string]interface{}),
	sizeProfiles: builtinSizeProfileRows(),
}

// ClearMockStore clears all sessions from the in-memory mock store (for testing isolation)
func ClearMockStore() {
	store.mu.Lock()
	store.sessions = make(map[string]map[string]interface{})
	store.transferCases = make(map[string]map[string]interface{})
	store.agentSecrets = make(map[string]string)
	store.customImages = make(map[string]map[string]interface{})
	store.buildJobs = make(map[string]map[string]interface{})
	store.batchJobs = make(map[string]map[string]interface{})
	store.snippets = map[string]map[string]interface{}{
		"git-cli": {
			"displayName": "Git CLI",
			"type":        "apt",
			"description": "Installs Git CLI version control system",
			"script":      "git",
		},
		"htop-utility": {
			"displayName": "htop",
			"type":        "apt",
			"description": "Interactive process viewer for Unix",
			"script":      "htop",
		},
		"numpy-scientific": {
			"displayName": "NumPy",
			"type":        "pip",
			"description": "Scientific computing library for Python",
			"script":      "numpy",
		},
		"pandas-analysis": {
			"displayName": "Pandas",
			"type":        "pip",
			"description": "Data analysis toolkit for Python",
			"script":      "pandas",
		},
	}
	// Size profiles are reseeded to the built-in table (unlike `profiles`,
	// which persists across resets): the resolver and the operator CRUD both
	// read/write store.sizeProfiles in mock mode, so tests that mutate a tier
	// must each start from the canonical 3 tiers to stay deterministic. This
	// is the branch chosen for Task 4's "which branch keeps tests
	// deterministic" note in Story 7.4.
	store.sizeProfiles = builtinSizeProfileRows()
	store.mu.Unlock()
}

// CreateVdiSession handles POST /api/v1/vdi-sessions
func CreateVdiSession(c *gin.Context) {
	// 1. Extract user from X-User-Id header with a default fallback to brice
	userId := ResolveUserID(c)
	username := ResolveUsername(c)
	namespace := HashUserNamespace(userId)

	// 2. Validate request parameters
	var req CreateSessionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": err.Error(),
			},
		})
		return
	}

	// Validate user namespace compliance
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	// Chantier 1: fail-closed guest identity validation. The VM account is
	// named after the real login (username) with the IdP's uid/gid; a
	// reserved name or an out-of-range uid/gid is refused before any CRD is
	// created.
	uid, gid := security.UserPosixIDs(c)
	if err := security.ValidateGuestIdentity(username, uid, gid); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_IDENTITY",
				"message": err.Error(),
			},
		})
		return
	}

	// Validate name structure
	if !isValidK8sName(req.Name) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide (lettres minuscules, chiffres et tirets uniquement, max 63 caractères).",
			},
		})
		return
	}

	// Validate profile name structure
	if !isValidK8sName(req.ProfileName) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PROFILE_NAME",
				"message": "Le nom de profil doit être un nom DNS valide (lettres minuscules, chiffres et tirets uniquement, max 63 caractères).",
			},
		})
		return
	}

	// The reserved "global" profile carries GPO policy (Story 7.5, AC1), not
	// a selectable VM image - never a valid session profileName.
	if req.ProfileName == GlobalProfileName {
		c.JSON(http.StatusNotFound, gin.H{
			"error": gin.H{
				"code":    "PROFILE_NOT_FOUND",
				"message": fmt.Sprintf("Le profil spécifié '%s' n'existe pas.", req.ProfileName),
			},
		})
		return
	}

	// Resolve the resource tier (AC5): case-insensitive, falls back to the
	// built-in table when the CRD/CR is absent, and names the offending field
	// when the tier is unknown. The canonical tier stored on the session is the
	// VdiSizeProfile's own (lowercase) name, so it can always be resolved back
	// to a profile — see the 1st-pass review finding on re-resolvability.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	tierRes, canonicalTier, err := ResolveTier(ctx, req.ResourceTier)
	if err != nil {
		if errors.Is(err, ErrUnknownTier) {
			names := availableTierNames(ctx)
			c.JSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"code":    "INVALID_PARAMETERS",
					"message": fmt.Sprintf("La catégorie de ressources spécifiée est invalide. Tiers disponibles : %s.", strings.Join(names, ", ")),
				},
			})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Erreur lors de la résolution des ressources pour la catégorie spécifiée.",
				},
			})
		}
		return
	}

	if DynamicClient != nil {
		// 1. Verify if Profile exists in Kubernetes cluster
		_, err := DynamicClient.Resource(ProfileGVR).Get(ctx, req.ProfileName, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{
					"error": gin.H{
						"code":    "PROFILE_NOT_FOUND",
						"message": fmt.Sprintf("Le profil spécifié '%s' n'existe pas dans le cluster.", req.ProfileName),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Erreur lors de la vérification du profil sur le cluster.",
					},
				})
			}
			return
		}

		// Resolve resource tier settings (normally done in controller, but we specify for dynamic mock spec)
		cpu := tierRes.CPU
		ram := tierRes.RAM
		gpu := tierRes.GPU

		// 2. Build Unstructured custom resource
		vdiSession := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiSession",
				"metadata": map[string]interface{}{
					"name":      req.Name,
					"namespace": namespace,
				},
				"spec": func() map[string]interface{} {
					uid, gid := security.UserPosixIDs(c)
					spec := map[string]interface{}{
						"user":         userId,
						"username":     username,
						"displayName":  req.Name,
						"profileName":  req.ProfileName,
						"running":      false,
						"resourceTier": canonicalTier,
						"resources": map[string]interface{}{
							"cpu": cpu,
							"ram": ram,
							"gpu": gpu,
						},
						"posixUid": uid,
						"posixGid": gid,
					}
					if req.CustomImageName != "" {
						spec["customImageName"] = req.CustomImageName
					}
					return spec
				}(),
				"status": map[string]interface{}{
					"status":       v1alpha1.VdiSessionStatusPending,
					"resourceTier": canonicalTier,
				},
			},
		}

		// 3. Ensure namespace exists
		err = EnsureNamespace(ctx, namespace, userId)
		if err != nil {
			slog.Error("Failed to provision user namespace", "namespace", namespace, "user", userId, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de provisionner le namespace utilisateur.",
				},
			})
			return
		}

		// 4. Create Custom Resource in Cluster
		_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).Create(ctx, vdiSession, metav1.CreateOptions{})
		if err != nil {
			if apierrors.IsAlreadyExists(err) {
				c.JSON(http.StatusConflict, gin.H{
					"error": gin.H{
						"code":    "SESSION_ALREADY_EXISTS",
						"message": fmt.Sprintf("Une session nommée '%s' existe déjà dans votre espace de noms.", req.Name),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Impossible de créer la ressource personnalisée VdiSession.",
					},
				})
			}
			return
		}

		c.JSON(http.StatusCreated, gin.H{
			"data": gin.H{
				"id":     req.Name,
				"status": v1alpha1.VdiSessionStatusPending,
			},
		})
	} else {
		// Mock Mode Fallback
		store.mu.RLock()
		_, exists := store.profiles[req.ProfileName]
		store.mu.RUnlock()

		if !exists {
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "PROFILE_NOT_FOUND",
					"message": fmt.Sprintf("Le profil spécifié '%s' n'existe pas.", req.ProfileName),
				},
			})
			return
		}

		store.mu.RLock()
		_, existsSession := store.sessions[namespace+"/"+req.Name]
		store.mu.RUnlock()

		if existsSession {
			c.JSON(http.StatusConflict, gin.H{
				"error": gin.H{
					"code":    "SESSION_ALREADY_EXISTS",
					"message": fmt.Sprintf("Une session nommée '%s' existe déjà.", req.Name),
				},
			})
			return
		}

		// Resolve resource allocations from the single ResolveTier source of
		// truth. The tier wins over any VdiProfile.defaultResources — that
		// precedence is intended, not a bug (Task 3).
		cpu := tierRes.CPU
		ram := tierRes.RAM
		gpu := tierRes.GPU

		store.mu.Lock()
		mockSession := map[string]interface{}{
			"id":           req.Name,
			"user":         userId,
			"username":     username,
			"displayName":  req.Name,
			"profileName":  req.ProfileName,
			"resourceTier": canonicalTier,
			"desktopStack": desktop.Current(),
			"resources": map[string]interface{}{
				"cpu": cpu,
				"ram": ram,
				"gpu": gpu,
			},
			"status": v1alpha1.VdiSessionStatusPending,
		}
		if desktop.Current() == desktop.StackSelkies {
			mockSession["selkiesMasterToken"] = "mock-selkies-master-" + uuid.NewString()
		}
		store.sessions[namespace+"/"+req.Name] = mockSession
		store.agentSecrets[namespace+"/"+req.Name] = generateMockAgentSecret()
		store.mu.Unlock()

		c.JSON(http.StatusCreated, gin.H{
			"data": gin.H{
				"id":     req.Name,
				"status": v1alpha1.VdiSessionStatusPending,
			},
		})
	}
}

// GetVdiProfiles handles GET /api/v1/vdi-profiles
func GetVdiProfiles(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(ProfileGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de lister les profils VDI depuis le cluster.",
				},
			})
			return
		}

		profiles := make([]interface{}, 0, len(list.Items))
		for _, item := range list.Items {
			// The reserved "global" profile carries GPO policy (Story 7.5,
			// AC1), not a selectable VM image - excluded from this listing.
			if item.GetName() == GlobalProfileName {
				continue
			}
			profiles = append(profiles, item.Object)
		}
		c.JSON(http.StatusOK, gin.H{"data": profiles})
	} else {
		store.mu.RLock()
		profiles := make([]interface{}, 0, len(store.profiles))
		for name, p := range store.profiles {
			if name == GlobalProfileName {
				continue
			}
			profiles = append(profiles, map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiProfile",
				"metadata":   map[string]interface{}{"name": name},
				"spec":       p,
			})
		}
		store.mu.RUnlock()
		c.JSON(http.StatusOK, gin.H{"data": profiles})
	}
}

// GetVdiSessions handles GET /api/v1/vdi-sessions
func GetVdiSessions(c *gin.Context) {
	// 1. Extract user from X-User-Id header with a default fallback to brice
	userId := ResolveUserID(c)
	namespace := HashUserNamespace(userId)

	// Validate user namespace compliance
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
		list, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
				c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de lister les sessions VDI depuis le cluster.",
				},
			})
			return
		}

		sessions := make([]interface{}, 0)
		for _, item := range list.Items {
			sessions = append(sessions, item.Object)
		}

		c.JSON(http.StatusOK, gin.H{
			"data": sessions,
		})
	} else {
		// Mock Mode Fallback
		store.mu.RLock()
		sessions := make([]interface{}, 0)
		for _, sess := range store.sessions {
			// Align response: only return sessions belonging to the requesting user
			if sessUser, ok := sess["user"].(string); ok && sessUser == userId {
				sessions = append(sessions, copyMockSessionForResponse(sess))
			}
		}
		store.mu.RUnlock()

		c.JSON(http.StatusOK, gin.H{
			"data": sessions,
		})
	}
}

// StartVdiSession handles POST /api/v1/vdi-sessions/:id/start
func StartVdiSession(c *gin.Context) {
	setSessionRunningState(c, true, v1alpha1.VdiSessionStatusRunning)
}

// StopVdiSession handles POST /api/v1/vdi-sessions/:id/stop
func StopVdiSession(c *gin.Context) {
	setSessionRunningState(c, false, v1alpha1.VdiSessionStatusStopped)
}

// setSessionRunningState helper to update running state of VdiSession spec
func setSessionRunningState(c *gin.Context, targetRunning bool, targetStatus string) {
	userId := ResolveUserID(c)
	namespace := HashUserNamespace(userId)
	name := c.Param("id")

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
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide.",
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	if DynamicClient != nil {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			err = unstructured.SetNestedField(session.Object, targetRunning, "spec", "running")
			if err != nil {
				return err
			}
			_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).Update(ctx, session, metav1.UpdateOptions{})
			return err
		})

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
						"message": "Erreur lors de la mise à jour de la session.",
					},
				})
			}
			return
		}

		// CAP-25: a stopped session must not go on handing out a git
		// credential to a VM that isn't running - a re-start within the
		// grant's 15-minute TTL would otherwise re-deliver it on the next
		// heartbeat.
		if !targetRunning {
			security.GitCredentials.RevokeSession(namespace, name)
		}

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"id":     name,
				"status": targetStatus,
			},
		})
	} else {
		store.mu.Lock()
		sess, exists := store.sessions[namespace+"/"+name]
		if !exists {
			store.mu.Unlock()
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_FOUND",
					"message": fmt.Sprintf("La session VDI '%s' n'existe pas.", name),
				},
			})
			return
		}

		newSess := copyMap(sess)
		newSess["status"] = targetStatus
		newSess["running"] = targetRunning
		if targetRunning {
			newSess["ip"] = "127.0.0.1"
			newSess["vncPort"] = int64(8443)
			newSess["vncToken"] = "mock-vnc-token-12345"
		} else {
			delete(newSess, "ip")
			delete(newSess, "vncPort")
			delete(newSess, "vncToken")
		}
		store.sessions[namespace+"/"+name] = newSess
		store.mu.Unlock()

		if !targetRunning {
			security.GitCredentials.RevokeSession(namespace, name)
		}

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"id":     name,
				"status": targetStatus,
			},
		})
	}
}

// RestartVdiSession handles POST /api/v1/vdi-sessions/:id/restart
func RestartVdiSession(c *gin.Context) {
	userId := ResolveUserID(c)
	namespace := HashUserNamespace(userId)
	name := c.Param("id")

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
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide.",
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	if DynamicClient != nil {
		var wasRunning bool
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}

			running, found, _ := unstructured.NestedBool(session.Object, "spec", "running")
			wasRunning = found && running

			if !wasRunning {
				err = unstructured.SetNestedField(session.Object, true, "spec", "running")
				if err != nil {
					return err
				}
				_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).Update(ctx, session, metav1.UpdateOptions{})
				return err
			}
			return nil
		})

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
						"message": "Erreur lors du traitement de la session.",
					},
				})
			}
			return
		}

		if wasRunning {
			// Delete the VMI to force restart. spec.running stays true, so the
			// session controller recreates the VirtualMachineInstance on its next
			// reconcile. The VMI shares the session's name in the same namespace.
			err = DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
			if err != nil && !apierrors.IsNotFound(err) {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Erreur lors de l'envoi de l'instruction de redémarrage.",
					},
				})
				return
			}
		}

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"id":     name,
				"status": v1alpha1.VdiSessionStatusRunning,
			},
		})
	} else {
		// Mock Mode
		store.mu.Lock()
		sess, exists := store.sessions[namespace+"/"+name]
		if !exists {
			store.mu.Unlock()
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_FOUND",
					"message": fmt.Sprintf("La session VDI '%s' n'existe pas.", name),
				},
			})
			return
		}

		newSess := copyMap(sess)
		newSess["status"] = v1alpha1.VdiSessionStatusRunning
		newSess["running"] = true
		newSess["ip"] = "127.0.0.1"
		newSess["vncPort"] = int64(8443)
		newSess["vncToken"] = "mock-vnc-token-12345"
		store.sessions[namespace+"/"+name] = newSess
		store.mu.Unlock()

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"id":     name,
				"status": v1alpha1.VdiSessionStatusRunning,
			},
		})
	}
}

// GetNfsQuota handles GET /api/v1/nfs-quota
func GetNfsQuota(c *gin.Context) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	quota := int64(53687091200) // 50 GiB
	var used int64

	// Calculate folder size if NFS path is set and directory exists
	if NfsMountPath != "" {
		userHome := filepath.Join(NfsMountPath, "users", userId)
		if stat, err := os.Stat(userHome); err == nil && stat.IsDir() {
			_ = filepath.Walk(userHome, func(_ string, info os.FileInfo, err error) error {
				if err == nil && !info.IsDir() {
					used += info.Size()
				}
				return nil
			})
		} else if DynamicClient == nil {
			// Return realistic mock value for local development
			used = 34359738368 // 32 GiB
		}
	} else if DynamicClient == nil {
		used = 34359738368 // 32 GiB
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"used":  used,
			"quota": quota,
		},
	})
}

// UpdateSessionTierRequest defines the JSON payload for updating the session's resource tier.
type UpdateSessionTierRequest struct {
	ResourceTier string `json:"resourceTier" binding:"required"`
}

// UpdateVdiSessionTier handles POST /api/v1/vdi-sessions/:id/tier
func UpdateVdiSessionTier(c *gin.Context) {
	userId := ResolveUserID(c)
	namespace := HashUserNamespace(userId)
	name := c.Param("id")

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
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide.",
			},
		})
		return
	}

	var req UpdateSessionTierRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": err.Error(),
			},
		})
		return
	}

	// Resolve the target tier (AC5) before touching the session, so an unknown
	// tier is rejected without a partial write.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	tierRes, canonicalTier, err := ResolveTier(ctx, req.ResourceTier)
	if err != nil {
		if errors.Is(err, ErrUnknownTier) {
			names := availableTierNames(ctx)
			c.JSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"code":    "INVALID_PARAMETERS",
					"message": fmt.Sprintf("La catégorie de ressources spécifiée est invalide. Tiers disponibles : %s.", strings.Join(names, ", ")),
				},
			})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Erreur lors de la résolution des ressources pour la catégorie spécifiée.",
				},
			})
		}
		return
	}

	cpu := tierRes.CPU
	ram := tierRes.RAM
	gpu := tierRes.GPU

	if DynamicClient != nil {
		var statusStr string
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}

			err = unstructured.SetNestedField(session.Object, cpu, "spec", "resources", "cpu")
			if err != nil {
				return err
			}
			err = unstructured.SetNestedField(session.Object, ram, "spec", "resources", "ram")
			if err != nil {
				return err
			}
			err = unstructured.SetNestedField(session.Object, gpu, "spec", "resources", "gpu")
			if err != nil {
				return err
			}
			err = unstructured.SetNestedField(session.Object, canonicalTier, "spec", "resourceTier")
			if err != nil {
				return err
			}

			updatedSession, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Update(ctx, session, metav1.UpdateOptions{})
			if err != nil {
				return err
			}

			err = unstructured.SetNestedField(updatedSession.Object, canonicalTier, "status", "resourceTier")
			if err != nil {
				return err
			}

			statusStr, _, _ = unstructured.NestedString(updatedSession.Object, "status", "status")

			_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).UpdateStatus(ctx, updatedSession, metav1.UpdateOptions{})
			if err != nil && !apierrors.IsNotFound(err) {
				_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).Update(ctx, updatedSession, metav1.UpdateOptions{})
			}
			return err
		})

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
						"message": "Erreur lors de la mise à jour de la catégorie de ressources de la session.",
					},
				})
			}
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"id":           name,
				"resourceTier": canonicalTier,
				"status":       statusStr,
			},
		})
	} else {
		// Mock Mode
		store.mu.Lock()
		sess, exists := store.sessions[namespace+"/"+name]
		if !exists {
			store.mu.Unlock()
			c.JSON(http.StatusNotFound, gin.H{
				"error": gin.H{
					"code":    "SESSION_NOT_FOUND",
					"message": fmt.Sprintf("La session VDI '%s' n'existe pas.", name),
				},
			})
			return
		}

		newSess := copyMap(sess)
		newSess["resourceTier"] = canonicalTier
		newSess["resources"] = map[string]interface{}{
			"cpu": cpu,
			"ram": ram,
			"gpu": gpu,
		}
		store.sessions[namespace+"/"+name] = newSess
		statusStr, _ := newSess["status"].(string)
		store.mu.Unlock()

		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"id":           name,
				"resourceTier": canonicalTier,
				"status":       statusStr,
			},
		})
	}
}

// DeleteVdiSession handles DELETE /api/v1/vdi-sessions/:id
func DeleteVdiSession(c *gin.Context) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{"code": "INVALID_USER_ID", "message": "L'identifiant utilisateur fourni est invalide."},
		})
		return
	}
	namespace := HashUserNamespace(userId)
	name := c.Param("id")

	if !isValidK8sName(name) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{"code": "INVALID_SESSION_NAME", "message": "Le nom de session doit être un nom DNS valide."},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	if DynamicClient != nil {
		// Verify session is stopped before deleting
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "SESSION_NOT_FOUND", "message": "Session introuvable."}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "K8S_ERROR", "message": "Impossible de récupérer la session."}})
			return
		}
		running, _, _ := unstructured.NestedBool(session.Object, "spec", "running")
		if running {
			c.JSON(http.StatusConflict, gin.H{
				"error": gin.H{"code": "SESSION_RUNNING", "message": "Arrêtez la session avant de la supprimer."},
			})
			return
		}
		if err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DELETE_FAILED", "message": "Impossible de supprimer la session."}})
			return
		}
		security.GitCredentials.RevokeSession(namespace, name)
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
	} else {
		store.mu.Lock()
		defer store.mu.Unlock()
		key := namespace + "/" + name
		sess, exists := store.sessions[key]
		if !exists {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "SESSION_NOT_FOUND", "message": "Session introuvable."}})
			return
		}
		running, _ := sess["running"].(bool)
		if running {
			c.JSON(http.StatusConflict, gin.H{
				"error": gin.H{"code": "SESSION_RUNNING", "message": "Arrêtez la session avant de la supprimer."},
			})
			return
		}
		delete(store.sessions, key)
		delete(store.agentSecrets, key)
		security.GitCredentials.RevokeSession(namespace, name)
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
	}
}

// GetVdiSessionStatus handles GET /api/v1/vdi-sessions/:id/status
func GetVdiSessionStatus(c *gin.Context) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_USER_ID",
				"message": "L'identifiant utilisateur fourni est invalide.",
			},
		})
		return
	}

	namespace := HashUserNamespace(userId)
	name := c.Param("id")

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	result := gin.H{}

	if DynamicClient != nil {
		// VdiSession
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "Session introuvable."}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "K8S_ERROR", "message": err.Error()}})
			return
		}
		result["session"] = session.Object

		// VMI status. The VirtualMachineInstance shares the session's name in
		// the same namespace (see SessionController). The virt-launcher Pod is
		// named virt-launcher-<vmi>-<hash>, so it can't be fetched by session
		// name — inspect the VMI directly instead.
		vmi, err := DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err == nil {
			result["vmi"] = vmi.Object["status"]
		} else if !apierrors.IsNotFound(err) {
			result["vmiError"] = err.Error()
		}

		// Kubernetes Events for this session
		if Clientset != nil {
			events, err := Clientset.CoreV1().Events(namespace).List(ctx, metav1.ListOptions{
				FieldSelector: fmt.Sprintf("involvedObject.name=%s", name),
			})
			if err == nil {
				type eventItem struct {
					Reason  string `json:"reason"`
					Message string `json:"message"`
					Type    string `json:"type"`
					Count   int32  `json:"count"`
					Time    string `json:"time"`
				}
				items := make([]eventItem, 0, len(events.Items))
				for _, e := range events.Items {
					items = append(items, eventItem{
						Reason:  e.Reason,
						Message: e.Message,
						Type:    e.Type,
						Count:   e.Count,
						Time:    e.LastTimestamp.Format(time.RFC3339),
					})
				}
				result["events"] = items
			}
		}
	} else {
		store.mu.RLock()
		sess, exists := store.sessions[namespace+"/"+name]
		store.mu.RUnlock()
		if !exists {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "Session introuvable."}})
			return
		}
		result["session"] = copyMockSessionForResponse(sess)
		result["events"] = []gin.H{}
		result["note"] = "Mode mock — aucune VM réelle en cours d'exécution."
	}

	c.JSON(http.StatusOK, gin.H{"data": result})
}

// GenerateVncSessionToken handles POST /api/v1/vdi-sessions/:id/vnc-token
func GenerateVncSessionToken(c *gin.Context) {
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
	namespace := HashUserNamespace(userId)
	name := c.Param("id")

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
				"code":    "INVALID_SESSION_NAME",
				"message": "Le nom de session doit être un nom DNS valide.",
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		// Live Kubernetes Mode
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

		// Verify ownership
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

		// Verify status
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

		// Selkies stack: provision a per-console session token before registering
		// the visual token. Any failure must leave the visual token unregistered.
		var selkiesToken string
		stack, _, _ := unstructured.NestedString(session.Object, "status", "desktopStack")
		if stack == "" {
			stack = desktop.StackKasmVNC
		}
		if stack == desktop.StackSelkies {
			ip, _, _ := unstructured.NestedString(session.Object, "status", "ip")
			port, _, _ := unstructured.NestedInt64(session.Object, "status", "vncPort")
			master, err := resolveSelkiesMasterToken(ctx, namespace, name)
			if err != nil || ip == "" || port == 0 || master == "" {
				c.JSON(http.StatusServiceUnavailable, gin.H{
					"error": gin.H{
						"code":    "DESKTOP_NOT_READY",
						"message": "Le bureau Selkies de la session n'est pas prêt.",
					},
				})
				return
			}
			selkiesToken, err = generateSelkiesSessionToken()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "INTERNAL_ERROR",
						"message": "Erreur lors de la génération du jeton de sécurité.",
					},
				})
				return
			}
			if err := newSelkiesClient(ip, port, master, selkiesSubfolder(name)).SetTokens(ctx, map[string]selkies.Token{selkiesToken: {Role: "controller"}}); err != nil {
				slog.Error("selkies token provisioning failed", "namespace", namespace, "session", name, "error", err)
				c.JSON(http.StatusServiceUnavailable, gin.H{
					"error": gin.H{
						"code":    "DESKTOP_NOT_READY",
						"message": "Le bureau Selkies de la session n'est pas prêt.",
					},
				})
				return
			}
		}

		// Generate secure random token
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

		// Register in token verifier
		TokenVerifier.RegisterVisualToken(token, userId, name, 60*time.Second)

		data := gin.H{
			"token": token,
		}
		if selkiesToken != "" {
			data["selkiesToken"] = selkiesToken
		}
		c.JSON(http.StatusOK, gin.H{
			"data": data,
		})
	} else {
		// Mock Mode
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

		// Generate secure random token (mock mode prefix helps visual distinction)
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
		token := "mock-vnc-token-" + hex.EncodeToString(b)

		var selkiesToken string
		if desktop.Current() == desktop.StackSelkies {
			var err error
			selkiesToken, err = generateSelkiesSessionToken()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "INTERNAL_ERROR",
						"message": "Erreur lors de la génération du jeton de sécurité.",
					},
				})
				return
			}
		}

		// Register in token verifier
		TokenVerifier.RegisterVisualToken(token, userId, name, 60*time.Second)

		data := gin.H{
			"token": token,
		}
		if selkiesToken != "" {
			data["selkiesToken"] = selkiesToken
		}
		c.JSON(http.StatusOK, gin.H{
			"data": data,
		})
	}
}
