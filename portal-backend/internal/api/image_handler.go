package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"kube-vdi/backend/internal/controllers"
	"kube-vdi/backend/pkg/gvr"
)

// GVR definitions for Custom Images and Snippets
var (
	SnippetGVR = schema.GroupVersionResource{
		Group:    "vdi.corp.internal",
		Version:  "v1alpha1",
		Resource: "vdisnippets",
	}
	CustomImageGVR = controllers.CustomImageGVR
	buildJobGVR    = controllers.BuildJobGVR
)

var sensitiveKeyRegex = regexp.MustCompile(`(?i)PASSWORD|SECRET|\bKEY\b|TOKEN|CREDENTIAL`)

// CreateCustomImageRequest defines the input payload for registering customization recipes.
type CreateCustomImageRequest struct {
	ProfileName  string            `json:"profileName" binding:"required"`
	DisplayName  string            `json:"displayName"`
	BaseImage    string            `json:"baseImage"`
	AptPackages  []string          `json:"aptPackages"`
	PipPackages  []string          `json:"pipPackages"`
	EnvVariables map[string]string `json:"envVariables"`
	Immediate    bool              `json:"immediate"`
	Rebuild      bool              `json:"rebuild"`
}

// GetCustomImages handles GET /api/v1/custom-images
func GetCustomImages(c *gin.Context) {
	userId := c.GetString("userId")
	if userId == "" {
		userId = c.GetHeader("X-User-Id")
	}
	if userId == "" {
		userId = "brice"
	}
	namespace := HashUserNamespace(userId)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de lister les images personnalisées.",
				},
			})
			return
		}
		images := make([]interface{}, 0, len(list.Items))
		for _, item := range list.Items {
			images = append(images, item.Object)
		}
		c.JSON(http.StatusOK, gin.H{"data": images})
	} else {
		store.mu.RLock()
		images := make([]interface{}, 0)
		for key, img := range store.customImages {
			parts := strings.SplitN(key, "/", 2)
			if len(parts) == 2 && parts[0] == namespace {
				images = append(images, copyMap(img))
			}
		}
		store.mu.RUnlock()
		c.JSON(http.StatusOK, gin.H{"data": images})
	}
}

// CalculateConfigHash deterministically hashes a customization recipe's config.
func CalculateConfigHash(profileName, baseImage string, apt []string, pip []string, env map[string]string) string {
	aptSorted := make([]string, len(apt))
	copy(aptSorted, apt)
	sort.Strings(aptSorted)

	pipSorted := make([]string, len(pip))
	copy(pipSorted, pip)
	sort.Strings(pipSorted)

	var envKeys []string
	for k := range env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)

	h := sha256.New()
	h.Write([]byte("profile:"))
	h.Write([]byte(profileName))
	h.Write([]byte("\x00base:"))
	h.Write([]byte(baseImage))

	h.Write([]byte("\x00apt:"))
	for _, a := range aptSorted {
		h.Write([]byte(a))
		h.Write([]byte("\x00"))
	}

	h.Write([]byte("pip:"))
	for _, p := range pipSorted {
		h.Write([]byte(p))
		h.Write([]byte("\x00"))
	}

	h.Write([]byte("env:"))
	for _, k := range envKeys {
		h.Write([]byte(k))
		h.Write([]byte("="))
		h.Write([]byte(env[k]))
		h.Write([]byte("\x00"))
	}

	return hex.EncodeToString(h.Sum(nil))
}

// GetApprovedSnippets handles GET /api/v1/approved-snippets
func GetApprovedSnippets(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(SnippetGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de lister les snippets approuvés depuis le cluster.",
				},
			})
			return
		}

		snippets := make([]interface{}, 0)
		for _, item := range list.Items {
			spec, foundSpec, _ := unstructured.NestedMap(item.Object, "spec")
			if !foundSpec {
				continue
			}
			name := item.GetName()
			snippets = append(snippets, map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiSnippet",
				"metadata": map[string]interface{}{
					"name": name,
				},
				"spec": spec,
			})
		}

		c.JSON(http.StatusOK, gin.H{
			"data": snippets,
		})
	} else {
		// Mock Mode Fallback
		store.mu.RLock()
		snippets := make([]interface{}, 0)
		for key, val := range store.snippets {
			snippets = append(snippets, map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiSnippet",
				"metadata": map[string]interface{}{
					"name": key,
				},
				"spec": val,
			})
		}
		store.mu.RUnlock()

		c.JSON(http.StatusOK, gin.H{
			"data": snippets,
		})
	}
}

// CreateCustomImage handles POST /api/v1/custom-images
func CreateCustomImage(c *gin.Context) {
	userId := c.GetString("userId")
	if userId == "" {
		userId = c.GetHeader("X-User-Id")
	}
	if userId == "" {
		userId = "brice"
	}

	// 1. Immediate validation of userId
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

	var req CreateCustomImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": err.Error(),
			},
		})
		return
	}

	if !isValidK8sName(req.ProfileName) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_PROFILE_NAME",
				"message": "Le nom de profil doit être un nom DNS valide.",
			},
		})
		return
	}

	// 2. Validate package sizes to prevent CPU/DoS exhaustion
	if len(req.AptPackages) > 100 || len(req.PipPackages) > 100 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_RECIPE",
				"message": "Le nombre de paquets demandés dépasse la limite autorisée (max 100).",
			},
		})
		return
	}

	// 3. SECURITY CHECK: Validate environment variables (both keys and values) for sensitive terms
	for k, v := range req.EnvVariables {
		if sensitiveKeyRegex.MatchString(k) || sensitiveKeyRegex.MatchString(v) {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"code":    "INVALID_RECIPE",
					"message": "La variable d'environnement ou sa valeur contient un mot-clé sensible. Les secrets doivent être configurés via le Secrets Manager.",
				},
			})
			return
		}
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	// 4. Resolve BaseImage from the requested VdiProfile
	var baseImage string
	if DynamicClient != nil {
		profile, err := DynamicClient.Resource(ProfileGVR).Get(ctx, req.ProfileName, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{
					"error": gin.H{
						"code":    "PROFILE_NOT_FOUND",
						"message": fmt.Sprintf("Le profil spécifié '%s' n'existe pas.", req.ProfileName),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Erreur lors de la récupération du profil de base.",
					},
				})
			}
			return
		}
		var found bool
		// spec.image is already a KubeVirt containerDisk reference (AD-3): the
		// same image session_controller.go boots VMIs from, so no format change
		// is needed here — the build pipeline extracts /disk/* from it directly.
		baseImage, found, _ = unstructured.NestedString(profile.Object, "spec", "image")
		if !found || baseImage == "" {
			baseImage = "registry.local/vdi/base-debian:latest"
		}
	} else {
		store.mu.RLock()
		profile, exists := store.profiles[req.ProfileName]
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
		var ok bool
		baseImage, ok = profile["image"].(string)
		if !ok || baseImage == "" {
			baseImage = "registry.local/vdi/base-debian:latest"
		}
	}
	req.BaseImage = baseImage

	// 5. SECURITY CHECK: Validate packages against whitelisted approved snippets (no custom scripts allowed)
	approvedApt := make(map[string]bool)
	approvedPip := make(map[string]bool)

	ctxList, cancelList := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancelList()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(SnippetGVR).List(ctxList, metav1.ListOptions{})
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"code":    "SNIPPET_FETCH_ERROR",
					"message": "Impossible de récupérer la liste des snippets approuvés depuis Kubernetes.",
				},
			})
			return
		}
		for _, item := range list.Items {
			t, _, _ := unstructured.NestedString(item.Object, "spec", "type")
			s, _, _ := unstructured.NestedString(item.Object, "spec", "script")
			if t == "apt" && s != "" {
				approvedApt[s] = true
			} else if t == "pip" && s != "" {
				approvedPip[s] = true
			}
		}
	} else {
		store.mu.RLock()
		for _, val := range store.snippets {
			t, _ := val["type"].(string)
			s, _ := val["script"].(string)
			if t == "apt" && s != "" {
				approvedApt[s] = true
			} else if t == "pip" && s != "" {
				approvedPip[s] = true
			}
		}
		store.mu.RUnlock()
	}

	for _, pkg := range req.AptPackages {
		if !approvedApt[pkg] {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"code":    "INVALID_RECIPE",
					"message": fmt.Sprintf("Le paquet système '%s' n'est pas autorisé par l'administrateur.", pkg),
				},
			})
			return
		}
	}

	for _, pkg := range req.PipPackages {
		if !approvedPip[pkg] {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"code":    "INVALID_RECIPE",
					"message": fmt.Sprintf("La bibliothèque python '%s' n'est pas autorisée par l'administrateur.", pkg),
				},
			})
			return
		}
	}

	// 6. Calculate Configuration Hash
	calculatedHash := CalculateConfigHash(req.ProfileName, req.BaseImage, req.AptPackages, req.PipPackages, req.EnvVariables)

	// Check if immediate build is requested (via body or query params)
	immediateQuery := strings.ToLower(c.Query("immediate"))
	rebuildQuery := strings.ToLower(c.Query("rebuild"))
	immediateBuild := req.Immediate || req.Rebuild ||
		immediateQuery == "true" || immediateQuery == "1" ||
		rebuildQuery == "true" || rebuildQuery == "1"

	var gracePeriodEnd string
	if !immediateBuild {
		gracePeriodEnd = time.Now().Add(7 * 24 * time.Hour).Format(time.RFC3339)
	}

	// 7. Check for existing custom image with the same config hash
	if DynamicClient != nil {
		list, err := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Failed to list custom images for deduplication check.",
				},
			})
			return
		}
		for _, item := range list.Items {
			specUser, _, _ := unstructured.NestedString(item.Object, "spec", "user")
			specProfile, _, _ := unstructured.NestedString(item.Object, "spec", "profileName")
			statusHash, _, _ := unstructured.NestedString(item.Object, "status", "configHash")
			statusVal, _, _ := unstructured.NestedString(item.Object, "status", "status")

			if specUser == userId && specProfile == req.ProfileName && statusHash == calculatedHash {
				if !immediateBuild && (statusVal == "Built" || statusVal == "Pending" || statusVal == "Building") {
					c.JSON(http.StatusOK, gin.H{
						"data": gin.H{
							"id":         item.GetName(),
							"status":     statusVal,
							"configHash": statusHash,
						},
					})
					return
				}
			}
		}
	} else {
		// Mock Mode retrieval and deduplication check under read lock
		store.mu.RLock()
		var matchedMock map[string]interface{}
		for _, img := range store.customImages {
			imgUser, _ := img["user"].(string)
			imgProfile, _ := img["profileName"].(string)
			imgHash, _ := img["configHash"].(string)
			imgStatus, _ := img["status"].(string)

			if imgUser == userId && imgProfile == req.ProfileName && imgHash == calculatedHash {
				if !immediateBuild && (imgStatus == "Built" || imgStatus == "Pending" || imgStatus == "Building") {
					matchedMock = img
					break
				}
			}
		}
		store.mu.RUnlock()

		if matchedMock != nil {
			c.JSON(http.StatusOK, gin.H{
				"data": gin.H{
					"id":         matchedMock["id"],
					"status":     matchedMock["status"],
					"configHash": matchedMock["configHash"],
				},
			})
			return
		}
	}

	// Generate a unique resource name with 8 bytes of entropy (16 hex chars)
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "RANDOM_GEN_ERROR",
				"message": "Failed to generate random entropy for resource name.",
			},
		})
		return
	}
	id := fmt.Sprintf("custom-%s-%s", req.ProfileName, hex.EncodeToString(b))

	// Verify Kubernetes name limit (253 chars)
	if len(id) > 253 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "NAME_TOO_LONG",
				"message": "Generated resource name exceeds the 253-character Kubernetes limit.",
			},
		})
		return
	}

	if DynamicClient != nil {
		err := EnsureNamespace(ctx, namespace, userId)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Failed to ensure user namespace exists.",
				},
			})
			return
		}

		vdiCustomImage := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiCustomImage",
				"metadata": map[string]interface{}{
					"name":      id,
					"namespace": namespace,
				},
				"spec": map[string]interface{}{
					"user":         userId,
					"profileName":  req.ProfileName,
					"baseImage":    req.BaseImage,
					"aptPackages":  req.AptPackages,
					"pipPackages":  req.PipPackages,
					"envVariables": req.EnvVariables,
				},
			},
		}

		annotations := map[string]string{}
		if req.DisplayName != "" {
			annotations["vdi.corp.internal/display-name"] = req.DisplayName
		}
		if !immediateBuild {
			annotations["vdi.corp.internal/grace-period-end"] = gracePeriodEnd
		}
		if len(annotations) > 0 {
			err = unstructured.SetNestedStringMap(vdiCustomImage.Object, annotations, "metadata", "annotations")
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Failed to set metadata annotations.",
					},
				})
				return
			}
		}

		createdImage, err := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Create(ctx, vdiCustomImage, metav1.CreateOptions{})
		if err != nil {
			if apierrors.IsAlreadyExists(err) {
				c.JSON(http.StatusConflict, gin.H{
					"error": gin.H{
						"code":    "RECIPE_ALREADY_EXISTS",
						"message": fmt.Sprintf("Recipe '%s' already exists.", id),
					},
				})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Failed to create custom resource VdiCustomImage.",
					},
				})
			}
			return
		}

		// Update CustomImage status (with status subresource)
		err = unstructured.SetNestedField(createdImage.Object, "Pending", "status", "status")
		if err == nil {
			err = unstructured.SetNestedField(createdImage.Object, calculatedHash, "status", "configHash")
		}
		if err == nil {
			_, err = DynamicClient.Resource(CustomImageGVR).Namespace(namespace).UpdateStatus(ctx, createdImage, metav1.UpdateOptions{})
		}
		if err != nil {
			// Cleanup CustomImage on status update failure
			cleanupErr := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Delete(ctx, id, metav1.DeleteOptions{})
			if cleanupErr != nil {
				log.Printf("Failed to delete VdiCustomImage %s during status update failure cleanup: %v", id, cleanupErr)
			}
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Failed to update custom image status.",
				},
			})
			return
		}

		// Trigger Build Job immediately if requested
		var buildJobName string
		if immediateBuild {
			jobEntropy := make([]byte, 4)
			if _, err := rand.Read(jobEntropy); err != nil {
				// Cleanup CustomImage
				cleanupErr := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Delete(ctx, id, metav1.DeleteOptions{})
				if cleanupErr != nil {
					log.Printf("Failed to delete VdiCustomImage %s during entropy generation failure cleanup: %v", id, cleanupErr)
				}
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": gin.H{
						"code":    "RANDOM_GEN_ERROR",
						"message": "Failed to generate random entropy for build job name.",
					},
				})
				return
			}
			buildJobName = fmt.Sprintf("build-%s-%s", id, hex.EncodeToString(jobEntropy))

			vdiBuildJob := &unstructured.Unstructured{
				Object: map[string]interface{}{
					"apiVersion": "vdi.corp.internal/v1alpha1",
					"kind":       "VdiBuildJob",
					"metadata": map[string]interface{}{
						"name":      buildJobName,
						"namespace": namespace,
					},
					"spec": map[string]interface{}{
						"customImageName": id,
						"user":            userId,
					},
				},
			}
			_, err = DynamicClient.Resource(buildJobGVR).Namespace(namespace).Create(ctx, vdiBuildJob, metav1.CreateOptions{})
			if err != nil {
				// Cleanup CustomImage
				cleanupErr := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Delete(ctx, id, metav1.DeleteOptions{})
				if cleanupErr != nil {
					log.Printf("Failed to delete VdiCustomImage %s during build job creation failure cleanup: %v", id, cleanupErr)
				}
				if apierrors.IsAlreadyExists(err) {
					c.JSON(http.StatusConflict, gin.H{
						"error": gin.H{
							"code":    "BUILD_JOB_ALREADY_EXISTS",
							"message": "A build job with this name already exists.",
						},
					})
				} else {
					c.JSON(http.StatusInternalServerError, gin.H{
						"error": gin.H{
							"code":    "KUBERNETES_API_ERROR",
							"message": "Failed to create VdiBuildJob resource.",
						},
					})
				}
				return
			}
		}

		responseData := gin.H{
			"id":         id,
			"status":     "Pending",
			"configHash": calculatedHash,
		}
		if immediateBuild {
			responseData["buildJobName"] = buildJobName
		} else {
			responseData["gracePeriodEnd"] = gracePeriodEnd
		}

		c.JSON(http.StatusCreated, gin.H{
			"data": responseData,
		})
	} else {
		// Mock Mode Fallback
		store.mu.Lock()
		key := namespace + "/" + id
		if _, exists := store.customImages[key]; exists {
			store.mu.Unlock()
			c.JSON(http.StatusConflict, gin.H{
				"error": gin.H{
					"code":    "RECIPE_ALREADY_EXISTS",
					"message": fmt.Sprintf("La recette '%s' existe déjà.", id),
				},
			})
			return
		}

		mockImage := map[string]interface{}{
			"id":           id,
			"displayName":  req.DisplayName,
			"user":         userId,
			"profileName":  req.ProfileName,
			"baseImage":    req.BaseImage,
			"aptPackages":  req.AptPackages,
			"pipPackages":  req.PipPackages,
			"envVariables": req.EnvVariables,
			"status":       "Pending",
			"configHash":   calculatedHash,
		}

		if !immediateBuild {
			mockImage["gracePeriodEnd"] = gracePeriodEnd
		}
		store.customImages[key] = mockImage

		var buildJobName string
		if immediateBuild {
			buildJobName = fmt.Sprintf("build-%s-%s", id, hex.EncodeToString(b)[:6])
			store.buildJobs[namespace+"/"+buildJobName] = map[string]interface{}{
				"id":              buildJobName,
				"customImageName": id,
				"user":            userId,
				"status":          "Pending",
				"progress":        0,
			}
		}
		store.mu.Unlock()

		responseData := gin.H{
			"id":         id,
			"status":     "Pending",
			"configHash": calculatedHash,
		}
		if immediateBuild {
			responseData["buildJobName"] = buildJobName
		} else {
			responseData["gracePeriodEnd"] = gracePeriodEnd
		}

		c.JSON(http.StatusCreated, gin.H{
			"data": responseData,
		})
	}
}

// DeleteCustomImage handles DELETE /api/v1/custom-images/:id
func DeleteCustomImage(c *gin.Context) {
	userId := c.GetString("userId")
	if userId == "" {
		userId = c.GetHeader("X-User-Id")
	}
	if userId == "" {
		userId = "brice"
	}
	namespace := HashUserNamespace(userId)
	id := c.Param("id")

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	if DynamicClient != nil {
		// Check if any VdiSession references this image
		sessions, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err == nil {
			for _, s := range sessions.Items {
				imgName, _, _ := unstructured.NestedString(s.Object, "spec", "customImageName")
				if imgName == id {
					sessionName := s.GetName()
					c.JSON(http.StatusConflict, gin.H{
						"error": gin.H{
							"code":    "IMAGE_IN_USE",
							"message": fmt.Sprintf("L'image '%s' est utilisée par la session '%s'. Modifiez ou supprimez la session avant de supprimer l'image.", id, sessionName),
						},
					})
					return
				}
			}
		}
		// Delete associated VdiBuildJobs
		buildJobs, err := DynamicClient.Resource(buildJobGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err == nil {
			for _, job := range buildJobs.Items {
				imgName, _, _ := unstructured.NestedString(job.Object, "spec", "customImageName")
				if imgName == id {
					_ = DynamicClient.Resource(buildJobGVR).Namespace(namespace).Delete(ctx, job.GetName(), metav1.DeleteOptions{})
				}
			}
		}
		// Delete the VdiCustomImage
		if err := DynamicClient.Resource(CustomImageGVR).Namespace(namespace).Delete(ctx, id, metav1.DeleteOptions{}); err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "Image introuvable."}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DELETE_FAILED", "message": "Impossible de supprimer l'image."}})
			return
		}
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
	} else {
		store.mu.Lock()
		defer store.mu.Unlock()
		key := namespace + "/" + id
		if _, exists := store.customImages[key]; !exists {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "Image introuvable."}})
			return
		}
		for _, sess := range store.sessions {
			imgName, _ := sess["customImageName"].(string)
			if imgName == id {
				sessionName, _ := sess["id"].(string)
				c.JSON(http.StatusConflict, gin.H{
					"error": gin.H{
						"code":    "IMAGE_IN_USE",
						"message": fmt.Sprintf("L'image '%s' est utilisée par la session '%s'.", id, sessionName),
					},
				})
				return
			}
		}
		delete(store.customImages, key)
		for k, job := range store.buildJobs {
			imgName, _ := job["customImageName"].(string)
			if imgName == id {
				delete(store.buildJobs, k)
			}
		}
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
	}
}

// StreamBuildLogs handles GET /api/v1/custom-images/:id/logs
// GenerateBuildLogToken mints a short-lived, single-purpose stream token so the
// frontend's EventSource never carries the real OIDC access token in a URL.
func GenerateBuildLogToken(c *gin.Context) {
	userId := c.GetString("userId")
	if userId == "" {
		userId = c.GetHeader("X-User-Id")
	}
	if userId == "" {
		userId = "brice"
	}
	id := c.Param("id")

	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TOKEN_GENERATION_FAILED", "message": "Impossible de générer le jeton de flux."}})
		return
	}
	token := hex.EncodeToString(b)

	TokenVerifier.RegisterVisualToken(token, userId, id, 5*time.Minute)
	c.JSON(http.StatusOK, gin.H{"token": token})
}

func StreamBuildLogs(c *gin.Context) {
	userId := c.GetString("userId")
	if userId == "" {
		userId = c.GetHeader("X-User-Id")
	}
	if userId == "" {
		userId = "brice"
	}
	namespace := HashUserNamespace(userId)
	id := c.Param("id")

	h := sha256Hash()
	var volume int64
	defer func() {
		if volume > 0 {
			result := "success"
			if c.Request.Context().Err() != nil {
				result = "partial"
			}
			emitExport(c, userId, fmt.Sprintf("custom-images/%s/logs", id), volume, hashHex(h), result, "")
		}
	}()

	// Set headers for Server-Sent Events (SSE)
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("Transfer-Encoding", "chunked")

	if DynamicClient != nil {
		ctx, cancel := context.WithCancel(c.Request.Context())
		defer cancel()

		// 1. Find VdiBuildJob for the custom image
		list, err := DynamicClient.Resource(buildJobGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			c.SSEvent("error", "Failed to list build jobs")
			return
		}

		var latestJobName string
		var latestJobStatus string
		var latestJobProgress int64
		var latestJobTime metav1.Time

		for _, item := range list.Items {
			imgName, _, _ := unstructured.NestedString(item.Object, "spec", "customImageName")
			if imgName == id {
				createTime := item.GetCreationTimestamp()
				if latestJobName == "" || createTime.After(latestJobTime.Time) {
					latestJobName = item.GetName()
					latestJobStatus, _, _ = unstructured.NestedString(item.Object, "status", "status")
					latestJobProgress, _, _ = unstructured.NestedInt64(item.Object, "status", "progress")
					latestJobTime = createTime
				}
			}
		}

		if latestJobName == "" {
			c.SSEvent("log", "[INFO] No active build job found for this image.")
			return
		}

		// Send initial status
		c.SSEvent("status", gin.H{
			"status":   latestJobStatus,
			"progress": latestJobProgress,
		})
		c.Writer.Flush()

		follow := true
		if latestJobStatus == "Completed" || latestJobStatus == "Failed" {
			follow = false
		}

		// 2. Stream logs from each build-pipeline container in stage order, so
		// failures during disk customization are visible, not just Kaniko's.
		podName := fmt.Sprintf("kaniko-%s", latestJobName)
		if Clientset == nil {
			c.SSEvent("error", "Standard Kubernetes client is not initialized")
			return
		}

		containerStages := []string{"prepare-tools", "extract-base-disk", "customize-disk", "kaniko-executor"}

		for stageIdx, containerName := range containerStages {
			isLastStage := stageIdx == len(containerStages)-1

			var stream io.ReadCloser
			// Wait for the container to start before trying to stream its logs.
			// Polling will continue as long as the pod is running or pending.
			for {
				req := Clientset.CoreV1().Pods(namespace).GetLogs(podName, &corev1.PodLogOptions{
					Container: containerName,
					Follow:    follow,
				})
				var err error
				stream, err = req.Stream(ctx)
				if err == nil {
					break
				}

				// Check if the Pod is in a finished state (Failed/Succeeded)
				pod, getErr := Clientset.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
				if getErr == nil {
					if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
						containerStarted := false
						allStatuses := append(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses...)
						for _, st := range allStatuses {
							if st.Name == containerName {
								if st.State.Running != nil || st.State.Terminated != nil {
									containerStarted = true
								}
								break
							}
						}
						if !containerStarted {
							// Container never started and Pod is finished, skip it
							break
						}
					}
				}

				select {
				case <-ctx.Done():
					return
				case <-time.After(1 * time.Second):
				}
			}

			if stream == nil {
				// Earlier stages may simply not have run (e.g. pod already
				// past that init container); only the final stage's absence
				// is reported to the user.
				if !isLastStage {
					continue
				}
				if !follow {
					line := "[INFO] Build logs are unavailable (the build pod may have been cleaned up)."
					c.SSEvent("log", line)
					_, _ = h.Write([]byte(line))
					volume += int64(len(line))
				} else {
					line := "[INFO] Waiting for build pod container to boot..."
					c.SSEvent("log", line)
					_, _ = h.Write([]byte(line))
					volume += int64(len(line))
				}
				c.Writer.Flush()
				return
			}

			stop := streamContainerLogs(c, ctx, stream, h, &volume)
			stream.Close()
			if stop {
				return
			}
		}
	} else {
		// Mock Mode Fallback - Stream simulated progressive logs
		simulatedLogs := []string{
			"[INFO] Extracting base disk from registry.local/vdi/base-debian:latest...",
			"[INFO] Retrieving containerDisk from local registry...",
			"[INFO] Copied base disk to build workspace",
			"[INFO] Customizing disk image (virt-customize, KVM-accelerated)...",
			"[INFO] Installing packages: standard packages",
			"[INFO] Running pip3 install: scientific libraries",
			"[INFO] Installing numpy, scipy, matplotlib...",
			"[INFO] Disk customization complete",
			"[INFO] Packaging containerDisk image via Kaniko...",
			"[INFO] Pushing image to registry.local/vdi/brice:standard-2026...",
			"[INFO] Build completed successfully.",
		}

		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()

		logIdx := 0
		for {
			select {
			case <-c.Request.Context().Done():
				return
			case <-ticker.C:
				store.mu.RLock()
				var targetJob map[string]interface{}
				for _, job := range store.buildJobs {
					imgName, _ := job["customImageName"].(string)
					if imgName == id {
						targetJob = job
						break
					}
				}

				var status string
				var progress int64
				var targetJobFound bool
				if targetJob != nil {
					targetJobFound = true
					status, _ = targetJob["status"].(string)
					switch pVal := targetJob["progress"].(type) {
					case int:
						progress = int64(pVal)
					case int64:
						progress = pVal
					case float64:
						progress = int64(pVal)
					}
				}
				store.mu.RUnlock()

				if !targetJobFound {
					c.SSEvent("error", "No active mock build job found for this image.")
					c.Writer.Flush()
					return
				}

				c.SSEvent("status", gin.H{
					"status":   status,
					"progress": progress,
				})
				c.Writer.Flush()

				maxLogs := int((progress * int64(len(simulatedLogs))) / 100)
				if maxLogs == 0 && progress > 0 {
					maxLogs = 1
				}
				for logIdx < maxLogs && logIdx < len(simulatedLogs) {
					line := simulatedLogs[logIdx]
					c.SSEvent("log", line)
					_, _ = h.Write([]byte(line))
					volume += int64(len(line))
					c.Writer.Flush()
					logIdx++
				}

				if status == "Completed" || status == "Failed" {
					for logIdx < len(simulatedLogs) {
						line := simulatedLogs[logIdx]
						c.SSEvent("log", line)
						_, _ = h.Write([]byte(line))
						volume += int64(len(line))
						c.Writer.Flush()
						logIdx++
					}
					return
				}
			}
		}
	}
}

// streamContainerLogs reads lines from stream and emits them as SSE "log"
// events until the stream ends. Returns true if the caller should stop
// entirely (request context cancelled), or false if the stream simply ended
// (EOF/error) and the next container's logs, if any, should be tried.
func streamContainerLogs(c *gin.Context, ctx context.Context, stream io.ReadCloser, h hash.Hash, volume *int64) bool {
	linesChan := make(chan string, 1)
	errChan := make(chan error, 1)

	go func() {
		reader := bufio.NewReader(stream)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				select {
				case errChan <- err:
				case <-ctx.Done():
				}
				return
			}
			select {
			case linesChan <- line:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return true
		case err := <-errChan:
			if err != io.EOF {
				log.Printf("Error reading stream: %v", err)
			}
			return false
		case line := <-linesChan:
			line = strings.TrimSpace(line)
			if line != "" {
				if h != nil {
					_, _ = h.Write([]byte(line))
				}
				if volume != nil {
					*volume += int64(len(line))
				}
				c.SSEvent("log", line)
				c.Writer.Flush()
			}
		}
	}
}
