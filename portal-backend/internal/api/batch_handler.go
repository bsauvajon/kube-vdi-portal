package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/internal/agent/logstream"
	"kube-vdi/backend/internal/controllers"
	"kube-vdi/backend/internal/proxy"
	"kube-vdi/backend/internal/security"
)

// CreateBatchJobRequest defines the input payload for submitting a batch job.
type CreateBatchJobRequest struct {
	Name            string `json:"name" binding:"required"`
	DisplayName     string `json:"displayName"`
	Command         string `json:"command" binding:"required"`
	CustomImageName string `json:"customImageName"`
	// ProfileName selects the base VdiProfile to boot when no built custom
	// image is available (D2/AD-3): the batch VMI reuses the same disk
	// artifact as the interactive session, never an ad-hoc container image.
	ProfileName string `json:"profileName"`
	CPU         string `json:"cpu"`
	RAM         string `json:"ram"`
	GPU         string `json:"gpu"`
	// ResourceTier is optional (Story 7.4): when present the backend resolves
	// cpu/ram/gpu server-side from the VdiSizeProfile, keeping the client from
	// sending a hard-coded resource table. The explicit cpu/ram/gpu fields
	// remain for backward compatibility.
	ResourceTier string  `json:"resourceTier"`
	ScheduledAt  *string `json:"scheduledAt"`
}

// CreateVdiBatchJob handles POST /api/v1/batch-jobs
func CreateVdiBatchJob(c *gin.Context) {
	userId := ResolveUserID(c)
	username := ResolveUsername(c)
	namespace := HashUserNamespace(userId)

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
			"code":    "INVALID_USER_ID",
			"message": "L'identifiant utilisateur fourni est invalide.",
		}})
		return
	}

	// Chantier 1: fail-closed guest identity validation (same rule as session
	// creation). The headless batch VMI creates the same <username> account
	// with the same uid/gid, so a reserved name or out-of-range uid/gid is
	// refused before the job is created.
	uid, gid := security.UserPosixIDs(c)
	if err := security.ValidateGuestIdentity(username, uid, gid); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
			"code":    "INVALID_IDENTITY",
			"message": err.Error(),
		}})
		return
	}

	var req CreateBatchJobRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
			"code":    "INVALID_PARAMETERS",
			"message": err.Error(),
		}})
		return
	}

	if !isValidK8sName(req.Name) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
			"code":    "INVALID_JOB_NAME",
			"message": "Le nom du job doit être un nom DNS valide (lettres minuscules, chiffres et tirets, max 63 caractères).",
		}})
		return
	}

	if req.CustomImageName != "" && !isValidK8sName(req.CustomImageName) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
			"code":    "INVALID_IMAGE_NAME",
			"message": "Le nom de l'image personnalisée doit être un nom DNS valide.",
		}})
		return
	}

	cpu := req.CPU
	ram := req.RAM
	gpu := req.GPU
	displayName := req.DisplayName
	if displayName == "" {
		displayName = req.Name
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	// Story 7.4: an optional resourceTier lets the client skip sending a
	// hard-coded resource table — the backend resolves it server-side from the
	// VdiSizeProfile (single source of truth). Explicit cpu/ram/gpu fields take
	// a back seat when a tier is present; when neither is present the legacy
	// batch defaults apply.
	if req.ResourceTier != "" {
		res, _, err := ResolveTier(ctx, req.ResourceTier)
		if err != nil {
			if errors.Is(err, ErrUnknownTier) {
				c.JSON(http.StatusBadRequest, gin.H{
					"error": gin.H{
						"code":    "INVALID_PARAMETERS",
						"message": fmt.Sprintf("La catégorie de ressources spécifiée est invalide. Tiers disponibles : %s.", strings.Join(availableTierNames(ctx), ", ")),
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
		cpu = res.CPU
		ram = res.RAM
		gpu = res.GPU
	}
	if cpu == "" {
		cpu = "4"
	}
	if ram == "" {
		ram = "16Gi"
	}

	var scheduledAtUTC *time.Time
	if req.ScheduledAt != nil && *req.ScheduledAt != "" {
		t, parseErr := controllers.ParseScheduledAt(*req.ScheduledAt)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": "Le champ scheduledAt doit être une date RFC3339 valide.",
			}})
			return
		}
		tUTC := t.UTC()
		scheduledAtUTC = &tUTC
		now := time.Now().UTC()
		// Grace -60s : tolère une horloge client légèrement en retard ; un
		// passé lointain (>60s) reste rejeté. Si l'AC exige un futur minimal
		// (+60s), remplacer par : if scheduledAtUTC.Before(now.Add(60*time.Second))
		if scheduledAtUTC.Before(now.Add(-60 * time.Second)) {
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": "La date planifiée doit être dans le futur.",
			}})
			return
		}
		if scheduledAtUTC.After(now.Add(30 * 24 * time.Hour)) {
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
				"code":    "INVALID_PARAMETERS",
				"message": "La date planifiée ne peut pas dépasser 30 jours.",
			}})
			return
		}
	}

	if DynamicClient != nil {
		if err := EnsureNamespace(ctx, namespace, userId); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code":    "KUBERNETES_API_ERROR",
				"message": "Impossible de provisionner le namespace utilisateur.",
			}})
			return
		}

		if req.CustomImageName != "" {
			_, err := DynamicClient.Resource(controllers.CustomImageGVR).Namespace(namespace).Get(ctx, req.CustomImageName, metav1.GetOptions{})
			if err != nil {
				if apierrors.IsNotFound(err) {
					// Fall back to checking VdiProfile
					_, pErr := DynamicClient.Resource(ProfileGVR).Get(ctx, req.CustomImageName, metav1.GetOptions{})
					if pErr != nil {
						if apierrors.IsNotFound(pErr) {
							c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
								"code":    "IMAGE_NOT_FOUND",
								"message": fmt.Sprintf("L'image ou le profil '%s' n'existe pas.", req.CustomImageName),
							}})
						} else {
							c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
								"code":    "KUBERNETES_API_ERROR",
								"message": "Erreur lors de la vérification du profil.",
							}})
						}
						return
					}
				} else {
					c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Erreur lors de la vérification de l'image.",
					}})
					return
				}
			}
		}

		if req.ProfileName != "" {
			_, err := DynamicClient.Resource(ProfileGVR).Get(ctx, req.ProfileName, metav1.GetOptions{})
			if err != nil {
				if apierrors.IsNotFound(err) {
					c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
						"code":    "PROFILE_NOT_FOUND",
						"message": fmt.Sprintf("Le profil '%s' n'existe pas.", req.ProfileName),
					}})
				} else {
					c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
						"code":    "KUBERNETES_API_ERROR",
						"message": "Erreur lors de la vérification du profil.",
					}})
				}
				return
			}
		}

		vdiBatchJob := &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "vdi.corp.internal/v1alpha1",
				"kind":       "VdiBatchJob",
				"metadata": map[string]interface{}{
					"name":      req.Name,
					"namespace": namespace,
				},
				"spec": func() map[string]interface{} {
					uid, gid := security.UserPosixIDs(c)
					m := map[string]interface{}{
						"user":            userId,
						"username":        username,
						"displayName":     displayName,
						"customImageName": req.CustomImageName,
						"profileName":     req.ProfileName,
						"command":         req.Command,
						"resources": map[string]interface{}{
							"cpu": cpu,
							"ram": ram,
							"gpu": gpu,
						},
						"posixUid": uid,
						"posixGid": gid,
					}
					if scheduledAtUTC != nil {
						m["scheduledAt"] = scheduledAtUTC.Format(time.RFC3339Nano)
					}
					return m
				}(),
				"status": func() map[string]interface{} {
					if scheduledAtUTC != nil {
						return map[string]interface{}{"status": "Scheduled"}
					}
					return map[string]interface{}{"status": "Pending"}
				}(),
			},
		}

		_, err := DynamicClient.Resource(controllers.BatchJobGVR).Namespace(namespace).Create(ctx, vdiBatchJob, metav1.CreateOptions{})
		if err != nil {
			if apierrors.IsAlreadyExists(err) {
				c.JSON(http.StatusConflict, gin.H{"error": gin.H{
					"code":    "JOB_ALREADY_EXISTS",
					"message": fmt.Sprintf("Un job nommé '%s' existe déjà.", req.Name),
				}})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
					"code":    "KUBERNETES_API_ERROR",
					"message": "Impossible de créer la ressource VdiBatchJob.",
				}})
			}
			return
		}

		initialStatus := "Pending"
		if scheduledAtUTC != nil {
			initialStatus = "Scheduled"
		}
		c.JSON(http.StatusCreated, gin.H{"data": gin.H{"id": req.Name, "status": initialStatus}})
	} else {
		if req.CustomImageName != "" {
			store.mu.RLock()
			_, imageExists := store.customImages[namespace+"/"+req.CustomImageName]
			_, profileExists := store.profiles[req.CustomImageName]
			store.mu.RUnlock()

			if !imageExists && !profileExists {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
					"code":    "IMAGE_NOT_FOUND",
					"message": fmt.Sprintf("L'image ou le profil '%s' n'existe pas.", req.CustomImageName),
				}})
				return
			}
		}

		if req.ProfileName != "" {
			store.mu.RLock()
			_, profileExists := store.profiles[req.ProfileName]
			store.mu.RUnlock()
			if !profileExists {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
					"code":    "PROFILE_NOT_FOUND",
					"message": fmt.Sprintf("Le profil '%s' n'existe pas.", req.ProfileName),
				}})
				return
			}
		}

		store.mu.Lock()
		key := namespace + "/" + req.Name
		if _, exists := store.batchJobs[key]; exists {
			store.mu.Unlock()
			c.JSON(http.StatusConflict, gin.H{"error": gin.H{
				"code":    "JOB_ALREADY_EXISTS",
				"message": fmt.Sprintf("Un job nommé '%s' existe déjà.", req.Name),
			}})
			return
		}
		initialStatus := "Pending"
		if scheduledAtUTC != nil {
			initialStatus = "Scheduled"
		}
		job := map[string]interface{}{
			"id":              req.Name,
			"user":            userId,
			"username":        username,
			"displayName":     displayName,
			"customImageName": req.CustomImageName,
			"profileName":     req.ProfileName,
			"command":         req.Command,
			"resources": map[string]interface{}{
				"cpu": cpu,
				"ram": ram,
				"gpu": gpu,
			},
			"status": initialStatus,
		}
		if scheduledAtUTC != nil {
			// Mock store : flat shape (comme resources) — live stocke spec.scheduledAt.
			job["scheduledAt"] = scheduledAtUTC.Format(time.RFC3339Nano)
		}
		store.batchJobs[key] = job
		store.mu.Unlock()
		c.JSON(http.StatusCreated, gin.H{"data": gin.H{"id": req.Name, "status": initialStatus}})
	}
}

// GetVdiBatchJobs handles GET /api/v1/batch-jobs
func GetVdiBatchJobs(c *gin.Context) {
	userId := ResolveUserID(c)
	namespace := HashUserNamespace(userId)

	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
			"code":    "INVALID_USER_ID",
			"message": "L'identifiant utilisateur fourni est invalide.",
		}})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		list, err := DynamicClient.Resource(controllers.BatchJobGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
				c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code":    "KUBERNETES_API_ERROR",
				"message": "Impossible de lister les tâches batch.",
			}})
			return
		}
		jobs := make([]interface{}, 0, len(list.Items))
		for _, item := range list.Items {
			jobs = append(jobs, item.Object)
		}
		c.JSON(http.StatusOK, gin.H{"data": jobs})
	} else {
		store.mu.RLock()
		jobs := make([]interface{}, 0)
		for _, job := range store.batchJobs {
			if jobUser, ok := job["user"].(string); ok && jobUser == userId {
				jobs = append(jobs, copyMap(job))
			}
		}
		store.mu.RUnlock()
		c.JSON(http.StatusOK, gin.H{"data": jobs})
	}
}

// StreamBatchJobLogs handles GET /api/v1/batch-jobs/:id/logs
// GenerateBatchJobLogToken mints a short-lived, single-purpose stream token so the
// frontend's EventSource never carries the real OIDC access token in a URL.
func GenerateBatchJobLogToken(c *gin.Context) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_USER_ID", "message": "L'identifiant utilisateur fourni est invalide."}})
		return
	}
	id := c.Param("id")
	if !isValidK8sName(id) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_JOB_NAME", "message": "Le nom du job doit être un nom DNS valide."}})
		return
	}

	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "TOKEN_GENERATION_FAILED", "message": "Impossible de générer le jeton de flux."}})
		return
	}
	token := hex.EncodeToString(b)

	TokenVerifier.RegisterVisualToken(token, userId, id, 5*time.Minute)
	c.JSON(http.StatusOK, gin.H{"token": token})
}

func StreamBatchJobLogs(c *gin.Context) {
	userId := ResolveUserID(c)
	if !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "identifiant utilisateur invalide"})
		return
	}
	namespace := HashUserNamespace(userId)
	id := c.Param("id")

	if !isValidK8sName(id) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "identifiant de job invalide"})
		return
	}

	// SNDS §7 export trace for log streams (palier 3): volume+hash of streamed log
	// bytes in streaming mode, flux distingué from audit. Hash is hex(sha256)
	// over the raw log payloads (not SSE framing).
	h := sha256Hash()
	var volume int64
	defer func() {
		// Only emit when we actually streamed bytes; avoids polluting export
		// with 404/malformed-id attempts (volume stays 0).
		if volume > 0 {
			result := "success"
			if c.Request.Context().Err() != nil {
				result = "partial"
			}
			emitExport(c, userId, fmt.Sprintf("batch-jobs/%s/logs", id), volume, hashHex(h), result, "")
		}
	}()

	if DynamicClient != nil {
		ctx, cancel := context.WithCancel(c.Request.Context())
		defer cancel()

		obj, err := DynamicClient.Resource(controllers.BatchJobGVR).Namespace(namespace).Get(ctx, id, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{"error": "job non trouvé"})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "erreur de récupération du job"})
			}
			return
		}

		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Header("Connection", "keep-alive")
		c.Header("Transfer-Encoding", "chunked")

		jobStatus, _, _ := unstructured.NestedString(obj.Object, "status", "status")

		c.SSEvent("status", gin.H{"status": jobStatus})
		c.Writer.Flush()

		// AC2/AC4: the batch execution unit is a headless VMI (AD-1), never a
		// Pod - there is no pod-log fallback any more. status.ip is written
		// by batch_controller.go once the VMI has an interface address; until
		// then there is nothing to dial yet.
		ip, found, _ := unstructured.NestedString(obj.Object, "status", "ip")
		if !found || ip == "" {
			if jobStatus == "Completed" || jobStatus == "Failed" {
				line := "[INFO] Aucune unité d'exécution active (job terminé ou nettoyé)."
				c.SSEvent("log", line)
				_, _ = h.Write([]byte(line))
				volume += int64(len(line))
			} else {
				line := "[INFO] En attente du démarrage de la VM..."
				c.SSEvent("log", line)
				_, _ = h.Write([]byte(line))
				volume += int64(len(line))
			}
			c.Writer.Flush()
			time.Sleep(2 * time.Second)
			return
		}

		streamBatchJobLogsViaTunnel(c, ctx, id, ip, h, &volume)
	} else {
		store.mu.RLock()
		job, exists := store.batchJobs[namespace+"/"+id]
		store.mu.RUnlock()
		if !exists {
			c.JSON(http.StatusNotFound, gin.H{"error": "job non trouvé"})
			return
		}

		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Header("Connection", "keep-alive")
		c.Header("Transfer-Encoding", "chunked")

		status, _ := job["status"].(string)
		c.SSEvent("status", gin.H{"status": status})
		c.Writer.Flush()

		for _, line := range []string{
			"[INFO] Initialisation du calcul batch...",
			fmt.Sprintf("[INFO] Chargement des données depuis /home/ubuntu/jobs/%s/", id),
			"[INFO] Exécution en cours...",
			"[INFO] Exécution terminée avec succès (simulation)",
		} {
			c.SSEvent("log", line)
			_, _ = h.Write([]byte(line))
			volume += int64(len(line))
			c.Writer.Flush()
		}
	}
}

// streamBatchJobLogsViaTunnel implements AC2: it dials the batch VMI's
// passive log listener (internal/agent/logstream) via DialBatchLog — same-
// cluster direct dial or DIAL_REQ tunnel, mirroring the VNC proxy's own
// same-cluster/cross-cluster split (websocket_hijack.go) — and re-emits each
// line as a "log" SSE event.
func streamBatchJobLogsViaTunnel(c *gin.Context, ctx context.Context, jobID, ip string, h hash.Hash, volume *int64) {
	tunnelSessionID := newBatchLogTunnelSessionID(jobID)
	stream, err := proxy.DialBatchLog(tunnelSessionID, ip, int64(logstream.DefaultPort))
	if err != nil {
		c.SSEvent("error", "Failed to connect to batch log stream")
		c.Writer.Flush()
		return
	}
	defer stream.Close()

	linesChan := make(chan string, 64)
	doneChan := make(chan struct{})
	defer close(doneChan)

	var readErr error
	go func() {
		defer close(linesChan)
		reader := bufio.NewReader(stream)
		for {
			line, err := reader.ReadString('\n')
			if line != "" {
				select {
				case <-doneChan:
					return
				case linesChan <- line:
				}
			}
			if err != nil {
				readErr = err
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-linesChan:
			if !ok {
				if readErr != nil && readErr != io.EOF {
					slog.Error("Error reading batch log tunnel stream", "error", readErr)
				}
				return
			}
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

// newBatchLogTunnelSessionID mints a session id distinct from the VNC path's
// (websocket_hijack.go:newTunnelSessionID) so the two legs never collide on
// the same tunnel connection's session registry.
func newBatchLogTunnelSessionID(jobID string) string {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Sprintf("batchlog-%s-%d", jobID, time.Now().UnixNano())
	}
	return fmt.Sprintf("batchlog-%s-%s", jobID, hex.EncodeToString(suffix[:]))
}

// DeleteVdiBatchJob handles DELETE /api/v1/batch-jobs/:id
func DeleteVdiBatchJob(c *gin.Context) {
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
			"error": gin.H{"code": "INVALID_JOB_NAME", "message": "Le nom de la tâche doit être un nom DNS valide."},
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	if DynamicClient != nil {
		err := DynamicClient.Resource(controllers.BatchJobGVR).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "JOB_NOT_FOUND", "message": "Tâche batch introuvable."}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "DELETE_FAILED", "message": "Impossible de supprimer la tâche batch."}})
			return
		}
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
	} else {
		store.mu.Lock()
		defer store.mu.Unlock()
		key := namespace + "/" + name
		if _, exists := store.batchJobs[key]; !exists {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "JOB_NOT_FOUND", "message": "Tâche batch introuvable."}})
			return
		}
		delete(store.batchJobs, key)
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
	}
}
