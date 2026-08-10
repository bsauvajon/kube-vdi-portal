package api

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"

	"kube-vdi/backend/pkg/gvr"
)

type HeartbeatRequest struct {
	ActivityType string `json:"activityType" binding:"required,oneof=input cpu ping process"` // "input" | "cpu" | "ping" | "process"
}

func HeartbeatVdiSession(c *gin.Context) {
	userId := c.GetHeader("X-User-Id")
	if userId == "" || !isValidUserID(userId) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_USER_ID", "message": "Identifiant utilisateur invalide."}})
		return
	}

	if err := c.ShouldBindJSON(&HeartbeatRequest{}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_HEARTBEAT_PAYLOAD", "message": "Payload heartbeat invalide."}})
		return
	}

	name := c.Param("id")
	if !isValidK8sName(name) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_SESSION_NAME", "message": "Nom de session invalide."}})
		return
	}
	namespace := HashUserNamespace(userId)
	now := time.Now().UTC().Format(time.RFC3339)

	if DynamicClient != nil {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
		defer cancel()
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			if err := unstructured.SetNestedField(session.Object, now, "status", "lastActiveTime"); err != nil {
				return err
			}
			unstructured.RemoveNestedField(session.Object, "status", "inactivityWarningTime")
			unstructured.RemoveNestedField(session.Object, "status", "inactivityDeadline")
			_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).UpdateStatus(ctx, session, metav1.UpdateOptions{})
			return err
		})
		if err != nil {
			if apierrors.IsNotFound(err) {
				c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "SESSION_NOT_FOUND", "message": "Session introuvable."}})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "KUBERNETES_API_ERROR", "message": "Erreur lors de la mise à jour."}})
			return
		}
		c.JSON(http.StatusOK, gin.H{"data": gin.H{"lastActiveTime": now}})
		return
	}

	// Mock mode
	store.mu.Lock()
	defer store.mu.Unlock()
	key := namespace + "/" + name
	sess, ok := store.sessions[key]
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "SESSION_NOT_FOUND", "message": "Session introuvable."}})
		return
	}
	status, _ := sess["status"].(map[string]interface{})
	if status == nil {
		status = map[string]interface{}{}
		sess["status"] = status
	}
	status["lastActiveTime"] = now
	delete(status, "inactivityWarningTime")
	delete(status, "inactivityDeadline")
	c.JSON(http.StatusOK, gin.H{"data": gin.H{"lastActiveTime": now}})
}
