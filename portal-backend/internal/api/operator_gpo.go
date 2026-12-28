package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/pkg/gvr"
)

// gpoMaxAutoApproveMaxSizeBytes is AC1's "above 10 GiB" validation ceiling.
const gpoMaxAutoApproveMaxSizeBytes = 10 * 1024 * 1024 * 1024

// gpoResponseData resolves the current global policy (image-profile-less,
// so it walks only global -> built-in-default) into the shape both
// GetOperatorGPO and UpdateOperatorGPO return.
func gpoResponseData(ctx context.Context) (gin.H, error) {
	policy, hash, err := ResolveEffectivePolicy(ctx, "")
	if err != nil {
		return nil, err
	}
	patterns := policy.SensitiveFilePatterns
	if patterns == nil {
		patterns = []string{}
	}
	return gin.H{
		"clipboardEnabled":        policy.ClipboardEnabled,
		"printingEnabled":         policy.PrintingEnabled,
		"microphoneEnabled":       policy.MicrophoneEnabled,
		"webcamEnabled":           policy.WebcamEnabled,
		"audioEnabled":            policy.AudioEnabled,
		"recordingEnabled":        policy.RecordingEnabled,
		"autoApproveMaxSizeBytes": policy.AutoApproveMaxSizeBytes,
		"sensitiveFilePatterns":   patterns,
		"policyHash":              hash,
	}, nil
}

// GetOperatorGPO handles GET /api/v1/operator/gpo (AC1). It returns the
// resolved global policy (global VdiProfile layered on the built-in
// default), not the raw override, so the console always has a concrete
// value to render even before the operator has ever saved.
func GetOperatorGPO(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorReadTimeout)
	defer cancel()

	data, err := gpoResponseData(ctx)
	if err != nil {
		slog.Error("operator failed to resolve global GPO policy", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible de lire les politiques globales.",
		}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": data})
}

// gpoWritePayload is PUT /api/v1/operator/gpo's request body. ClipboardEnabled
// is a *bool, mirroring buildGlobalProfileSpec's own "unset" semantics.
type gpoWritePayload struct {
	ClipboardEnabled        *bool    `json:"clipboardEnabled"`
	PrintingEnabled         *bool    `json:"printingEnabled"`
	MicrophoneEnabled       *bool    `json:"microphoneEnabled"`
	WebcamEnabled           *bool    `json:"webcamEnabled"`
	AudioEnabled            *bool    `json:"audioEnabled"`
	RecordingEnabled        *bool    `json:"recordingEnabled"`
	AutoApproveMaxSizeBytes int64    `json:"autoApproveMaxSizeBytes"`
	SensitiveFilePatterns   []string `json:"sensitiveFilePatterns"`
}

// validateGPOPayload enforces AC1: the threshold must be a non-negative
// integer no larger than 10 GiB. A non-integer body value never reaches
// here at all - ShouldBindJSON already rejects it before this is called.
func validateGPOPayload(c *gin.Context, p *gpoWritePayload) bool {
	if p.AutoApproveMaxSizeBytes < 0 {
		operatorInvalidParameters(c, "Le seuil d'approbation automatique doit être positif ou nul.")
		return false
	}
	if p.AutoApproveMaxSizeBytes > gpoMaxAutoApproveMaxSizeBytes {
		operatorInvalidParameters(c, "Le seuil d'approbation automatique ne doit pas dépasser 10 Gio.")
		return false
	}
	return true
}

// UpdateOperatorGPO handles PUT /api/v1/operator/gpo (AC1).
func UpdateOperatorGPO(c *gin.Context) {
	var body gpoWritePayload
	if err := c.ShouldBindJSON(&body); err != nil {
		operatorInvalidParameters(c, "Corps de requête invalide.")
		return
	}
	if !validateGPOPayload(c, &body) {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorWriteTimeout)
	defer cancel()

	spec := buildGlobalProfileSpec(
		body.ClipboardEnabled, body.PrintingEnabled, body.MicrophoneEnabled, body.WebcamEnabled, body.AudioEnabled,
		body.RecordingEnabled,
		body.AutoApproveMaxSizeBytes, body.SensitiveFilePatterns,
	)
	if err := upsertGlobalProfile(ctx, spec); err != nil {
		if apierrors.IsInvalid(err) {
			operatorInvalidParameters(c, fmt.Sprintf("Les politiques ont été refusées par le cluster : %s", err.Error()))
			return
		}
		slog.Error("operator failed to write global GPO profile", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible d'enregistrer les politiques globales.",
		}})
		return
	}

	data, err := gpoResponseData(ctx)
	if err != nil {
		slog.Error("operator failed to resolve global GPO policy after write", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Politiques enregistrées, mais impossible de recalculer le hash.",
		}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": data})
}

// gpoSyncStateRow is one fleet-table row (AC4): the console derives its
// Synchronisé/En attente/Hors ligne badge client-side by comparing
// AppliedPolicyHash against the sibling policyHash and LastActiveTime
// against "now".
type gpoSyncStateRow struct {
	Namespace         string `json:"namespace"`
	User              string `json:"user"`
	Name              string `json:"name"`
	State             string `json:"state"`
	LastActiveTime    string `json:"lastActiveTime,omitempty"`
	AppliedPolicyHash string `json:"appliedPolicyHash,omitempty"`
	PolicySyncedAt    string `json:"policySyncedAt,omitempty"`
}

// GetOperatorGPOSyncState handles GET /api/v1/operator/gpo/sync-state (AC4).
// Bundles the current policyHash alongside every session's reported
// AppliedPolicyHash so the console computes badges without a second call.
func GetOperatorGPOSyncState(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorReadTimeout)
	defer cancel()

	_, hash, err := ResolveEffectivePolicy(ctx, "")
	if err != nil {
		slog.Error("operator failed to resolve global GPO policy for sync-state", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible de calculer le hash des politiques.",
		}})
		return
	}

	rows := make([]gpoSyncStateRow, 0)
	if DynamicClient != nil {
		// Cross-namespace: every user's session lives in its own vdi-<hash>
		// namespace (Namespace("") pattern introduced in 7.2).
		list, err := DynamicClient.Resource(gvr.Session).Namespace("").List(ctx, metav1.ListOptions{})
		if err != nil {
			slog.Error("operator failed to list sessions for GPO sync-state", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "KUBERNETES_API_ERROR", "message": "Impossible de lister les sessions.",
			}})
			return
		}
		for _, item := range list.Items {
			str := func(fields ...string) string {
				v, _, _ := unstructured.NestedString(item.Object, fields...)
				return v
			}
			rows = append(rows, gpoSyncStateRow{
				Namespace:         item.GetNamespace(),
				User:              str("spec", "user"),
				Name:              item.GetName(),
				State:             str("status", "status"),
				LastActiveTime:    str("status", "lastActiveTime"),
				AppliedPolicyHash: str("status", "appliedPolicyHash"),
				PolicySyncedAt:    str("status", "policySyncedAt"),
			})
		}
	} else {
		store.mu.RLock()
		for key, sess := range store.sessions {
			namespace, name, ok := strings.Cut(key, "/")
			if !ok {
				continue
			}
			user, _ := sess["user"].(string)
			state, _ := sess["status"].(string)
			lastActiveTime, _ := sess["lastActiveTime"].(string)
			appliedPolicyHash, _ := sess["appliedPolicyHash"].(string)
			policySyncedAt, _ := sess["policySyncedAt"].(string)
			rows = append(rows, gpoSyncStateRow{
				Namespace:         namespace,
				User:              user,
				Name:              name,
				State:             state,
				LastActiveTime:    lastActiveTime,
				AppliedPolicyHash: appliedPolicyHash,
				PolicySyncedAt:    policySyncedAt,
			})
		}
		store.mu.RUnlock()
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Namespace != rows[j].Namespace {
			return rows[i].Namespace < rows[j].Namespace
		}
		return rows[i].Name < rows[j].Name
	})

	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"sessions":   rows,
		"policyHash": hash,
	}})
}

// GPO sync-state freshness window (3 minutes): part of the frontend contract
// even though the backend never evaluates it — AC4's "Hors ligne" badge fires
// when lastActiveTime is older than this (see portal-frontend GPO sync state).
