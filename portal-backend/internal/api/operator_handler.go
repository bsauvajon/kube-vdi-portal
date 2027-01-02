package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"

	"kube-vdi/backend/pkg/gvr"
)

// OperatorWhoami reports the identity of the caller that just cleared
// OperatorAuthMiddleware. The operator console probes it on boot to decide
// between rendering the console and rendering the refusal screen (Story 7.1
// AC2/AC5), and the header profile menu renders the enriched fields
// (displayName/email/uid/gid/picture). It must stay cheap and touch no
// Kubernetes resource.
func OperatorWhoami(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"data": identityPayload(c, true)})
}

// VdiTransferCase status.state literals. epics.md calls the pending state
// "PENDING_REVIEW", but the CRD enum, the stored resources and the user-facing
// ledger all use the French wording — Story 7.2 settled on keeping it, since
// renaming would mean a CRD migration for no behavioural gain.
const (
	transferCaseStatePending  = "ATTENTE VALIDATION"
	transferCaseStateApproved = "APPROUVÉ"
	transferCaseStateRejected = "REJETÉ"
)

const (
	// operatorListDefaultLimit / operatorListMaxLimit bound the cross-namespace
	// listing: cases are never garbage-collected (Story 5.4), so an unbounded
	// list would grow without limit behind the operator's back.
	operatorListDefaultLimit = 500
	operatorListMaxLimit     = 2000

	// operatorReadTimeout covers a plain CRD read; operatorWriteTimeout a
	// status transition. Pod I/O paths use fileTransferTimeout instead, exactly
	// like UploadFile, since they must also cover the pod-ensure preamble.
	operatorReadTimeout  = 5 * time.Second
	operatorWriteTimeout = 10 * time.Second

	// operatorClaimTTL bounds how long a claim recorded on a still-pending case
	// keeps other operators out. A claim only outlives its request when that
	// request died between claiming the case and writing its outcome; past the
	// TTL the case becomes decidable again, so a crashed decision can never
	// park a case forever. Deliberately longer than fileTransferTimeout, the
	// ceiling on the pod I/O a live decision performs.
	operatorClaimTTL = 10 * time.Minute

	// operatorReasonMaxLength bounds the operator-authored rejection reason,
	// which is written verbatim into status.reviewDecisionReason/status.message
	// and shown to the end user. Generous for a one-paragraph explanation,
	// small enough to keep the CRD status object well within etcd's limits.
	operatorReasonMaxLength = 2000
)

// operatorNamespacePattern is the exact shape HashUserNamespace produces
// (vdi-<md5>). The :namespace path parameter is operator-supplied, so it is
// matched against this before it ever reaches the Kubernetes API.
var operatorNamespacePattern = regexp.MustCompile(`^vdi-[0-9a-f]{32}$`)

// operatorExecInPod / operatorRemovePodFile indirect the two pod-I/O calls the
// decision paths make, so they can be exercised without a live exec channel
// (same seam idiom as internal/agent/selkiesconfig's runCmd).
var (
	operatorExecInPod     = ExecInPod
	operatorRemovePodFile = deleteQuarantineFile
)

// deleteQuarantineFile removes a quarantined file and *reports* whether it
// worked. It exists because removePodFile swallows the error, which is right
// for a best-effort cleanup on an already-failed request but wrong for a
// rejection, whose entire promise to the user is that the file is gone.
// "rm -f" still exits 0 on an already-absent path, so a case whose file was
// swept or delivered earlier rejects cleanly.
func deleteQuarantineFile(namespace, podPath string) error {
	// Background context with its own timeout, like removePodFile: the delete
	// must not be cut short if the client hangs up mid-decision.
	ctx, cancel := context.WithTimeout(context.Background(), operatorWriteTimeout)
	defer cancel()
	if _, err := operatorExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{"rm", "-f", podPath}); err != nil {
		return fmt.Errorf("failed to delete quarantined file %s: %w", podPath, err)
	}
	return nil
}

// operatorTransferCaseRow is the flattened shape the console consumes. Both the
// live and the mock branch produce it, so the UI never has to re-implement the
// unstructured/mock unwrapping TransferLedger.tsx had to. Story 7.3 reuses it.
type operatorTransferCaseRow struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace"`
	User      string `json:"user"`
	FileName  string `json:"fileName"`
	Direction string `json:"direction"`
	State     string `json:"state"`
	SizeBytes int64  `json:"sizeBytes"`
	// ReviewReason is the machine-set gating cause ("size"/"pattern");
	// ReviewDecisionReason is the operator's own justification. See
	// TransferCaseStatus in pkg/apis/vdi/v1alpha1/types.go.
	ReviewReason         string `json:"reviewReason,omitempty"`
	StartedAt            string `json:"startedAt,omitempty"`
	CompletedAt          string `json:"completedAt,omitempty"`
	ReviewedBy           string `json:"reviewedBy,omitempty"`
	ReviewDecisionReason string `json:"reviewDecisionReason,omitempty"`
	ReviewedAt           string `json:"reviewedAt,omitempty"`
	Message              string `json:"message,omitempty"`
	ScanSignature        string `json:"scanSignature,omitempty"`
}

// flattenTransferCase projects a live VdiTransferCase onto the wire shape.
func flattenTransferCase(item unstructured.Unstructured) operatorTransferCaseRow {
	str := func(fields ...string) string {
		v, _, _ := unstructured.NestedString(item.Object, fields...)
		return v
	}
	size, _, _ := unstructured.NestedInt64(item.Object, "status", "sizeBytes")
	return operatorTransferCaseRow{
		ID:                   item.GetName(),
		Namespace:            item.GetNamespace(),
		User:                 str("spec", "user"),
		FileName:             str("spec", "fileName"),
		Direction:            str("spec", "direction"),
		State:                str("status", "state"),
		SizeBytes:            size,
		ReviewReason:         str("status", "reviewReason"),
		StartedAt:            str("status", "startedAt"),
		CompletedAt:          str("status", "completedAt"),
		ReviewedBy:           str("status", "reviewedBy"),
		ReviewDecisionReason: str("status", "reviewDecisionReason"),
		ReviewedAt:           str("status", "reviewedAt"),
		Message:              str("status", "message"),
		ScanSignature:        str("status", "scanSignature"),
	}
}

// flattenMockTransferCase is the mock-store counterpart of flattenTransferCase.
func flattenMockTransferCase(namespace, name string, tc map[string]interface{}) operatorTransferCaseRow {
	str := func(key string) string {
		v, _ := tc[key].(string)
		return v
	}
	var size int64
	switch v := tc["sizeBytes"].(type) {
	case int64:
		size = v
	case int:
		size = int64(v)
	case float64:
		size = int64(v)
	}
	return operatorTransferCaseRow{
		ID:                   name,
		Namespace:            namespace,
		User:                 str("user"),
		FileName:             str("fileName"),
		Direction:            str("direction"),
		State:                str("state"),
		SizeBytes:            size,
		ReviewReason:         str("reviewReason"),
		StartedAt:            str("startedAt"),
		CompletedAt:          str("completedAt"),
		ReviewedBy:           str("reviewedBy"),
		ReviewDecisionReason: str("reviewDecisionReason"),
		ReviewedAt:           str("reviewedAt"),
		Message:              str("message"),
		ScanSignature:        str("scanSignature"),
	}
}

// sortTransferCaseRows orders rows by the timestamp the audit view actually
// displays and exports — status.completedAt when set, else status.startedAt
// (both RFC3339 strings) — so the on-screen sequence matches the export. When
// desc is true, newest rows come first; when false (asc), oldest come first.
// Rows with neither timestamp are pushed last in both modes.
func sortTransferCaseRows(rows []operatorTransferCaseRow, desc bool) {
	sort.SliceStable(rows, func(i, j int) bool {
		aStr := rows[i].SortTimestamp()
		bStr := rows[j].SortTimestamp()
		if (aStr == "") != (bStr == "") {
			return bStr == ""
		}
		if aStr == bStr {
			return rows[i].ID < rows[j].ID
		}
		tA, errA := time.Parse(time.RFC3339, aStr)
		tB, errB := time.Parse(time.RFC3339, bStr)
		if errA == nil && errB == nil {
			if desc {
				return tA.After(tB)
			}
			return tA.Before(tB)
		}
		if desc {
			return aStr > bStr
		}
		return aStr < bStr
	})
}

// SortTimestamp returns the timestamp used for ordering and shown in the audit
// view/export: completedAt when present, else startedAt. Keeping it on the row
// type mirrors flattenTransferCase and ensures the sort key is exactly the
// value the console renders.
func (r operatorTransferCaseRow) SortTimestamp() string {
	if r.CompletedAt != "" {
		return r.CompletedAt
	}
	return r.StartedAt
}

func operatorInvalidParameters(c *gin.Context, message string) {
	c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_PARAMETERS", "message": message}})
}

// ListOperatorTransferCases handles GET /api/v1/operator/transfer-cases. Unlike
// every other handler in this package it reads across *all* user namespaces —
// the cluster-scoped ClusterRole already grants list on vdi.corp.internal/*.
//
// Ordering contract: default is `desc` (newest first, the audit view's need).
// Story 7-2 documented this endpoint as FIFO; a caller wanting oldest-first must
// pass `order=asc` explicitly (the inbox does). The order parameter is validated
// here, and `user`/`caseId`/`q` are optional server-side substring pre-filters —
// the release valve for deployments whose history exceeds the limit cap.
func ListOperatorTransferCases(c *gin.Context) {
	stateFilter := c.Query("state")
	userFilter := c.Query("user")
	caseIdFilter := c.Query("caseId")
	qFilter := strings.TrimSpace(c.Query("q"))
	order := c.Query("order")
	if order == "" {
		order = "desc"
	} else if order != "asc" && order != "desc" {
		operatorInvalidParameters(c, "Paramètre « order » invalide.")
		return
	}

	limit := operatorListDefaultLimit
	if raw := c.Query("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			operatorInvalidParameters(c, "Paramètre « limit » invalide.")
			return
		}
		if parsed > operatorListMaxLimit {
			slog.Warn("operator transfer-case list refused an oversized limit", "limit", parsed, "max", operatorListMaxLimit)
			operatorInvalidParameters(c, fmt.Sprintf("Le paramètre « limit » ne peut pas dépasser %d.", operatorListMaxLimit))
			return
		}
		limit = parsed
	}

	rows := make([]operatorTransferCaseRow, 0)

	if DynamicClient != nil {
		ctx, cancel := context.WithTimeout(c.Request.Context(), operatorReadTimeout)
		defer cancel()

		list, err := DynamicClient.Resource(gvr.TransferCase).Namespace("").List(ctx, metav1.ListOptions{})
		if err != nil {
			slog.Error("operator transfer-case list failed", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "KUBERNETES_API_ERROR", "message": "Impossible de lister les demandes de transfert.",
			}})
			return
		}
		for _, item := range list.Items {
			row := flattenTransferCase(item)
			if stateFilter != "" && row.State != stateFilter {
				continue
			}
			if userFilter != "" && !strings.Contains(strings.ToLower(row.User), strings.ToLower(userFilter)) {
				continue
			}
			if caseIdFilter != "" && !strings.Contains(strings.ToLower(row.ID), strings.ToLower(caseIdFilter)) {
				continue
			}
			if qFilter != "" {
				qLower := strings.ToLower(qFilter)
				if !strings.Contains(strings.ToLower(row.User), qLower) && !strings.Contains(strings.ToLower(row.ID), qLower) {
					continue
				}
			}
			rows = append(rows, row)
		}
	} else {
		store.mu.RLock()
		for key, tc := range store.transferCases {
			namespace, name, found := strings.Cut(key, "/")
			if !found {
				continue
			}
			row := flattenMockTransferCase(namespace, name, tc)
			if stateFilter != "" && row.State != stateFilter {
				continue
			}
			if userFilter != "" && !strings.Contains(strings.ToLower(row.User), strings.ToLower(userFilter)) {
				continue
			}
			if caseIdFilter != "" && !strings.Contains(strings.ToLower(row.ID), strings.ToLower(caseIdFilter)) {
				continue
			}
			if qFilter != "" {
				qLower := strings.ToLower(qFilter)
				if !strings.Contains(strings.ToLower(row.User), qLower) && !strings.Contains(strings.ToLower(row.ID), qLower) {
					continue
				}
			}
			rows = append(rows, row)
		}
		store.mu.RUnlock()
	}

	sortTransferCaseRows(rows, order == "desc")

	truncated := false
	if len(rows) > limit {
		slog.Warn("operator transfer-case list truncated", "total", len(rows), "limit", limit)
		rows = rows[:limit]
		truncated = true
	}

	c.JSON(http.StatusOK, gin.H{"data": rows, "truncated": truncated})
}

// ApproveOperatorTransferCase handles POST
// /api/v1/operator/transfer-cases/:namespace/:name/approve.
func ApproveOperatorTransferCase(c *gin.Context) {
	decideOperatorTransferCase(c, true)
}

// RejectOperatorTransferCase handles POST
// /api/v1/operator/transfer-cases/:namespace/:name/reject.
func RejectOperatorTransferCase(c *gin.Context) {
	decideOperatorTransferCase(c, false)
}

type operatorDecisionBody struct {
	Reason string `json:"reason"`
}

// operatorReviewer is the identity recorded in status.reviewedBy: the human
// readable username when the IdP supplied one, else the raw subject. The
// operator's token or email is deliberately never stored.
func operatorReviewer(c *gin.Context) string {
	if username := c.GetString("username"); username != "" {
		return username
	}
	return c.GetString("userId")
}

func decideOperatorTransferCase(c *gin.Context, approve bool) {
	namespace := c.Param("namespace")
	if !operatorNamespacePattern.MatchString(namespace) {
		operatorInvalidParameters(c, "Espace de noms invalide.")
		return
	}
	name := c.Param("name")
	if !downloadIDPattern.MatchString(name) {
		operatorInvalidParameters(c, "Identifiant de demande invalide.")
		return
	}

	var body operatorDecisionBody
	// A malformed/absent body is only fatal for a rejection, which needs the
	// reason; approving carries no required payload.
	_ = c.ShouldBindJSON(&body)
	reason := strings.TrimSpace(body.Reason)
	if !approve && reason == "" {
		operatorInvalidParameters(c, "Un motif est obligatoire pour refuser une demande.")
		return
	}
	if len(reason) > operatorReasonMaxLength {
		operatorInvalidParameters(c, "Le motif dépasse la longueur maximale autorisée.")
		return
	}

	if DynamicClient == nil {
		decideOperatorTransferCaseMock(c, namespace, name, approve, reason)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), fileTransferTimeout)
	defer cancel()

	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "CASE_NOT_FOUND", "message": "Demande de transfert introuvable."}})
			return
		}
		slog.Error("operator failed to read transfer case", "namespace", namespace, "name", name, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "KUBERNETES_API_ERROR", "message": "Impossible de lire la demande de transfert."}})
		return
	}

	state, _, _ := unstructured.NestedString(current.Object, "status", "state")
	if state != transferCaseStatePending {
		operatorCaseAlreadyDecided(c, state)
		return
	}

	targetUser, _, _ := unstructured.NestedString(current.Object, "spec", "user")
	direction, _, _ := unstructured.NestedString(current.Object, "spec", "direction")
	subPath, _, _ := unstructured.NestedString(current.Object, "spec", "subPath")
	quarantinePath := path.Join("/home/user", quarantineDirName, name)

	// Resolve the destination before claiming anything: it is a pure check on
	// stored data, so a malformed one must not leave a claim behind.
	destinationPath := ""
	if approve && direction == "UPLOAD" {
		// spec.subPath is the *full* destination relative to the home root,
		// file name included — that is what UploadFile stored (it derives
		// spec.fileName as path.Base of it), so joining fileName again would
		// nest the file under a directory of its own name.
		if err := validateFileSubPath(subPath); err != nil || subPath == "" {
			slog.Error("stored transfer-case subPath rejected", "namespace", namespace, "name", name, "subPath", subPath)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "INVALID_DESTINATION", "message": "La destination enregistrée pour ce transfert est invalide.",
			}})
			return
		}
		destinationPath = path.Join("/home/user", subPath)
	}

	reviewer := operatorReviewer(c)
	now := time.Now().UTC()

	// AC5 — claim the case *before* touching the filesystem. Checking
	// status.state and then moving or deleting the file leaves a window in
	// which two operators both pass the check and both act; the loser then only
	// discovers it lost on the final write, having already deleted a file the
	// winner approved. The claim is a compare-and-swap on the resourceVersion
	// we just read, so the loser is turned away here, having changed nothing.
	claimed, err := claimOperatorTransferCase(c, current, reviewer, now)
	if err != nil {
		return // claimOperatorTransferCase already wrote the response
	}

	release := func() {
		releaseOperatorClaim(namespace, name, reviewer)
	}

	needsPodIO := !approve || direction == "UPLOAD"
	if needsPodIO {
		if err := ensureOperatorFileAccess(ctx, namespace, targetUser); err != nil {
			slog.Error("operator file access failed", "namespace", namespace, "error", err)
			release()
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
				"code": "POD_UNAVAILABLE", "message": "Le pod d'exploration de fichiers de l'utilisateur n'est pas disponible.",
			}})
			return
		}
	}

	if approve && direction == "UPLOAD" {
		if _, err := operatorExecInPod(ctx, namespace, fileExplorerPodName, fileExplorerContainer, []string{
			"sh", "-c", `mkdir -p "$(dirname "$2")" && mv -- "$1" "$2"`, "sh", quarantinePath, destinationPath,
		}); err != nil {
			// The case stays pending and the file stays in quarantine: a failed
			// delivery must never be reported to the user as approved.
			slog.Error("operator approval failed to deliver file", "namespace", namespace, "name", name, "error", err)
			release()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "DELIVERY_FAILED", "message": "Impossible de livrer le fichier à sa destination. La demande reste en attente.",
			}})
			return
		}
	}

	if !approve {
		// Delete before flipping the state: a crash in between leaves a case an
		// operator can still act on, rather than one marked refused whose file
		// is still sitting in quarantine. And a *failed* delete is fatal — the
		// user is told the payload was destroyed, so it must actually be gone.
		if err := operatorRemovePodFile(namespace, quarantinePath); err != nil {
			slog.Error("operator rejection failed to delete the quarantined file", "namespace", namespace, "name", name, "error", err)
			release()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "QUARANTINE_DELETE_FAILED", "message": "Impossible de supprimer le fichier en quarantaine. La demande reste en attente.",
			}})
			return
		}
	}

	nowRFC := now.Format(time.RFC3339)
	_ = unstructured.SetNestedField(claimed.Object, nowRFC, "status", "completedAt")
	if reason != "" {
		_ = unstructured.SetNestedField(claimed.Object, reason, "status", "reviewDecisionReason")
	}
	if approve {
		_ = unstructured.SetNestedField(claimed.Object, transferCaseStateApproved, "status", "state")
		_ = unstructured.SetNestedField(claimed.Object, operatorApprovalMessage(direction), "status", "message")
	} else {
		_ = unstructured.SetNestedField(claimed.Object, transferCaseStateRejected, "status", "state")
		_ = unstructured.SetNestedField(claimed.Object, operatorRejectionMessage(reason), "status", "message")
	}

	writeCtx, writeCancel := context.WithTimeout(c.Request.Context(), operatorWriteTimeout)
	defer writeCancel()

	updated, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(writeCtx, claimed, metav1.UpdateOptions{})
	if err != nil {
		// A conflict here means the claim was stolen (a TTL-expired claim taken
		// over by another operator). Never retry — that would overwrite their
		// decision — but do report what the case actually became.
		if apierrors.IsConflict(err) {
			operatorCaseAlreadyDecided(c, operatorCurrentState(namespace, name))
			return
		}
		slog.Error("operator failed to write transfer-case decision", "namespace", namespace, "name", name, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible d'enregistrer la décision.",
		}})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": flattenTransferCase(*updated)})
	// SNDS §7 export trace for operator decisions (palier 3 admin): distinct
	// flux from audit, with operatorId, volume and result.
	{
		sizeBytes, _, _ := unstructured.NestedInt64(updated.Object, "status", "sizeBytes")
		if sizeBytes == 0 {
			sizeBytes, _, _ = unstructured.NestedInt64(current.Object, "status", "sizeBytes")
		}
		action := "approve"
		result := "success"
		if !approve {
			action = "reject"
			result = "denied"
		}
		resource := fmt.Sprintf("operator/transfer-cases/%s/%s/%s", namespace, name, action)
		// UserID is the data owner (targetUser); operatorId is the reviewer.
		owner := targetUser
		if owner == "" {
			owner = reviewer
		}
		emitExport(c, owner, resource, sizeBytes, "", result, reviewer)
	}
	auditTransfer(targetUser, namespace, transferActionReview, name, transferCaseFileName(claimed), transferCaseSize(claimed), operatorDecisionResult(approve), reviewer, reason)
}

// transferCaseFileName extracts the stored basename for the audit trail,
// falling back to the destination subPath's base.
func transferCaseFileName(obj *unstructured.Unstructured) string {
	if fileName, _, _ := unstructured.NestedString(obj.Object, "spec", "fileName"); fileName != "" {
		return fileName
	}
	subPath, _, _ := unstructured.NestedString(obj.Object, "spec", "subPath")
	return path.Base(subPath)
}

// transferCaseSize extracts the recorded size, 0 when unknown.
func transferCaseSize(obj *unstructured.Unstructured) int64 {
	size, _, _ := unstructured.NestedInt64(obj.Object, "status", "sizeBytes")
	if size < 0 {
		return 0
	}
	return size
}

func operatorDecisionResult(approve bool) string {
	if approve {
		return transferResultApproved
	}
	return transferResultRejected
}

// claimOperatorTransferCase reserves a pending case for one operator by writing
// status.reviewedBy/reviewedAt while leaving status.state alone. It returns the
// claimed object on success; on failure it has already written the HTTP
// response and the caller must simply return.
func claimOperatorTransferCase(c *gin.Context, current *unstructured.Unstructured, reviewer string, now time.Time) (*unstructured.Unstructured, error) {
	namespace, name := current.GetNamespace(), current.GetName()

	// held is checked regardless of who the holder is: a same-operator retry
	// (double click, network retry) must not re-enter the claim while the
	// first attempt might still be moving or deleting the file — that file
	// I/O is not idempotent (a second mv fails on an already-moved source),
	// and releaseOperatorClaim already clears a claim on every failure path,
	// so a genuinely dead first attempt is retryable well before the TTL.
	if holder, since, held := operatorClaimOf(current); held && now.Sub(since) < operatorClaimTTL {
		slog.Info("operator decision refused: case already claimed",
			"namespace", namespace, "name", name, "heldBy", holder, "reviewer", reviewer, "since", since)
		operatorCaseInReview(c)
		return nil, errOperatorClaimLost
	}

	claim := current.DeepCopy()
	_ = unstructured.SetNestedField(claim.Object, reviewer, "status", "reviewedBy")
	_ = unstructured.SetNestedField(claim.Object, now.Format(time.RFC3339), "status", "reviewedAt")

	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorWriteTimeout)
	defer cancel()

	claimed, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, claim, metav1.UpdateOptions{})
	if err != nil {
		if apierrors.IsConflict(err) {
			operatorCaseAlreadyDecided(c, operatorCurrentState(namespace, name))
			return nil, errOperatorClaimLost
		}
		slog.Error("operator failed to claim transfer case", "namespace", namespace, "name", name, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible de verrouiller la demande pour décision.",
		}})
		return nil, errOperatorClaimLost
	}
	return claimed, nil
}

// errOperatorClaimLost is a sentinel: the response is already written by the
// time it surfaces, so it never reaches a client.
var errOperatorClaimLost = errors.New("operator claim lost")

// operatorClaimOf reports which operator currently holds a case and since when.
// An unparseable reviewedAt counts as no claim at all: a claim nobody can date
// must never be able to lock a case out permanently.
func operatorClaimOf(item *unstructured.Unstructured) (string, time.Time, bool) {
	holder, _, _ := unstructured.NestedString(item.Object, "status", "reviewedBy")
	if holder == "" {
		return "", time.Time{}, false
	}
	raw, _, _ := unstructured.NestedString(item.Object, "status", "reviewedAt")
	since, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "", time.Time{}, false
	}
	return holder, since, true
}

// releaseOperatorClaim undoes a claim whose decision could not be carried out,
// so the case goes straight back into the queue instead of waiting out
// operatorClaimTTL. Best-effort by design: the TTL is the real guarantee, this
// is only the fast path. It runs on its own context because the request's may
// already be cancelled by the failure that triggered the release.
func releaseOperatorClaim(namespace, name, reviewer string) {
	ctx, cancel := context.WithTimeout(context.Background(), operatorWriteTimeout)
	defer cancel()

	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		slog.Warn("could not re-read a transfer case to release its claim", "namespace", namespace, "name", name, "error", err)
		return
	}
	if state, _, _ := unstructured.NestedString(current.Object, "status", "state"); state != transferCaseStatePending {
		return // somebody decided it in the meantime; nothing of ours to undo
	}
	if holder, _, _ := operatorClaimOf(current); holder != reviewer {
		return // the claim is no longer ours to release
	}
	unstructured.RemoveNestedField(current.Object, "status", "reviewedBy")
	unstructured.RemoveNestedField(current.Object, "status", "reviewedAt")
	if _, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).UpdateStatus(ctx, current, metav1.UpdateOptions{}); err != nil {
		slog.Warn("could not release a transfer-case claim, it will expire on its own",
			"namespace", namespace, "name", name, "ttl", operatorClaimTTL, "error", err)
	}
}

// operatorCurrentState re-reads a case's state so a 409 can tell the losing
// operator what the case actually became (AC5). Returns "" when unreadable —
// the caller then falls back to the generic wording.
func operatorCurrentState(namespace, name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), operatorReadTimeout)
	defer cancel()
	current, err := DynamicClient.Resource(gvr.TransferCase).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	state, _, _ := unstructured.NestedString(current.Object, "status", "state")
	return state
}

// operatorCaseAlreadyDecided answers a decision on a case somebody else already
// settled. The final state travels in the envelope so the losing console can
// show it rather than just dropping the row (AC5).
func operatorCaseAlreadyDecided(c *gin.Context, state string) {
	body := gin.H{"code": "CASE_ALREADY_DECIDED", "message": "Cette demande a déjà été traitée par un autre opérateur."}
	if state != "" && state != transferCaseStatePending {
		body["state"] = state
		body["message"] = fmt.Sprintf("Cette demande a déjà été traitée par un autre opérateur (état : %s).", state)
	}
	c.JSON(http.StatusConflict, gin.H{"error": body})
}

// operatorCaseInReview answers a decision on a case another operator is
// actively deciding — same 409/CASE_ALREADY_DECIDED contract, honest wording.
func operatorCaseInReview(c *gin.Context) {
	c.JSON(http.StatusConflict, gin.H{"error": gin.H{
		"code":    "CASE_ALREADY_DECIDED",
		"message": "Cette demande est déjà en cours de traitement.",
	}})
}

func operatorApprovalMessage(direction string) string {
	if direction == "DOWNLOAD" {
		return "Transfert approuvé par un opérateur : relancez le téléchargement depuis l'explorateur de fichiers."
	}
	return "Transfert approuvé par un opérateur : le fichier a été déposé dans votre espace personnel."
}

func operatorRejectionMessage(reason string) string {
	return "Transfert refusé par un opérateur. Motif : " + reason
}

// ensureOperatorFileAccess prepares the *target user's* file explorer pod.
//
// The POSIX identity matters: fileExplorerPodCompatible deletes and recreates
// the pod whenever the requested uid/gid differ from the running one, so
// passing the operator's own IDs (or a blind 1000/1000) would thrash the user's
// pod and write files owned by the wrong account.
func ensureOperatorFileAccess(ctx context.Context, namespace, targetUser string) error {
	uid, gid, err := resolveNamespacePosixIDs(ctx, DynamicClient, namespace)
	if err != nil {
		return err
	}
	if err := ensureFileExplorerPod(ctx, DynamicClient, namespace, targetUser, uid, gid); err != nil {
		return err
	}
	return waitForPodRunning(ctx, DynamicClient, namespace, fileExplorerPodName, fileExplorerPollInterval)
}

// resolveNamespacePosixIDs reads the POSIX identity of the user owning the
// namespace off any VdiSession in it — the same source resolveDesktopConfig uses —
// falling back to 1000/1000 when the user has no session, which matches
// session_controller.go's own default.
func resolveNamespacePosixIDs(ctx context.Context, client dynamic.Interface, namespace string) (int64, int64, error) {
	sessions, err := client.Resource(gvr.Session).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, 0, fmt.Errorf("failed to list sessions in %s: %w", namespace, err)
	}
	uid, gid := int64(1000), int64(1000)
	// Every session in a user namespace belongs to the same user, so the first
	// one carries the identity we need.
	if len(sessions.Items) > 0 {
		session := sessions.Items[0]
		if v, found, _ := unstructured.NestedInt64(session.Object, "spec", "posixUid"); found && v > 0 {
			uid = v
		}
		if v, found, _ := unstructured.NestedInt64(session.Object, "spec", "posixGid"); found && v > 0 {
			gid = v
		}
	}
	return uid, gid, nil
}

// decideOperatorTransferCaseMock mirrors the live decision path against the
// in-memory store and the local NfsMountPath tree.
func decideOperatorTransferCaseMock(c *gin.Context, namespace, name string, approve bool, reason string) {
	key := namespace + "/" + name
	reviewer := operatorReviewer(c)
	now := time.Now().UTC()
	nowRFC := now.Format(time.RFC3339)

	// Everything up to and including the claim happens under the write lock:
	// mock mode has no resourceVersion, but the store mutex buys the same
	// guarantee the live path gets from its compare-and-swap — exactly one
	// request ever runs the filesystem side effects for a given case.
	store.mu.Lock()
	tc, exists := store.transferCases[key]
	if !exists {
		store.mu.Unlock()
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "CASE_NOT_FOUND", "message": "Demande de transfert introuvable."}})
		return
	}
	state, _ := tc["state"].(string)
	targetUser, _ := tc["user"].(string)
	direction, _ := tc["direction"].(string)
	subPath, _ := tc["subPath"].(string)
	if state != transferCaseStatePending {
		store.mu.Unlock()
		operatorCaseAlreadyDecided(c, state)
		return
	}
	// held is checked regardless of who the holder is — see the identical
	// comment on claimOperatorTransferCase for why a same-operator retry must
	// not re-enter the claim.
	if holder, _ := tc["reviewedBy"].(string); holder != "" {
		if raw, _ := tc["reviewedAt"].(string); raw != "" {
			if since, err := time.Parse(time.RFC3339, raw); err == nil && now.Sub(since) < operatorClaimTTL {
				store.mu.Unlock()
				operatorCaseInReview(c)
				return
			}
		}
	}
	if approve && direction == "UPLOAD" {
		if err := validateFileSubPath(subPath); err != nil || subPath == "" {
			store.mu.Unlock()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "INVALID_DESTINATION", "message": "La destination enregistrée pour ce transfert est invalide.",
			}})
			return
		}
	}
	tc["reviewedBy"] = reviewer
	tc["reviewedAt"] = nowRFC
	store.mu.Unlock()

	release := func() { releaseMockOperatorClaim(key, reviewer) }
	quarantinePath := filepath.Join(NfsMountPath, "users", targetUser, quarantineDirName, name)

	if approve && direction == "UPLOAD" {
		destinationPath := filepath.Join(NfsMountPath, "users", targetUser, subPath)
		if err := os.MkdirAll(filepath.Dir(destinationPath), 0o750); err != nil {
			release()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "DELIVERY_FAILED", "message": "Impossible de livrer le fichier à sa destination. La demande reste en attente.",
			}})
			return
		}
		if err := os.Rename(quarantinePath, destinationPath); err != nil {
			release()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "DELIVERY_FAILED", "message": "Impossible de livrer le fichier à sa destination. La demande reste en attente.",
			}})
			return
		}
	}
	if !approve {
		if err := os.Remove(quarantinePath); err != nil && !os.IsNotExist(err) {
			slog.Error("failed to remove quarantine file", "path", quarantinePath, "error", err)
			release()
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "QUARANTINE_DELETE_FAILED", "message": "Impossible de supprimer le fichier en quarantaine. La demande reste en attente.",
			}})
			return
		}
	}

	store.mu.Lock()
	tc, exists = store.transferCases[key]
	if !exists {
		store.mu.Unlock()
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "CASE_NOT_FOUND", "message": "Demande de transfert introuvable."}})
		return
	}
	tc["completedAt"] = nowRFC
	if reason != "" {
		tc["reviewDecisionReason"] = reason
	}
	sizeBytes, _ := tc["sizeBytes"].(int64)
	if approve {
		tc["state"] = transferCaseStateApproved
		tc["message"] = operatorApprovalMessage(direction)
	} else {
		tc["state"] = transferCaseStateRejected
		tc["message"] = operatorRejectionMessage(reason)
	}
	row := flattenMockTransferCase(namespace, name, tc)
	fileName, _ := tc["fileName"].(string)
	size, _ := tc["sizeBytes"].(int64)
	store.mu.Unlock()
	auditTransfer(targetUser, namespace, transferActionReview, name, fileName, size, operatorDecisionResult(approve), reviewer, reason)

	c.JSON(http.StatusOK, gin.H{"data": row})
	// SNDS §7 export trace mock mirror of live path
	{
		action := "approve"
		result := "success"
		if !approve {
			action = "reject"
			result = "denied"
		}
		resource := fmt.Sprintf("operator/transfer-cases/%s/%s/%s", namespace, name, action)
		owner := targetUser
		if owner == "" {
			owner = reviewer
		}
		emitExport(c, owner, resource, sizeBytes, "", result, reviewer)
	}
}

// releaseMockOperatorClaim is the mock-store counterpart of
// releaseOperatorClaim: it hands a case back to the queue when the decision it
// was claimed for could not be carried out.
func releaseMockOperatorClaim(key, reviewer string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	tc, exists := store.transferCases[key]
	if !exists {
		return
	}
	if state, _ := tc["state"].(string); state != transferCaseStatePending {
		return
	}
	if holder, _ := tc["reviewedBy"].(string); holder != reviewer {
		return
	}
	delete(tc, "reviewedBy")
	delete(tc, "reviewedAt")
}

// ===========================================================================
// VdiSizeProfile operator CRUD (Story 7.4, AC2/AC3/AC5/AC6)
// ===========================================================================
//
// These four endpoints let an operator manage the T-shirt sizing table without
// a code change or redeploy. They are registered behind the operator route
// group (double-gated OIDC + operator identity), so only authorised operators
// reach them — a plain user gets 403 (AC6).

// operatorSizeProfileRow is the full shape the operator console consumes. It
// extends the user-facing SizeProfileRow with the FR-20 cost/CO2 fields, which
// are operator-only until FR-20 is built.
type operatorSizeProfileRow struct {
	Name                 string `json:"name"`
	DisplayName          string `json:"displayName"`
	Description          string `json:"description,omitempty"`
	CPU                  string `json:"cpu"`
	RAM                  string `json:"ram"`
	GPU                  string `json:"gpu,omitempty"`
	Order                int    `json:"order,omitempty"`
	EstimatedCostPerHour string `json:"estimatedCostPerHour,omitempty"`
	CO2GramsPerHour      string `json:"co2GramsPerHour,omitempty"`
}

// sizeProfileWritePayload is the shared create/update body.
type sizeProfileWritePayload struct {
	Name                 string `json:"name"`
	DisplayName          string `json:"displayName"`
	Description          string `json:"description"`
	CPU                  string `json:"cpu"`
	RAM                  string `json:"ram"`
	GPU                  string `json:"gpu"`
	Order                int    `json:"order"`
	EstimatedCostPerHour string `json:"estimatedCostPerHour"`
	CO2GramsPerHour      string `json:"co2GramsPerHour"`
}

// Size-profile validation constants, compiled once at package level like
// dns1123Regexp (session_handler.go:40) rather than per request.
//
// The CPU and RAM forms deliberately mirror the `pattern` constraints in
// deploy/crds/vdisizeprofiles.yaml: anything this handler accepts must also be
// accepted by the API server, otherwise an operator typo surfaces as a 500
// KUBERNETES_API_ERROR instead of the 400 INVALID_PARAMETERS AC3 requires.
var (
	// parseCpuCores (session_controller.go:214-244) understands an integer, a
	// decimal, or an integer with an `m` suffix, and silently returns 4 for
	// anything else. The three branches are mutually exclusive so a value like
	// "2.5m" — which parses as a quantity but defeats parseCpuCores — cannot
	// slip through (Decision 4).
	sizeProfileCPURegexp = regexp.MustCompile(`^([0-9]+|[0-9]+\.[0-9]+|[0-9]+m)$`)
	// RAM must additionally carry a binary suffix: a bare number is a byte
	// count, so `ram: "8"` (8 bytes, intended as 8Gi) would make every VM at
	// that tier unschedulable.
	sizeProfileRAMRegexp = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(Ki|Mi|Gi|Ti)$`)
	sizeProfileGPURegexp = regexp.MustCompile(`^[1-9][0-9]*$`)

	sizeProfileMaxCPU = resource.MustParse("64")
	sizeProfileMinRAM = resource.MustParse("128Mi")
	sizeProfileMaxRAM = resource.MustParse("256Gi")
)

// sizeProfileMaxOrder is the largest display order storable in the CRD, whose
// `order` field is declared `format: int32`.
const sizeProfileMaxOrder = 2147483647

// validateSizeProfile enforces AC3: `cpu`/`ram` must be valid, positive
// Kubernetes quantities in a form both parseCpuCores and the CRD schema accept
// (e.g. `"lots"`, `"-2"`, `""`, `"2.5m"`, `"4G"` are rejected), `gpu` must be a
// strictly positive integer string or empty, and `order` must fit an int32.
// On failure it has already written the 400 and returns (false).
func validateSizeProfile(c *gin.Context, p *sizeProfileWritePayload) bool {
	if p.DisplayName == "" {
		operatorInvalidParameters(c, "Le champ « displayName » est obligatoire.")
		return false
	}
	if p.CPU == "" || p.RAM == "" {
		operatorInvalidParameters(c, "Les champs « cpu » et « ram » sont obligatoires.")
		return false
	}

	if !sizeProfileCPURegexp.MatchString(p.CPU) {
		operatorInvalidParameters(c, "Le champ « cpu » doit être un entier, un décimal ou un nombre entier en milli-cores (ex. 2, 2.5, 500m).")
		return false
	}
	if !sizeProfileRAMRegexp.MatchString(p.RAM) {
		operatorInvalidParameters(c, "Le champ « ram » doit être une quantité avec un suffixe binaire (ex. 512Mi, 4Gi, 1Ti).")
		return false
	}

	boundedQuantity := func(field, value string, min, max *resource.Quantity) bool {
		q, err := resource.ParseQuantity(value)
		if err != nil {
			operatorInvalidParameters(c, fmt.Sprintf("Le champ « %s » n'est pas une quantité Kubernetes valide (%s).", field, value))
			return false
		}
		if q.Sign() <= 0 {
			operatorInvalidParameters(c, fmt.Sprintf("Le champ « %s » doit être strictement positif.", field))
			return false
		}
		if min != nil && q.Cmp(*min) < 0 {
			operatorInvalidParameters(c, fmt.Sprintf("Le champ « %s » ne doit pas être inférieur à %s.", field, min.String()))
			return false
		}
		if max != nil && q.Cmp(*max) > 0 {
			operatorInvalidParameters(c, fmt.Sprintf("Le champ « %s » ne doit pas dépasser %s.", field, max.String()))
			return false
		}
		return true
	}

	if !boundedQuantity("cpu", p.CPU, nil, &sizeProfileMaxCPU) ||
		!boundedQuantity("ram", p.RAM, &sizeProfileMinRAM, &sizeProfileMaxRAM) {
		return false
	}

	if p.GPU != "" && !sizeProfileGPURegexp.MatchString(p.GPU) {
		operatorInvalidParameters(c, "Le champ « gpu » doit être un entier strictement positif ou vide.")
		return false
	}

	// order is optional (0 means "unset", sorted last) but must survive the
	// CRD's int32 field, otherwise the API server rejects the write with an
	// Invalid error the caller would see as a 500.
	if p.Order < 0 || p.Order > sizeProfileMaxOrder {
		operatorInvalidParameters(c, fmt.Sprintf("Le champ « order » doit être un entier compris entre 0 et %d.", sizeProfileMaxOrder))
		return false
	}
	return true
}

// sizeProfileWriteFailed maps a failed size-profile Create/Update onto an HTTP
// response. A schema rejection from the API server (Invalid) is an operator
// input problem, not a server fault, so it must surface as 400 per AC3 rather
// than as a 500 KUBERNETES_API_ERROR.
func sizeProfileWriteFailed(c *gin.Context, verb, name string, err error) {
	if apierrors.IsInvalid(err) {
		operatorInvalidParameters(c, fmt.Sprintf("Le profil de taille a été refusé par le cluster : %s", err.Error()))
		return
	}
	slog.Error("operator failed to write size profile", "verb", verb, "name", name, "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
		"code": "KUBERNETES_API_ERROR", "message": fmt.Sprintf("Impossible de %s le profil de taille.", verb),
	}})
}

// sizeProfileSpecMap builds the unstructured spec map (shared by live create /
// update). Cost/CO2 are stored so the operator manager can round-trip them, but
// ResolveTier only ever reads cpu/ram/gpu and the user-facing read never
// projects cost fields.
func sizeProfileSpecMap(p *sizeProfileWritePayload) map[string]interface{} {
	spec := map[string]interface{}{
		"displayName": p.DisplayName,
		"cpu":         p.CPU,
		"ram":         p.RAM,
	}
	if p.Description != "" {
		spec["description"] = p.Description
	}
	if p.GPU != "" {
		spec["gpu"] = p.GPU
	}
	if p.Order != 0 {
		spec["order"] = int64(p.Order)
	}
	if p.EstimatedCostPerHour != "" {
		spec["estimatedCostPerHour"] = p.EstimatedCostPerHour
	}
	if p.CO2GramsPerHour != "" {
		spec["co2GramsPerHour"] = p.CO2GramsPerHour
	}
	return spec
}

// operatorFlattenSizeProfile projects a live size profile CR onto the row the
// console consumes. It needs the CR name too, so it takes the unstructured item.
func operatorFlattenSizeProfile(item unstructured.Unstructured) operatorSizeProfileRow {
	str := func(fields ...string) string {
		v, _, _ := unstructured.NestedString(item.Object, fields...)
		return v
	}
	order, _, _ := unstructured.NestedInt64(item.Object, "spec", "order")
	return operatorSizeProfileRow{
		Name:                 item.GetName(),
		DisplayName:          str("spec", "displayName"),
		Description:          str("spec", "description"),
		CPU:                  str("spec", "cpu"),
		RAM:                  str("spec", "ram"),
		GPU:                  str("spec", "gpu"),
		Order:                int(order),
		EstimatedCostPerHour: str("spec", "estimatedCostPerHour"),
		CO2GramsPerHour:      str("spec", "co2GramsPerHour"),
	}
}

// ListOperatorSizeProfiles handles GET /api/v1/operator/size-profiles.
func ListOperatorSizeProfiles(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorReadTimeout)
	defer cancel()

	rows := make([]operatorSizeProfileRow, 0)
	if DynamicClient != nil {
		list, err := DynamicClient.Resource(SizeProfileGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			slog.Error("operator failed to list size profiles", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "KUBERNETES_API_ERROR", "message": "Impossible de lister les profils de taille.",
			}})
			return
		}
		for _, item := range list.Items {
			rows = append(rows, operatorFlattenSizeProfile(item))
		}
	} else {
		store.mu.RLock()
		for name, m := range store.sizeProfiles {
			displayName, _ := m["displayName"].(string)
			description, _ := m["description"].(string)
			cpu, _ := m["cpu"].(string)
			ram, _ := m["ram"].(string)
			gpu, _ := m["gpu"].(string)
			estimatedCostPerHour, _ := m["estimatedCostPerHour"].(string)
			co2GramsPerHour, _ := m["co2GramsPerHour"].(string)
			var order int
			switch v := m["order"].(type) {
			case int64:
				order = int(v)
			case int:
				order = v
			case float64:
				order = int(v)
			}
			rows = append(rows, operatorSizeProfileRow{
				Name:                 name,
				DisplayName:          displayName,
				Description:          description,
				CPU:                  cpu,
				RAM:                  ram,
				GPU:                  gpu,
				Order:                order,
				EstimatedCostPerHour: estimatedCostPerHour,
				CO2GramsPerHour:      co2GramsPerHour,
			})
		}
		store.mu.RUnlock()
	}

	sortOperatorSizeProfileRows(rows)
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// sortOperatorSizeProfileRows orders operator rows by order (ascending, zeros
// last) then name, using the same rule as the user-facing listing.
func sortOperatorSizeProfileRows(rows []operatorSizeProfileRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		return sizeProfileLess(rows[i].Order, rows[i].Name, rows[j].Order, rows[j].Name)
	})
}

// CreateOperatorSizeProfile handles POST /api/v1/operator/size-profiles.
// The name travels in the request body (the route has no :name param).
func CreateOperatorSizeProfile(c *gin.Context) {
	var body sizeProfileWritePayload
	if err := c.ShouldBindJSON(&body); err != nil {
		operatorInvalidParameters(c, "Corps de requête invalide.")
		return
	}
	if body.Name == "" || !isValidK8sName(body.Name) {
		operatorInvalidParameters(c, "Le nom du profil doit être un nom DNS valide (lettres minuscules, chiffres et tirets, max 63 caractères).")
		return
	}
	if !validateSizeProfile(c, &body) {
		return
	}

	if DynamicClient == nil {
		createOperatorSizeProfileMock(c, &body)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorWriteTimeout)
	defer cancel()

	obj := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiSizeProfile",
			"metadata": map[string]interface{}{
				"name": body.Name,
			},
			"spec": sizeProfileSpecMap(&body),
		},
	}
	created, err := DynamicClient.Resource(SizeProfileGVR).Create(ctx, obj, metav1.CreateOptions{})
	if err != nil {
		if apierrors.IsAlreadyExists(err) {
			c.JSON(http.StatusConflict, gin.H{"error": gin.H{
				"code": "SIZE_PROFILE_ALREADY_EXISTS", "message": fmt.Sprintf("Un profil de taille nommé '%s' existe déjà.", body.Name),
			}})
			return
		}
		sizeProfileWriteFailed(c, "créer", body.Name, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"data": operatorFlattenSizeProfile(*created)})
}

// UpdateOperatorSizeProfile handles PUT /api/v1/operator/size-profiles/:name.
// Get + Update (not Patch), matching every other mutation in the codebase;
// returns 409 on a write conflict.
func UpdateOperatorSizeProfile(c *gin.Context) {
	name := c.Param("name")
	if name == "" || !isValidK8sName(name) {
		operatorInvalidParameters(c, "Le nom du profil doit être un nom DNS valide.")
		return
	}

	var body sizeProfileWritePayload
	if err := c.ShouldBindJSON(&body); err != nil {
		operatorInvalidParameters(c, "Corps de requête invalide.")
		return
	}
	// The name is carried by the path, not the body. Silently discarding a
	// mismatched body.Name would look like an accepted rename that never
	// happened — renaming a profile means create + delete, not PUT.
	if body.Name != "" && body.Name != name {
		operatorInvalidParameters(c, fmt.Sprintf("Le nom du profil ne peut pas être modifié ('%s' dans le corps de la requête, '%s' dans l'URL).", body.Name, name))
		return
	}
	if !validateSizeProfile(c, &body) {
		return
	}

	if DynamicClient == nil {
		updateOperatorSizeProfileMock(c, name, &body)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorWriteTimeout)
	defer cancel()

	existing, err := DynamicClient.Resource(SizeProfileGVR).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
				"code": "SIZE_PROFILE_NOT_FOUND", "message": fmt.Sprintf("Le profil de taille '%s' n'existe pas.", name),
			}})
			return
		}
		slog.Error("operator failed to read size profile", "name", name, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible de lire le profil de taille.",
		}})
		return
	}

	existing.Object["spec"] = sizeProfileSpecMap(&body)

	updated, err := DynamicClient.Resource(SizeProfileGVR).Update(ctx, existing, metav1.UpdateOptions{})
	if err != nil {
		if apierrors.IsConflict(err) {
			c.JSON(http.StatusConflict, gin.H{"error": gin.H{
				"code": "CONFLICT", "message": "Le profil de taille a été modifié par un autre opérateur. Rechargez puis réessayez.",
			}})
			return
		}
		sizeProfileWriteFailed(c, "mettre à jour", name, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": operatorFlattenSizeProfile(*updated)})
}

// DeleteOperatorSizeProfile handles DELETE /api/v1/operator/size-profiles/:name.
// It refuses (409 SIZE_PROFILE_IN_USE) to remove a tier still referenced by an
// existing VdiSession's spec.resourceTier, so deleting a tier can never break
// re-tiering or restarts of running sessions with an unknown-tier error.
func DeleteOperatorSizeProfile(c *gin.Context) {
	name := c.Param("name")
	if name == "" || !isValidK8sName(name) {
		operatorInvalidParameters(c, "Le nom du profil doit être un nom DNS valide.")
		return
	}

	if DynamicClient == nil {
		deleteOperatorSizeProfileMock(c, name)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), operatorWriteTimeout)
	defer cancel()

	// Existence check first: a missing profile is a clean 404, and avoids the
	// in-use sweep reporting 409 for a stale session that references a name
	// which no longer exists.
	if _, err := DynamicClient.Resource(SizeProfileGVR).Get(ctx, name, metav1.GetOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
				"code": "SIZE_PROFILE_NOT_FOUND", "message": fmt.Sprintf("Le profil de taille '%s' n'existe pas.", name),
			}})
			return
		}
		slog.Error("operator failed to read size profile before delete", "name", name, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible de lire le profil de taille.",
		}})
		return
	}

	// Cross-namespace sweep: any VdiSession whose resourceTier (matched
	// case-insensitively against the lowercased profile name) references this
	// profile blocks the delete. Both spec and status are read: spec is where
	// the tier lives since Decision 1, but sessions created before that still
	// carry it only under status, and they break just as badly if their tier
	// disappears.
	sessions, err := DynamicClient.Resource(gvr.Session).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		if !apierrors.IsForbidden(err) {
			slog.Error("operator failed to list sessions for size-profile delete guard", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "KUBERNETES_API_ERROR", "message": "Impossible de vérifier l'utilisation du profil de taille.",
			}})
			return
		}
		// No list permission over cross-namespace sessions (unlikely given the
		// cluster read role). The guard must not fail open silently: log so a
		// misconfigured RBAC that disables the only business guard is visible.
		slog.Warn("operator cannot list sessions for size-profile delete guard (RBAC); proceeding with delete", "name", name, "error", err)
	} else {
		for _, s := range sessions.Items {
			specTier, _, _ := unstructured.NestedString(s.Object, "spec", "resourceTier")
			statusTier, _, _ := unstructured.NestedString(s.Object, "status", "resourceTier")
			if sessionUsesTier(specTier, name) || sessionUsesTier(statusTier, name) {
				c.JSON(http.StatusConflict, gin.H{"error": gin.H{
					"code":    "SIZE_PROFILE_IN_USE",
					"message": fmt.Sprintf("Le profil de taille '%s' est encore utilisé par des sessions actives. Réaffectez ou supprimez ces sessions avant de le supprimer.", name),
				}})
				return
			}
		}
	}

	if err := DynamicClient.Resource(SizeProfileGVR).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		slog.Error("operator failed to delete size profile", "name", name, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "KUBERNETES_API_ERROR", "message": "Impossible de supprimer le profil de taille.",
		}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
}

// ---- mock-mode counterparts ------------------------------------------------

func createOperatorSizeProfileMock(c *gin.Context, body *sizeProfileWritePayload) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, exists := store.sizeProfiles[body.Name]; exists {
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{
			"code": "SIZE_PROFILE_ALREADY_EXISTS", "message": fmt.Sprintf("Un profil de taille nommé '%s' existe déjà.", body.Name),
		}})
		return
	}
	store.sizeProfiles[body.Name] = mockSizeProfileMap(body)
	row := operatorSizeProfileRow{
		Name:                 body.Name,
		DisplayName:          body.DisplayName,
		Description:          body.Description,
		CPU:                  body.CPU,
		RAM:                  body.RAM,
		GPU:                  body.GPU,
		Order:                body.Order,
		EstimatedCostPerHour: body.EstimatedCostPerHour,
		CO2GramsPerHour:      body.CO2GramsPerHour,
	}
	c.JSON(http.StatusCreated, gin.H{"data": row})
}

func updateOperatorSizeProfileMock(c *gin.Context, name string, body *sizeProfileWritePayload) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, exists := store.sizeProfiles[name]; !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
			"code": "SIZE_PROFILE_NOT_FOUND", "message": fmt.Sprintf("Le profil de taille '%s' n'existe pas.", name),
		}})
		return
	}
	store.sizeProfiles[name] = mockSizeProfileMap(body)
	row := operatorSizeProfileRow{
		Name:                 name,
		DisplayName:          body.DisplayName,
		Description:          body.Description,
		CPU:                  body.CPU,
		RAM:                  body.RAM,
		GPU:                  body.GPU,
		Order:                body.Order,
		EstimatedCostPerHour: body.EstimatedCostPerHour,
		CO2GramsPerHour:      body.CO2GramsPerHour,
	}
	c.JSON(http.StatusOK, gin.H{"data": row})
}

func deleteOperatorSizeProfileMock(c *gin.Context, name string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	// Existence check first, mirroring the live branch: a missing profile is a
	// clean 404, and a stale session referencing a name that no longer exists
	// must not be reported as 409.
	if _, exists := store.sizeProfiles[name]; !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
			"code": "SIZE_PROFILE_NOT_FOUND", "message": fmt.Sprintf("Le profil de taille '%s' n'existe pas.", name),
		}})
		return
	}
	// Mock-mode in-use guard: any stored session whose resourceTier matches.
	for _, sess := range store.sessions {
		tier, _ := sess["resourceTier"].(string)
		if sessionUsesTier(tier, name) {
			c.JSON(http.StatusConflict, gin.H{"error": gin.H{
				"code":    "SIZE_PROFILE_IN_USE",
				"message": fmt.Sprintf("Le profil de taille '%s' est encore utilisé par des sessions actives. Réaffectez ou supprimez ces sessions avant de le supprimer.", name),
			}})
			return
		}
	}
	delete(store.sizeProfiles, name)
	c.JSON(http.StatusOK, gin.H{"data": gin.H{"deleted": true}})
}

// sessionUsesTier reports whether a session's recorded resourceTier references
// the given (already lowercased) profile name.
func sessionUsesTier(tier, name string) bool {
	return tier != "" && strings.ToLower(strings.TrimSpace(tier)) == name
}

// mockSizeProfileMap stores the flat size-profile fields the way the store's
// other seeded maps do (flat keys, not nested under "spec").
func mockSizeProfileMap(body *sizeProfileWritePayload) map[string]interface{} {
	m := map[string]interface{}{
		"displayName": body.DisplayName,
		"cpu":         body.CPU,
		"ram":         body.RAM,
	}
	if body.Description != "" {
		m["description"] = body.Description
	}
	if body.GPU != "" {
		m["gpu"] = body.GPU
	}
	if body.Order != 0 {
		m["order"] = int64(body.Order)
	}
	if body.EstimatedCostPerHour != "" {
		m["estimatedCostPerHour"] = body.EstimatedCostPerHour
	}
	if body.CO2GramsPerHour != "" {
		m["co2GramsPerHour"] = body.CO2GramsPerHour
	}
	return m
}
