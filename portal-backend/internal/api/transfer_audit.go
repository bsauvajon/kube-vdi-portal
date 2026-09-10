package api

import (
	"log/slog"
	"path"
	"strings"
)

// Transfer audit trail (SNDS §7 phase 2, issue #23, D3): one structured
// JSONL-ready line per transfer decision, on stdout for SIEM scraping.
// The VdiTransferCase CRDs remain the stateful record; these lines are the
// append-only trail (who moved what, when, with which verdict).
//
// Never logs file contents — only basenames, sizes and verdicts.

const (
	transferActionUpload   = "upload"
	transferActionDownload = "download"
	transferActionReview   = "review"

	transferResultApproved = "approved"
	transferResultPending  = "pending_review"
	transferResultRejected = "rejected"
	transferResultStreamed = "streamed"
	transferResultError    = "error"
	maxTransferFileNameLen = 128
	maxTransferDetailLen   = 512
)

// auditTransfer emits the audit line. userID is the transferring user (or
// the case owner for operator reviews); reviewer is non-empty only for
// operator decisions. detail carries the malware signature, the pending
// reason, or the operator's reject reason — never file content.
func auditTransfer(userID, namespace, action, caseID, fileName string, sizeBytes int64, result, reviewer, detail string) {
	slog.Info("transfer_audit", transferAuditArgs(userID, namespace, action, caseID, fileName, sizeBytes, result, reviewer, detail)...)
}

// transferAuditArgs builds the slog attribute list (pure, unit-tested).
// fileName is forced to its basename so a stored path can never leak
// directory structure into the trail.
func transferAuditArgs(userID, namespace, action, caseID, fileName string, sizeBytes int64, result, reviewer, detail string) []any {
	if len(fileName) > maxTransferFileNameLen {
		// Byte-cut can split a multi-byte rune — drop the incomplete tail.
		fileName = strings.ToValidUTF8(fileName[:maxTransferFileNameLen], "")
	}
	if len(detail) > maxTransferDetailLen {
		detail = strings.ToValidUTF8(detail[:maxTransferDetailLen], "")
	}
	if sizeBytes < 0 {
		sizeBytes = 0
	}
	return []any{
		"userId", userID,
		"namespace", namespace,
		"transfer_action", action,
		"caseId", caseID,
		"filename", path.Base(fileName),
		"sizeBytes", sizeBytes,
		"result", result,
		"reviewer", reviewer,
		"detail", detail,
	}
}
