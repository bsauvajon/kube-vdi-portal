package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/internal/recordings"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/gvr"
)

// Session recordings (chantier 3): agent upload, S3-compatible storage,
// 180-day backend-driven retention, and operator read/download through a
// short-lived signed URL. Nothing here is reachable from the user portal.

// recordingsStore is the seam between the HTTP layer and the object store.
// *recordings.Store satisfies it in production; tests substitute an in-memory
// fake.
type recordingsStore interface {
	Put(ctx context.Context, key string, body io.Reader, userMetadata map[string]string, expectedSHA256 string, limit int64) (int64, error)
	Stat(ctx context.Context, key string) (recordings.ObjectInfo, error)
	Get(ctx context.Context, key, rangeHeader string) (io.ReadCloser, recordings.ObjectInfo, http.Header, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix, startAfter string, maxKeys int) (recordings.ListPage, error)
}

// RecordingsStore is the process-wide recordings store. nil means the S3
// configuration is absent or incomplete: uploads then answer 503 and the
// recording stays on the VM's disk (never lost on our side).
var RecordingsStore recordingsStore

// recordingsMaxSegmentBytes is the per-segment ceiling (4 GiB). Overridable by
// tests; production never changes it.
var recordingsMaxSegmentBytes int64 = recordings.MaxSegmentBytes

const (
	// recordingsSignedURLTTL is the short lifetime of an operator read token.
	recordingsSignedURLTTL = 300 * time.Second

	// recordingsMaxPageSize bounds one listing page (spec: 100).
	recordingsMaxPageSize = 100

	// recordingsDefaultPageSize is used when no limit is requested.
	recordingsDefaultPageSize = 50

	// recordingsReadTimeout bounds a listing/stat call.
	recordingsReadTimeout = 15 * time.Second

	// recordingsUploadTimeout bounds one segment upload or content stream
	// (the 4 GiB ceiling makes a short timeout impossible).
	recordingsUploadTimeout = 30 * time.Minute

	headerRecordingFilename = "X-VDI-Recording-Filename"
	headerRecordingSHA256   = "X-VDI-Recording-Sha256"
	headerRecordingDuration = "X-VDI-Recording-Duration"
)

// sha256Pattern matches a hex SHA-256 digest.
var sha256Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// InitRecordingsStore builds the process-wide recordings store from the
// environment and starts the retention purge. A missing or incomplete S3
// configuration is NOT fatal: uploads are disabled (503) and the error is
// logged, so local recording on the VMs keeps working.
func InitRecordingsStore(ctx context.Context) {
	cfg, err := recordings.ConfigFromEnv()
	if err != nil {
		slog.Error("recordings: storage disabled (S3 configuration absent or incomplete)", "error", err)
		RecordingsStore = nil
		return
	}
	store, err := recordings.NewStore(cfg)
	if err != nil {
		slog.Error("recordings: storage disabled (S3 client init failed)", "error", err)
		RecordingsStore = nil
		return
	}
	RecordingsStore = store
	slog.Info("recordings: storage enabled", "endpoint", cfg.Endpoint, "bucket", cfg.Bucket)

	purger := &recordings.Purger{
		Store: store,
		Now:   time.Now,
		Audit: auditRecordingPurge,
	}
	go purger.Start(ctx)
}

// auditRecordingPurge emits the recording.purge line for one deletion.
func auditRecordingPurge(key string, ageDays int) {
	GetAuditWriter().Emit(AuditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		UserID:    "system",
		Action:    "recording.purge",
		Resource:  key,
		Result:    "deleted",
		IP:        "127.0.0.1",
		Category:  "D",
		Type:      "audit",
		Detail:    fmt.Sprintf("ageDays=%d", ageDays),
	})
}

func recordingsUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
		"code":    "RECORDINGS_STORAGE_UNAVAILABLE",
		"message": "Le stockage des enregistrements n'est pas configuré.",
	}})
}

// HandleAgentRecordingUpload handles POST /api/v1/internal/agent/recordings.
//
// Authentication is identical to the heartbeat: the per-VM agent token
// identifies the namespace and the session, and no new credential class is
// introduced. The body is the raw MP4 stream; the backend never buffers it
// whole (the store streams it to S3 part by part while hashing).
func HandleAgentRecordingUpload(c *gin.Context) {
	token, ok := bearerToken(c)
	if !ok {
		unauthorizedAgent(c)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), recordingsUploadTimeout)
	defer cancel()

	namespace, name, _, err := security.ValidateAgentToken(token, func(ns, sessionName string) (string, error) {
		return resolveAgentSecret(ctx, ns, sessionName)
	})
	if err != nil {
		unauthorizedAgent(c)
		return
	}

	filename := c.GetHeader(headerRecordingFilename)
	if !recordings.ValidateFilename(name, filename) {
		operatorInvalidParameters(c, "Nom de fichier d'enregistrement invalide.")
		return
	}
	expectedSHA := strings.TrimSpace(c.GetHeader(headerRecordingSHA256))
	if !sha256Pattern.MatchString(expectedSHA) {
		operatorInvalidParameters(c, "Empreinte SHA-256 absente ou invalide.")
		return
	}

	durationRaw := strings.TrimSpace(c.GetHeader(headerRecordingDuration))
	duration := 0.0
	if durationRaw != "" {
		parsed, parseErr := strconv.ParseFloat(durationRaw, 64)
		// NaN and ±Inf parse successfully and compare false against every
		// bound, so they must be rejected explicitly: stored as object
		// metadata, a non-finite duration later makes json.Marshal fail on
		// the operator listing (200 with an empty body, page broken for
		// every row).
		if parseErr != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < 0 || parsed > maxInVmDurationS {
			operatorInvalidParameters(c, "Durée d'enregistrement invalide.")
			return
		}
		duration = parsed
	}

	// A declared size above the ceiling is refused before a single byte is
	// read, so an oversized segment never touches the storage.
	if c.Request.ContentLength > recordingsMaxSegmentBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": gin.H{
			"code":    "RECORDING_TOO_LARGE",
			"message": "Le segment dépasse la taille maximale autorisée.",
		}})
		return
	}

	if RecordingsStore == nil {
		recordingsUnavailable(c)
		return
	}

	key := recordings.ObjectKey(namespace, name, filename)

	// The server-resolved identity of the session, needed by every outcome
	// below (idempotent 200, 409 and 201 all audit with it).
	userID := resolveAgentUserID(ctx, namespace, name)

	// Idempotence: an object already stored with the same digest (and, when
	// the request declares one, the same size) is acknowledged without a
	// rewrite; a different content under the same key is a conflict (never a
	// silent overwrite of evidence). For a chunked upload with no
	// Content-Length the declared size is unknown, so the digest alone
	// decides.
	if existing, statErr := RecordingsStore.Stat(ctx, key); statErr == nil {
		sameSHA := strings.EqualFold(existing.UserMetadata["sha256"], expectedSHA)
		sizeMatches := c.Request.ContentLength < 0 || c.Request.ContentLength == existing.Size
		if sameSHA && sizeMatches {
			// An acknowledged re-upload is still an upload from the audit
			// trail's point of view (spec §4.1: the upload flow emits
			// recording.upload), it just did not rewrite the object.
			auditRecordingUpload(c.ClientIP(), userID, namespace, name, filename, existing.Size, strings.ToLower(expectedSHA), duration, durationRaw != "", http.StatusOK)
			c.JSON(http.StatusOK, gin.H{"data": gin.H{
				"key":    key,
				"size":   existing.Size,
				"sha256": strings.ToLower(expectedSHA),
			}})
			return
		}
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{
			"code":    "RECORDING_CONFLICT",
			"message": "Un enregistrement différent existe déjà sous cette clé.",
		}})
		return
	} else if !errors.Is(statErr, recordings.ErrNotFound) {
		slog.Error("recordings: stat before upload failed", "key", key, "error", statErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code":    "RECORDINGS_STORAGE_ERROR",
			"message": "Le stockage des enregistrements est indisponible.",
		}})
		return
	}

	meta := map[string]string{
		"username":    resolveAgentUsername(ctx, namespace, name),
		"session":     name,
		"filename":    filename,
		"sha256":      strings.ToLower(expectedSHA),
		"uploaded-at": time.Now().UTC().Format(time.RFC3339),
	}
	if durationRaw != "" {
		meta["duration-seconds"] = strconv.FormatFloat(duration, 'f', -1, 64)
	}

	// One byte over the ceiling is read so the store can detect an oversized
	// stream whose Content-Length lied (or was absent, i.e. chunked).
	body := io.LimitReader(c.Request.Body, recordingsMaxSegmentBytes+1)
	size, err := RecordingsStore.Put(ctx, key, body, meta, expectedSHA, recordingsMaxSegmentBytes)
	if err != nil {
		switch {
		case errors.Is(err, recordings.ErrTooLarge):
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": gin.H{
				"code":    "RECORDING_TOO_LARGE",
				"message": "Le segment dépasse la taille maximale autorisée.",
			}})
		case errors.Is(err, recordings.ErrSHA256Mismatch):
			operatorInvalidParameters(c, "L'empreinte SHA-256 ne correspond pas au contenu transmis.")
		case errors.Is(err, recordings.ErrEmptyBody):
			operatorInvalidParameters(c, "Le segment transmis est vide.")
		default:
			slog.Error("recordings: upload failed", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code":    "RECORDINGS_STORAGE_ERROR",
				"message": "L'enregistrement n'a pas pu être stocké.",
			}})
		}
		return
	}

	auditRecordingUpload(c.ClientIP(), userID, namespace, name, filename, size, strings.ToLower(expectedSHA), duration, durationRaw != "", http.StatusCreated)

	c.JSON(http.StatusCreated, gin.H{"data": gin.H{
		"key":    key,
		"size":   size,
		"sha256": strings.ToLower(expectedSHA),
	}})
}

// auditRecordingUpload emits the recording.upload audit line. Identity is
// always the server-resolved one (namespace/session/userId), never anything
// the agent supplied. status is the HTTP status the handler answered with
// (201 on a fresh object, 200 on an idempotent acknowledgement).
func auditRecordingUpload(ip, userID, namespace, session, filename string, size int64, sha string, duration float64, hasDuration bool, status int) {
	args := []any{
		"namespace", namespace,
		"session", session,
		"userId", userID,
		"filename", filename,
		"size", size,
		"sha256", sha,
	}
	detail := fmt.Sprintf("filename=%s size=%d sha256=%s", filename, size, sha)
	if hasDuration {
		args = append(args, "durationSeconds", duration)
		detail += fmt.Sprintf(" durationSeconds=%v", duration)
	}
	slog.Info("recording.upload", args...)

	if ip == "" {
		ip = "127.0.0.1"
	}
	GetAuditWriter().Emit(AuditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		UserID:    nonEmpty(userID, "anonymous"),
		SessionID: session,
		Action:    "recording.upload",
		Resource:  recordings.ObjectKey(namespace, session, filename),
		Result:    strconv.Itoa(status),
		IP:        ip,
		Category:  "A",
		Type:      "audit",
		Detail:    detail,
	})
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// resolveAgentUsername returns the session's filesystem-safe username (the
// value the controller derives from the OIDC claims), used as the S3
// `username` metadata. The raw userId is deliberately NOT stored as metadata:
// S3 user metadata is ASCII-only and the userId is an opaque sub claim.
func resolveAgentUsername(ctx context.Context, namespace, name string) string {
	if DynamicClient != nil {
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err == nil {
			if username, found, _ := unstructured.NestedString(session.Object, "spec", "username"); found && username != "" {
				return username
			}
		}
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	sess, ok := store.sessions[namespace+"/"+name]
	if !ok {
		return ""
	}
	username, _ := sess["username"].(string)
	return username
}

// --- operator listing ---

// operatorRecordingRow is one row of the operator recordings table.
type operatorRecordingRow struct {
	ID              string  `json:"id"`
	Namespace       string  `json:"namespace"`
	Session         string  `json:"session"`
	Username        string  `json:"username"`
	Filename        string  `json:"filename"`
	SizeBytes       int64   `json:"sizeBytes"`
	DurationSeconds float64 `json:"durationSeconds,omitempty"`
	SHA256          string  `json:"sha256"`
	UploadedAt      string  `json:"uploadedAt"`
}

// ListOperatorRecordings handles GET /api/v1/operator/recordings.
//
// Filters: userId (converted to the derived namespace prefix), session, from
// and to (RFC3339, applied to the object upload date). Pagination is opaque
// to the caller: `nextToken` resumes strictly after the last row returned.
func ListOperatorRecordings(c *gin.Context) {
	if RecordingsStore == nil {
		recordingsUnavailable(c)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), recordingsReadTimeout)
	defer cancel()

	limit := recordingsDefaultPageSize
	if raw := c.Query("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			operatorInvalidParameters(c, "Paramètre « limit » invalide.")
			return
		}
		if parsed > recordingsMaxPageSize {
			operatorInvalidParameters(c, fmt.Sprintf("Le paramètre « limit » ne peut pas dépasser %d.", recordingsMaxPageSize))
			return
		}
		limit = parsed
	}

	prefix := recordings.KeyPrefix
	if userID := strings.TrimSpace(c.Query("userId")); userID != "" {
		if !isValidUserID(userID) {
			operatorInvalidParameters(c, "Paramètre « userId » invalide.")
			return
		}
		prefix = recordings.KeyPrefix + HashUserNamespace(userID) + "/"
	}
	sessionFilter := strings.TrimSpace(c.Query("session"))
	if sessionFilter != "" && !isValidK8sName(sessionFilter) {
		operatorInvalidParameters(c, "Paramètre « session » invalide.")
		return
	}

	var from, to time.Time
	if raw := strings.TrimSpace(c.Query("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			operatorInvalidParameters(c, "Paramètre « from » invalide (RFC3339 attendu).")
			return
		}
		from = parsed
	}
	if raw := strings.TrimSpace(c.Query("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			operatorInvalidParameters(c, "Paramètre « to » invalide (RFC3339 attendu).")
			return
		}
		to = parsed
	}

	rows := make([]operatorRecordingRow, 0, limit)
	nextToken := ""
	startAfter := strings.TrimSpace(c.Query("pageToken"))
	for {
		page, err := RecordingsStore.List(ctx, prefix, startAfter, recordingsMaxPageSize)
		if err != nil {
			slog.Error("operator recordings listing failed", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code":    "RECORDINGS_STORAGE_ERROR",
				"message": "Impossible de lister les enregistrements.",
			}})
			return
		}
		for _, obj := range page.Objects {
			namespace, session, filename, ok := recordings.ParseObjectKey(obj.Key)
			if !ok {
				continue
			}
			if sessionFilter != "" && session != sessionFilter {
				continue
			}
			// Ceph RGW and AWS S3 ignore MinIO's `metadata=true` listing
			// extension: hydrate the x-amz-meta-* values with one HEAD per
			// object whose listing carried none (bounded by the 100-row page).
			obj = hydrateRecordingMetadata(ctx, obj)
			if uploadedAt := parseRecordingTime(obj.UserMetadata["uploaded-at"]); !uploadedAt.IsZero() {
				if !from.IsZero() && uploadedAt.Before(from) {
					continue
				}
				if !to.IsZero() && uploadedAt.After(to) {
					continue
				}
			}
			row := operatorRecordingRow{
				ID:         obj.Key,
				Namespace:  namespace,
				Session:    session,
				Username:   obj.UserMetadata["username"],
				Filename:   filename,
				SizeBytes:  obj.Size,
				SHA256:     obj.UserMetadata["sha256"],
				UploadedAt: obj.UserMetadata["uploaded-at"],
			}
			if raw := obj.UserMetadata["duration-seconds"]; raw != "" {
				// A non-finite value is dropped rather than propagated: it
				// would make json.Marshal fail and turn the whole listing
				// into a 200 with an empty body.
				if d, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(d) && !math.IsInf(d, 0) {
					row.DurationSeconds = d
				}
			}
			rows = append(rows, row)
			if len(rows) == limit {
				// Resume strictly after the last consumed key, so a filtered
				// page never skips an object that was scanned but not kept.
				nextToken = obj.Key
				break
			}
		}
		if len(rows) == limit || page.NextContinuationToken == "" {
			break
		}
		startAfter = page.NextContinuationToken
	}

	c.JSON(http.StatusOK, gin.H{"data": rows, "nextToken": nextToken})
}

// hydrateRecordingMetadata fills in the metadata-derived fields of a listing
// row when ListObjectsV2 returned no user metadata (Ceph RGW / AWS S3). The
// at-most-one Stat per listed object is bounded by the page size (≤ 100).
func hydrateRecordingMetadata(ctx context.Context, obj recordings.ObjectInfo) recordings.ObjectInfo {
	if len(obj.UserMetadata) > 0 {
		return obj
	}
	info, err := RecordingsStore.Stat(ctx, obj.Key)
	if err != nil {
		slog.Warn("operator recordings listing: metadata stat failed", "key", obj.Key, "error", err)
		return obj
	}
	if len(info.UserMetadata) > 0 {
		obj.UserMetadata = info.UserMetadata
	}
	if obj.Size == 0 && info.Size > 0 {
		obj.Size = info.Size
	}
	return obj
}

func parseRecordingTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// --- operator signed URL ---

// recordingTokenPayload is the signed payload of an operator read token. It
// binds the object key, the action, the operator identity and the expiry, so
// a token cannot be replayed for another object, another action or another
// operator.
type recordingTokenPayload struct {
	Key      string `json:"k"`
	Action   string `json:"a"`
	Operator string `json:"o"`
	Exp      int64  `json:"e"`
}

// signRecordingToken builds the HMAC-SHA256 token for a read authorisation.
func signRecordingToken(signingKey, key, action, operator string, exp time.Time) string {
	payload, err := json.Marshal(recordingTokenPayload{
		Key:      key,
		Action:   action,
		Operator: operator,
		Exp:      exp.Unix(),
	})
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(signingKey))
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// decodeRecordingToken checks the signature, the action and the expiry.
func decodeRecordingToken(signingKey, token string, now time.Time) (recordingTokenPayload, bool) {
	encodedPayload, encodedSig, ok := strings.Cut(token, ".")
	if !ok {
		return recordingTokenPayload{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return recordingTokenPayload{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(encodedSig)
	if err != nil {
		return recordingTokenPayload{}, false
	}
	mac := hmac.New(sha256.New, []byte(signingKey))
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return recordingTokenPayload{}, false
	}
	var claims recordingTokenPayload
	if err := json.Unmarshal(payload, &claims); err != nil {
		return recordingTokenPayload{}, false
	}
	if _, _, _, ok := recordings.ParseObjectKey(claims.Key); !ok {
		return recordingTokenPayload{}, false
	}
	if claims.Action != "view" && claims.Action != "download" {
		return recordingTokenPayload{}, false
	}
	if claims.Exp <= now.Unix() {
		return recordingTokenPayload{}, false
	}
	return claims, true
}

// recordingSigningKey reads RECORDINGS_URL_SIGNING_KEY (a Secret shared
// between replicas). Empty means the feature is disabled.
func recordingSigningKey() string { return strings.TrimSpace(os.Getenv("RECORDINGS_URL_SIGNING_KEY")) }

// GenerateOperatorRecordingURL handles
// GET /api/v1/operator/recordings/*id/url?action=view|download, where *id is
// the full object key (recordings/<namespace>/<session>/<file>).
func GenerateOperatorRecordingURL(c *gin.Context) {
	if RecordingsStore == nil {
		recordingsUnavailable(c)
		return
	}
	signingKey := recordingSigningKey()
	if signingKey == "" {
		slog.Error("recordings: RECORDINGS_URL_SIGNING_KEY is not set; signed URLs disabled")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
			"code":    "RECORDINGS_SIGNING_KEY_MISSING",
			"message": "La clé de signature des URL d'enregistrement n'est pas configurée.",
		}})
		return
	}

	rawID := c.Param("id")
	key, ok := strings.CutSuffix(strings.TrimPrefix(rawID, "/"), "/url")
	if !ok {
		operatorInvalidParameters(c, "Identifiant d'enregistrement invalide.")
		return
	}
	if _, _, _, ok := recordings.ParseObjectKey(key); !ok {
		operatorInvalidParameters(c, "Identifiant d'enregistrement invalide.")
		return
	}
	action := c.DefaultQuery("action", "view")
	if action != "view" && action != "download" {
		operatorInvalidParameters(c, "Paramètre « action » invalide.")
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), recordingsReadTimeout)
	defer cancel()
	if _, err := RecordingsStore.Stat(ctx, key); err != nil {
		if errors.Is(err, recordings.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
				"code":    "RECORDING_NOT_FOUND",
				"message": "Enregistrement introuvable.",
			}})
			return
		}
		slog.Error("recordings: stat failed", "key", key, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code":    "RECORDINGS_STORAGE_ERROR",
			"message": "Impossible de vérifier l'enregistrement.",
		}})
		return
	}

	operator := operatorReviewer(c)
	exp := time.Now().Add(recordingsSignedURLTTL)
	token := signRecordingToken(signingKey, key, action, operator, exp)
	if token == "" {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code":    "RECORDINGS_TOKEN_ERROR",
			"message": "Impossible de générer l'URL signée.",
		}})
		return
	}

	auditRecordingAccess(c.ClientIP(), operator, key, action)

	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"url":        "/api/v1/operator-recordings/content?token=" + url.QueryEscape(token),
		"expiresAt":  exp.UTC().Format(time.RFC3339),
		"ttlSeconds": int(recordingsSignedURLTTL / time.Second),
		"action":     action,
	}})
}

// auditRecordingAccess emits recording.view / recording.download at URL
// issuance, carrying the operator identity and the object key.
func auditRecordingAccess(ip, operator, key, action string) {
	if ip == "" {
		ip = "127.0.0.1"
	}
	GetAuditWriter().Emit(AuditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		UserID:    nonEmpty(operator, "anonymous"),
		Action:    "recording." + action,
		Resource:  key,
		Result:    "url_issued",
		IP:        ip,
		Category:  "A",
		Type:      "audit",
	})
}

// StreamOperatorRecordingContent handles
// GET /api/v1/operator-recordings/content?token=... — deliberately outside the
// authenticated /operator prefix: the HMAC token IS the authorisation, it is
// read-only, and it expires after recordingsSignedURLTTL.
func StreamOperatorRecordingContent(c *gin.Context) {
	signingKey := recordingSigningKey()
	token := recordingTokenFromRequest(c)
	if signingKey == "" || token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{
			"code":    "RECORDING_TOKEN_INVALID",
			"message": "Jeton d'accès invalide.",
		}})
		return
	}
	// The token names the object it authorises; the signature covers that key,
	// so a tampered token cannot point at another object.
	claims, ok := decodeRecordingToken(signingKey, token, time.Now())
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{
			"code":    "RECORDING_TOKEN_INVALID",
			"message": "Jeton d'accès invalide ou expiré.",
		}})
		return
	}
	if RecordingsStore == nil {
		recordingsUnavailable(c)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), recordingsUploadTimeout)
	defer cancel()

	rc, info, hdr, err := RecordingsStore.Get(ctx, claims.Key, c.GetHeader("Range"))
	if err != nil {
		if errors.Is(err, recordings.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{
				"code":    "RECORDING_NOT_FOUND",
				"message": "Enregistrement introuvable.",
			}})
			return
		}
		slog.Error("recordings: object read failed", "key", claims.Key, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code":    "RECORDINGS_STORAGE_ERROR",
			"message": "Impossible de lire l'enregistrement.",
		}})
		return
	}
	defer rc.Close()

	c.Header("Content-Type", "video/mp4")
	c.Header("Accept-Ranges", "bytes")
	c.Header("Cache-Control", "private, no-store")
	if cl := hdr.Get("Content-Length"); cl != "" {
		c.Header("Content-Length", cl)
	}
	if cr := hdr.Get("Content-Range"); cr != "" {
		c.Header("Content-Range", cr)
		c.Status(http.StatusPartialContent)
	} else if info.Size > 0 {
		c.Header("Content-Length", strconv.FormatInt(info.Size, 10))
	}
	if claims.Action == "download" {
		filename := claims.Key[strings.LastIndex(claims.Key, "/")+1:]
		c.Header("Content-Disposition", "attachment; filename=\""+filename+"\"")
	}

	if _, err := io.Copy(c.Writer, rc); err != nil {
		slog.Warn("recordings: content stream interrupted", "key", claims.Key, "error", err)
	}
}
