// Package recordings is the backend's object-storage layer for session
// recordings (chantier 3): a streaming multipart upload with on-the-fly
// SHA-256 verification, a listing/stat/read surface for the operator console,
// and the SNDS 7.2 retention purge (180 days, backend-driven, no bucket
// lifecycle policy).
//
// The S3 client is isolated behind the objectAPI seam so every behaviour the
// spec pins (idempotence, abort on mismatch, pagination, purge) is unit-tested
// against an in-memory fake, while production talks to a MinIO/Ceph RGW
// endpoint through github.com/minio/minio-go/v7.
package recordings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const (
	// defaultRegion is used when VDI_RECORDINGS_S3_REGION is unset. S3
	// signature v4 requires a region; MinIO and Ceph RGW both accept us-east-1.
	defaultRegion = "us-east-1"

	// KeyPrefix is the root of every recording object key.
	KeyPrefix = "recordings/"

	// partSize is the multipart upload part size. It must stay >= S3's 5 MiB
	// minimum for every part but the last one; 16 MiB mirrors minio-go's own
	// default and bounds the backend's per-upload memory to one part.
	partSize int64 = 16 << 20

	// minPartSize is S3's absolute minimum part size (except for the final part).
	minPartSize int64 = 5 << 20

	// MaxSegmentBytes is the per-segment ceiling the spec fixes at 4 GiB.
	MaxSegmentBytes int64 = 4 << 30

	// recordingsRetentionDays is the SNDS §7.2 retention: 180 days, neither
	// more (RGPD minimisation) nor less (traceability).
	recordingsRetentionDays = 180

	// Retention is the retention window as a duration, derived from
	// recordingsRetentionDays so the two can never drift apart.
	Retention = recordingsRetentionDays * 24 * time.Hour

	// PurgeInterval is the purge cadence: once at startup, then every 24 h.
	PurgeInterval = 24 * time.Hour

	// listPageSize is the S3 page size used by the purge sweep.
	listPageSize = 1000

	// maxS3ListKeys is the ceiling S3 itself applies to max-keys: asking for
	// more is clamped by the server (and rejected by some implementations).
	maxS3ListKeys = 1000
)

// Sentinel errors the HTTP layer maps onto status codes.
var (
	// ErrNotFound is returned when an object key does not exist.
	ErrNotFound = errors.New("recordings: object not found")
	// ErrTooLarge is returned when a segment exceeds the configured ceiling.
	ErrTooLarge = errors.New("recordings: segment exceeds the maximum size")
	// ErrSHA256Mismatch is returned when the streamed digest differs from the
	// digest the agent announced. The multipart upload is aborted, so no
	// object is ever committed with a mismatching digest.
	ErrSHA256Mismatch = errors.New("recordings: sha256 mismatch")
	// ErrMissingSHA256 is returned when no expected digest was supplied: an
	// unverifiable upload is never accepted.
	ErrMissingSHA256 = errors.New("recordings: expected sha256 is required")
	// ErrEmptyBody is returned for a zero-byte segment (S3 cannot complete a
	// multipart upload without a single part).
	ErrEmptyBody = errors.New("recordings: empty segment")
	// ErrInvalidKey is returned for a key that does not match the
	// recordings/<namespace>/<session>/<session>-<unix>.mp4 shape.
	ErrInvalidKey = errors.New("recordings: invalid object key")
)

var (
	// namespacePattern matches a session namespace: the vdi-<md5> shape
	// HashUserNamespace produces, without pinning the digest length so a
	// mock-mode namespace (vdi-test123) is still a valid key segment. It
	// rejects anything containing a slash, a dot or an uppercase letter.
	namespacePattern = regexp.MustCompile(`^vdi-[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// dns1123 mirrors the Kubernetes name shape session names must satisfy.
	dns1123Pattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	// FilenamePattern is the strict segment basename shape:
	// <session>-<unix timestamp, 10+ digits>.mp4.
	filenameSuffixPattern = regexp.MustCompile(`^[0-9]{10,}\.mp4$`)
)

// ValidateFilename reports whether filename is the strict basename of a
// segment belonging to session: no directory separator, no traversal, no
// extension other than .mp4, and the session prefix must match exactly.
func ValidateFilename(session, filename string) bool {
	if session == "" || filename == "" {
		return false
	}
	if !dns1123Pattern.MatchString(session) || len(session) > 63 {
		return false
	}
	if strings.ContainsAny(filename, "/\\\x00") || filename != strings.TrimSpace(filename) {
		return false
	}
	rest, ok := strings.CutPrefix(filename, session+"-")
	if !ok {
		return false
	}
	return filenameSuffixPattern.MatchString(rest)
}

// ObjectKey builds the canonical object key for a segment:
// recordings/<namespace>/<session>/<session>-<unix>.mp4.
func ObjectKey(namespace, session, filename string) string {
	return KeyPrefix + namespace + "/" + session + "/" + filename
}

// ParseObjectKey splits a canonical object key back into its parts. It
// returns ok=false for anything that is not exactly that shape, so a listing
// row can never be built from a key an operator (or an S3 object) invented.
func ParseObjectKey(key string) (namespace, session, filename string, ok bool) {
	rest, ok := strings.CutPrefix(key, KeyPrefix)
	if !ok {
		return "", "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return "", "", "", false
	}
	namespace, session, filename = parts[0], parts[1], parts[2]
	if !namespacePattern.MatchString(namespace) {
		return "", "", "", false
	}
	if !ValidateFilename(session, filename) {
		return "", "", "", false
	}
	return namespace, session, filename, true
}

// ObjectInfo is the storage-neutral projection of an S3 object.
type ObjectInfo struct {
	Key          string
	Size         int64
	LastModified time.Time
	ContentType  string
	// UserMetadata holds the x-amz-meta-* values with the prefix stripped
	// (username, session, filename, duration-seconds, sha256, uploaded-at).
	UserMetadata map[string]string
}

// PutOptions carries the object metadata written at upload initiation.
type PutOptions struct {
	UserMetadata map[string]string
	ContentType  string
}

// PartOptions is reserved for per-part options (none used today).
type PartOptions struct{}

// PartInfo identifies an uploaded part.
type PartInfo struct {
	PartNumber int
	ETag       string
	Size       int64
}

// CompletePart is one entry of the CompleteMultipartUpload manifest.
type CompletePart struct {
	PartNumber int
	ETag       string
}

// UploadInfo is the result of a completed upload.
type UploadInfo struct {
	Key  string
	Size int64
	ETag string
}

// StatOptions is reserved for stat options (none used today).
type StatOptions struct{}

// RemoveOptions is reserved for delete options (none used today).
type RemoveOptions struct{}

// GetOptions carries the request headers relayed to S3 (Range).
type GetOptions struct {
	headers map[string]string
}

// NewGetOptions builds the read options for an optional Range header.
func NewGetOptions(rangeHeader string) GetOptions {
	opts := GetOptions{headers: map[string]string{}}
	if rangeHeader != "" {
		opts.headers["Range"] = rangeHeader
	}
	return opts
}

// Header returns the value of a relayed request header.
func (o GetOptions) Header(key string) string { return o.headers[http.CanonicalHeaderKey(key)] }

// ListPage is one page of a ListObjectsV2 call.
type ListPage struct {
	Objects []ObjectInfo
	// NextContinuationToken is the KEY to resume strictly after (used as
	// S3's start-after), empty when the listing is complete. It is a key
	// rather than S3's opaque continuation token because callers may stop
	// mid-page (server-side filters, purge) and must resume from the last
	// object they actually consumed.
	NextContinuationToken string
	IsTruncated           bool
}

// objectAPI is the seam between Store/Purger and the S3 SDK.
type objectAPI interface {
	StatObject(ctx context.Context, bucket, key string, opts StatOptions) (ObjectInfo, error)
	NewMultipartUpload(ctx context.Context, bucket, key string, opts PutOptions) (string, error)
	PutObjectPart(ctx context.Context, bucket, key, uploadID string, partNumber int, data io.Reader, size int64, opts PartOptions) (PartInfo, error)
	CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []CompletePart, opts PutOptions) (UploadInfo, error)
	AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error
	RemoveObject(ctx context.Context, bucket, key string, opts RemoveOptions) error
	ListObjects(ctx context.Context, bucket, prefix, continuationToken string, maxKeys int) (ListPage, error)
	GetObject(ctx context.Context, bucket, key string, opts GetOptions) (io.ReadCloser, ObjectInfo, http.Header, error)
}

// Config is the S3-compatible endpoint configuration, read from the
// environment (values come from a Kubernetes Secret in deploy/).
type Config struct {
	Endpoint  string
	Bucket    string
	AccessKey string
	SecretKey string
	Region    string
	PathStyle bool
}

// ConfigFromEnv reads the recordings storage configuration. It returns an
// error when the configuration is absent or incomplete: the caller then
// disables uploads (503) and logs at startup, while local recording on the VM
// keeps running.
func ConfigFromEnv() (Config, error) {
	cfg := Config{
		Endpoint:  strings.TrimSpace(os.Getenv("VDI_RECORDINGS_S3_ENDPOINT")),
		Bucket:    strings.TrimSpace(os.Getenv("VDI_RECORDINGS_S3_BUCKET")),
		AccessKey: strings.TrimSpace(os.Getenv("VDI_RECORDINGS_S3_ACCESS_KEY")),
		SecretKey: os.Getenv("VDI_RECORDINGS_S3_SECRET_KEY"),
		Region:    strings.TrimSpace(os.Getenv("VDI_RECORDINGS_S3_REGION")),
		PathStyle: strings.EqualFold(strings.TrimSpace(os.Getenv("VDI_RECORDINGS_S3_PATH_STYLE")), "true"),
	}
	if cfg.Region == "" {
		cfg.Region = defaultRegion
	}

	var missing []string
	for name, value := range map[string]string{
		"VDI_RECORDINGS_S3_ENDPOINT":   cfg.Endpoint,
		"VDI_RECORDINGS_S3_BUCKET":     cfg.Bucket,
		"VDI_RECORDINGS_S3_ACCESS_KEY": cfg.AccessKey,
		"VDI_RECORDINGS_S3_SECRET_KEY": cfg.SecretKey,
	} {
		// An unsubstituted manifest placeholder is not a usable value.
		if value == "" || strings.HasPrefix(value, "__") {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("recordings: incomplete S3 configuration, missing: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

// Store is the recordings object store.
type Store struct {
	api    objectAPI
	bucket string
	// partSize is the multipart part size; partFloor is the smallest part
	// size S3 accepts (5 MiB) for every part but the last. Both are fields
	// (not constants) so tests can exercise multi-part behaviour without
	// allocating production-sized buffers.
	partSize  int64
	partFloor int64
	maxBytes  int64
}

// NewStore builds a Store against a real S3-compatible endpoint.
func NewStore(cfg Config) (*Store, error) {
	endpoint, secure, err := splitEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	opts := &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure: secure,
		Region: cfg.Region,
	}
	if cfg.PathStyle {
		opts.BucketLookup = minio.BucketLookupPath
	}
	core, err := minio.NewCore(endpoint, opts)
	if err != nil {
		return nil, fmt.Errorf("recordings: S3 client init failed: %w", err)
	}
	return &Store{api: &minioAPI{core: core}, bucket: cfg.Bucket, partSize: partSize, partFloor: minPartSize, maxBytes: MaxSegmentBytes}, nil
}

// splitEndpoint turns the configured endpoint (a full URL, e.g.
// http://minio.kube-vdi.svc.cluster.local:9000) into the host:port form and
// the TLS flag minio-go expects.
func splitEndpoint(raw string) (endpoint string, secure bool, err error) {
	if !strings.Contains(raw, "://") {
		return "", false, fmt.Errorf("recordings: endpoint %q must include a scheme (http:// or https://)", raw)
	}
	u, parseErr := url.Parse(raw)
	if parseErr != nil {
		return "", false, fmt.Errorf("recordings: invalid endpoint %q: %w", raw, parseErr)
	}
	if u.Host == "" {
		return "", false, fmt.Errorf("recordings: endpoint %q has no host", raw)
	}
	switch u.Scheme {
	case "https":
		return u.Host, true, nil
	case "http":
		return u.Host, false, nil
	default:
		return "", false, fmt.Errorf("recordings: unsupported endpoint scheme %q", u.Scheme)
	}
}

// Bucket returns the bucket this store writes to.
func (s *Store) Bucket() string { return s.bucket }

// Put streams body into key as a multipart upload, hashing on the fly and
// comparing the digest with expectedSHA256 before the upload is completed.
// A mismatch, a body larger than limit, or a cancelled context aborts the
// upload and leaves no object behind. It returns the number of bytes stored.
//
// expectedSHA256 is mandatory: an upload nobody can verify is never
// committed. limit <= 0 means MaxSegmentBytes.
func (s *Store) Put(ctx context.Context, key string, body io.Reader, userMetadata map[string]string, expectedSHA256 string, limit int64) (int64, error) {
	if _, _, _, ok := ParseObjectKey(key); !ok {
		return 0, ErrInvalidKey
	}
	if expectedSHA256 == "" {
		return 0, ErrMissingSHA256
	}
	if limit <= 0 {
		limit = s.maxBytes
	}
	size := s.partSize
	if size < s.partFloor {
		size = s.partFloor
	}

	uploadID, err := s.api.NewMultipartUpload(ctx, s.bucket, key, PutOptions{
		UserMetadata: userMetadata,
		ContentType:  "video/mp4",
	})
	if err != nil {
		return 0, fmt.Errorf("recordings: multipart init failed: %w", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		// The request context may already be cancelled (client hung up):
		// abort on a fresh, bounded context so the uploaded parts are still
		// discarded instead of leaking as an incomplete multipart upload.
		abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if abortErr := s.api.AbortMultipartUpload(abortCtx, s.bucket, key, uploadID); abortErr != nil {
			slog.Warn("recordings: multipart abort failed", "key", key, "error", abortErr)
		}
	}()

	hasher := sha256.New()
	buf := make([]byte, size)
	var (
		total int64
		parts []CompletePart
	)
	for partNumber := 1; ; partNumber++ {
		n, readErr := io.ReadFull(body, buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return 0, ErrTooLarge
			}
			_, _ = hasher.Write(buf[:n])
			info, partErr := s.api.PutObjectPart(ctx, s.bucket, key, uploadID, partNumber, bytes.NewReader(buf[:n]), int64(n), PartOptions{})
			if partErr != nil {
				return 0, fmt.Errorf("recordings: part %d upload failed: %w", partNumber, partErr)
			}
			parts = append(parts, CompletePart{PartNumber: info.PartNumber, ETag: info.ETag})
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return 0, fmt.Errorf("recordings: reading request body: %w", readErr)
		}
	}

	if total == 0 {
		return 0, ErrEmptyBody
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(got, expectedSHA256) {
		return 0, ErrSHA256Mismatch
	}

	if _, err := s.api.CompleteMultipartUpload(ctx, s.bucket, key, uploadID, parts, PutOptions{
		UserMetadata: userMetadata,
		ContentType:  "video/mp4",
	}); err != nil {
		return 0, fmt.Errorf("recordings: multipart complete failed: %w", err)
	}
	committed = true
	return total, nil
}

// Stat returns the object's metadata, or ErrNotFound.
func (s *Store) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	return s.api.StatObject(ctx, s.bucket, key, StatOptions{})
}

// Get opens the object for reading, relaying an optional Range header. The
// caller closes the returned reader.
func (s *Store) Get(ctx context.Context, key, rangeHeader string) (io.ReadCloser, ObjectInfo, http.Header, error) {
	return s.api.GetObject(ctx, s.bucket, key, NewGetOptions(rangeHeader))
}

// Delete removes an object.
func (s *Store) Delete(ctx context.Context, key string) error {
	return s.api.RemoveObject(ctx, s.bucket, key, RemoveOptions{})
}

// List returns one page of objects under prefix. maxKeys <= 0 defaults to
// listPageSize. The continuation token is S3's own, opaque to the caller.
func (s *Store) List(ctx context.Context, prefix, continuationToken string, maxKeys int) (ListPage, error) {
	if maxKeys <= 0 {
		maxKeys = listPageSize
	}
	return s.api.ListObjects(ctx, s.bucket, prefix, continuationToken, maxKeys)
}

// Purger enforces the SNDS 7.2 retention: every object older than 180 days
// is deleted, each deletion is audited, and one failing object never stops
// the sweep.
type Purger struct {
	Store *Store
	// Now is the injectable clock (tests pin it; production uses time.Now).
	Now func() time.Time
	// Audit is called once per deleted object with the key and its age in
	// days. Optional.
	Audit func(key string, ageDays int)
	// Prefix bounds the sweep; empty means every recording.
	Prefix string
	// PageSize overrides listPageSize so a test can exercise a real page
	// change through NextContinuationToken. 0 means listPageSize.
	PageSize int
}

// pageSize returns the effective listing page size.
func (p *Purger) pageSize() int {
	if p.PageSize > 0 {
		return p.PageSize
	}
	return listPageSize
}

// RunOnce performs a single sweep and returns how many objects were deleted
// and how many failed. A per-object S3 error is counted and logged, never
// propagated: the object is retried on the next pass.
func (p *Purger) RunOnce(ctx context.Context) (deleted, failed int, err error) {
	if p.Store == nil {
		return 0, 0, errors.New("recordings: purger has no store")
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	cutoff := now().Add(-Retention)
	prefix := p.Prefix
	if prefix == "" {
		prefix = KeyPrefix
	}

	token := ""
	for {
		page, listErr := p.Store.List(ctx, prefix, token, p.pageSize())
		if listErr != nil {
			return deleted, failed, fmt.Errorf("recordings: purge listing failed: %w", listErr)
		}
		for _, obj := range page.Objects {
			// An object whose LastModified is absent or unreadable is kept:
			// deleting on an unknown age would break the "never less than
			// 180 days" half of the SNDS requirement.
			if obj.LastModified.IsZero() {
				slog.Warn("recordings: purge skipped an object with no LastModified", "key", obj.Key)
				continue
			}
			if !obj.LastModified.Before(cutoff) {
				continue
			}
			ageDays := int(now().Sub(obj.LastModified).Hours() / 24)
			if delErr := p.Store.Delete(ctx, obj.Key); delErr != nil {
				failed++
				slog.Warn("recordings: purge delete failed, will retry on the next pass",
					"key", obj.Key, "ageDays", ageDays, "error", delErr)
				continue
			}
			deleted++
			if p.Audit != nil {
				p.Audit(obj.Key, ageDays)
			}
		}
		token = page.NextContinuationToken
		if token == "" {
			break
		}
	}
	slog.Info("recordings: purge pass finished", "deleted", deleted, "failed", failed)
	return deleted, failed, nil
}

// Start runs the purge at startup and then every PurgeInterval, until ctx is
// cancelled. It never panics the process: a failed pass is logged and retried
// on the next tick.
func (p *Purger) Start(ctx context.Context) {
	run := func() {
		if _, _, err := p.RunOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Error("recordings: purge pass failed", "error", err)
		}
	}
	run()
	ticker := time.NewTicker(PurgeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// --- minio-go adapter ---

type minioAPI struct{ core *minio.Core }

func (m *minioAPI) StatObject(ctx context.Context, bucket, key string, _ StatOptions) (ObjectInfo, error) {
	info, err := m.core.StatObject(ctx, bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return ObjectInfo{}, mapError(err)
	}
	return fromMinioObject(info), nil
}

func (m *minioAPI) NewMultipartUpload(ctx context.Context, bucket, key string, opts PutOptions) (string, error) {
	return m.core.NewMultipartUpload(ctx, bucket, key, minio.PutObjectOptions{
		UserMetadata: opts.UserMetadata,
		ContentType:  opts.ContentType,
	})
}

func (m *minioAPI) PutObjectPart(ctx context.Context, bucket, key, uploadID string, partNumber int, data io.Reader, size int64, _ PartOptions) (PartInfo, error) {
	part, err := m.core.PutObjectPart(ctx, bucket, key, uploadID, partNumber, data, size, minio.PutObjectPartOptions{})
	if err != nil {
		return PartInfo{}, mapError(err)
	}
	return PartInfo{PartNumber: part.PartNumber, ETag: part.ETag, Size: part.Size}, nil
}

func (m *minioAPI) CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []CompletePart, opts PutOptions) (UploadInfo, error) {
	manifest := make([]minio.CompletePart, 0, len(parts))
	for _, p := range parts {
		manifest = append(manifest, minio.CompletePart{PartNumber: p.PartNumber, ETag: p.ETag})
	}
	info, err := m.core.CompleteMultipartUpload(ctx, bucket, key, uploadID, manifest, minio.PutObjectOptions{
		UserMetadata: opts.UserMetadata,
		ContentType:  opts.ContentType,
	})
	if err != nil {
		return UploadInfo{}, mapError(err)
	}
	return UploadInfo{Key: info.Key, Size: info.Size, ETag: info.ETag}, nil
}

func (m *minioAPI) AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error {
	return m.core.AbortMultipartUpload(ctx, bucket, key, uploadID)
}

func (m *minioAPI) RemoveObject(ctx context.Context, bucket, key string, _ RemoveOptions) error {
	return mapError(m.core.RemoveObject(ctx, bucket, key, minio.RemoveObjectOptions{}))
}

func (m *minioAPI) ListObjects(ctx context.Context, bucket, prefix, startAfter string, maxKeys int) (ListPage, error) {
	if maxKeys <= 0 {
		maxKeys = listPageSize
	}
	// One extra key is requested so a full page is known to be truncated
	// without a second round-trip (S3 caps max-keys at 1000).
	wireMaxKeys := maxKeys + 1
	if wireMaxKeys > maxS3ListKeys {
		wireMaxKeys = maxS3ListKeys
	}
	// The cursor is a KEY, not S3's opaque continuation token: callers stop
	// mid-page when a server-side filter or the purge no longer needs the
	// rest, so they must be able to resume strictly after a known key
	// (StartAfter). WithMetadata is a MinIO extension: it makes listings on
	// MinIO carry the x-amz-meta-* values in one round-trip, but Ceph RGW
	// (the production target) and AWS S3 ignore the `metadata=true` query
	// parameter and return none. The operator listing therefore hydrates
	// missing metadata with a Stat (HEAD) per object, bounded by the page
	// size; nothing here may rely on the listing carrying metadata on RGW.
	// The iterator follows the server's own continuation token internally, so
	// a page truncated by S3's own limits is completed transparently; the
	// loop below stops as soon as one key beyond the page size is observed.
	iter := m.core.ListObjectsIter(ctx, bucket, minio.ListObjectsOptions{
		Prefix:       prefix,
		Recursive:    true,
		WithMetadata: true,
		MaxKeys:      wireMaxKeys,
		StartAfter:   startAfter,
	})
	page := ListPage{}
	for obj := range iter {
		if obj.Err != nil {
			return ListPage{}, mapError(obj.Err)
		}
		page.Objects = append(page.Objects, fromMinioObject(obj))
		if len(page.Objects) > maxKeys {
			page.IsTruncated = true
			page.Objects = page.Objects[:maxKeys]
			// S3 returns keys in lexicographic order, so the last key of the
			// page is exactly the start-after of the next one.
			page.NextContinuationToken = page.Objects[len(page.Objects)-1].Key
			break
		}
	}
	return page, nil
}

func (m *minioAPI) GetObject(ctx context.Context, bucket, key string, opts GetOptions) (io.ReadCloser, ObjectInfo, http.Header, error) {
	minioOpts := minio.GetObjectOptions{}
	if rangeHeader := opts.Header("Range"); rangeHeader != "" {
		minioOpts.Set("Range", rangeHeader)
	}
	rc, info, hdr, err := m.core.GetObject(ctx, bucket, key, minioOpts)
	if err != nil {
		return nil, ObjectInfo{}, nil, mapError(err)
	}
	return rc, fromMinioObject(info), hdr, nil
}

func fromMinioObject(info minio.ObjectInfo) ObjectInfo {
	meta := map[string]string{}
	for k, v := range info.UserMetadata {
		meta[strings.ToLower(k)] = v
	}
	return ObjectInfo{
		Key:          info.Key,
		Size:         info.Size,
		LastModified: info.LastModified,
		ContentType:  info.ContentType,
		UserMetadata: meta,
	}
}

// mapError normalises minio-go's error shapes onto the package sentinels.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	resp := minio.ToErrorResponse(err)
	switch {
	case resp.Code == "NoSuchKey", resp.Code == "NoSuchObject", resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	default:
		return err
	}
}
