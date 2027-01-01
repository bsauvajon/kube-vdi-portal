package recordings

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// --- fake S3 endpoint exercising the real minioAPI adapter ---

// s3Request is one captured request of the fake S3 endpoint.
type s3Request struct {
	method string
	path   string
	query  url.Values
	header http.Header
}

// fakeS3 is a minimal S3-compatible endpoint: it answers ListObjectsV2 and
// GetObject with canned XML/bodies and records every query it received, so a
// test can assert what the adapter actually asked the server for — which is
// exactly what the fake-objectAPI seam could not show (it always returned
// UserMetadata, so a missing metadata=true went unnoticed).
type fakeS3 struct {
	mu       sync.Mutex
	requests []s3Request

	// listXML is the ListObjectsV2 body to return.
	listXML string
	// getBody is the object body returned by GetObject.
	getBody string
	// getStatus, when non-zero, replaces the 200 answer of GetObject.
	getStatus int
	// listStatus, when non-zero, replaces the 200 answer of ListObjectsV2.
	listStatus int
}

func (f *fakeS3) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, s3Request{
			method: r.Method,
			path:   r.URL.Path,
			query:  r.URL.Query(),
			header: r.Header.Clone(),
		})
		listXML := f.listXML
		getBody := f.getBody
		getStatus := f.getStatus
		listStatus := f.listStatus
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/xml")
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			if listStatus != 0 {
				w.WriteHeader(listStatus)
				_, _ = io.WriteString(w, `<?xml version="1.0"?><Error><Code>InternalError</Code><Message>boom</Message></Error>`)
				return
			}
			_, _ = io.WriteString(w, listXML)
		case r.Method == http.MethodGet:
			if getStatus != 0 {
				w.WriteHeader(getStatus)
				_, _ = io.WriteString(w, `<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`)
				return
			}
			w.Header().Set("Content-Type", "video/mp4")
			w.Header().Set("Content-Length", fmt.Sprint(len(getBody)))
			w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
			w.Header().Set("ETag", `"etag-1"`)
			if rng := r.Header.Get("Range"); rng != "" {
				w.Header().Set("Content-Range", "bytes 2-5/10")
				w.WriteHeader(http.StatusPartialContent)
			}
			_, _ = io.WriteString(w, getBody)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeS3) captured() []s3Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]s3Request(nil), f.requests...)
}

// newMinioAPIFor wires a minioAPI adapter against the fake endpoint, exactly
// as NewStore does (path-style, static credentials).
func newMinioAPIFor(t *testing.T, srv *httptest.Server) *minioAPI {
	t.Helper()
	core, err := minio.NewCore(strings.TrimPrefix(srv.URL, "http://"), &minio.Options{
		Creds:        credentials.NewStaticV4("ak", "sk", ""),
		Secure:       false,
		Region:       "us-east-1",
		BucketLookup: minio.BucketLookupPath,
	})
	if err != nil {
		t.Fatalf("minio.NewCore: %v", err)
	}
	return &minioAPI{core: core}
}

func listXMLWithMetadata() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>recordings</Name>
  <Prefix>recordings/</Prefix>
  <KeyCount>1</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>recordings/vdi-abc/s1/s1-1798065964.mp4</Key>
    <LastModified>2026-12-28T12:00:00.000Z</LastModified>
    <ETag>&quot;etag-1&quot;</ETag>
    <Size>42</Size>
    <StorageClass>STANDARD</StorageClass>
    <UserMetadata>
      <username>alice</username>
      <session>s1</session>
      <sha256>deadbeef</sha256>
      <uploaded-at>2026-12-28T12:00:00Z</uploaded-at>
      <duration-seconds>86.06</duration-seconds>
    </UserMetadata>
  </Contents>
</ListBucketResult>`
}

// The adapter MUST ask the server for object metadata (S3 `metadata=true`).
// Without it, a non-MinIO endpoint (Ceph RGW, AWS S3) returns no user
// metadata at all: the operator listing then loses username, sha256,
// uploaded-at and duration, and the from/to filters never match.
func TestMinioAPIListObjects_RequestsMetadata(t *testing.T) {
	s3 := &fakeS3{listXML: listXMLWithMetadata()}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	page, err := api.ListObjects(context.Background(), "recordings", "recordings/", "", 1000)
	if err != nil {
		t.Fatalf("ListObjects() error = %v", err)
	}

	reqs := s3.captured()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if got := reqs[0].query.Get("metadata"); got != "true" {
		t.Errorf("ListObjectsV2 query metadata = %q, want \"true\" (UserMetadata is empty otherwise on Ceph RGW)", got)
	}
	if got := reqs[0].query.Get("list-type"); got != "2" {
		t.Errorf("list-type = %q, want 2", got)
	}
	if len(page.Objects) != 1 {
		t.Fatalf("objects = %d, want 1: %+v", len(page.Objects), page.Objects)
	}
	obj := page.Objects[0]
	if obj.UserMetadata["username"] != "alice" || obj.UserMetadata["sha256"] != "deadbeef" {
		t.Errorf("user metadata = %v, want username/sha256 from the listing", obj.UserMetadata)
	}
	if obj.UserMetadata["duration-seconds"] != "86.06" {
		t.Errorf("duration-seconds = %q, want 86.06", obj.UserMetadata["duration-seconds"])
	}
	if obj.Size != 42 {
		t.Errorf("size = %d, want 42", obj.Size)
	}
	if obj.LastModified.IsZero() {
		t.Error("LastModified was not parsed")
	}
}

// The cursor is a KEY, not S3's opaque continuation token: callers stop
// mid-page (server-side filters, purge) and must resume strictly after a known
// key, so it must travel as start-after.
func TestMinioAPIListObjects_UsesStartAfterAndMaxKeys(t *testing.T) {
	s3 := &fakeS3{listXML: listXMLWithMetadata()}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	_, err := api.ListObjects(context.Background(), "recordings", "recordings/", "recordings/vdi-abc/s1/s1-1798065964.mp4", 7)
	if err != nil {
		t.Fatalf("ListObjects() error = %v", err)
	}
	reqs := s3.captured()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	q := reqs[0].query
	if got := q.Get("start-after"); got != "recordings/vdi-abc/s1/s1-1798065964.mp4" {
		t.Errorf("start-after = %q, want the cursor key", got)
	}
	if got := q.Get("prefix"); got != "recordings/" {
		t.Errorf("prefix = %q, want recordings/", got)
	}
	if got := q.Get("max-keys"); got != "8" {
		// One key beyond the page size is requested so a full page is known
		// to be truncated without a second round-trip.
		t.Errorf("max-keys = %q, want 8 (maxKeys+1)", got)
	}
	if q.Get("continuation-token") != "" {
		t.Errorf("continuation-token = %q, want empty (the cursor is a key)", q.Get("continuation-token"))
	}
}

// A truncated page must expose the LAST key as the next cursor, so a caller
// that stopped mid-page resumes strictly after what it consumed.
func TestMinioAPIListObjects_TruncatedPageExposesLastKeyAsCursor(t *testing.T) {
	truncated := `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>recordings</Name>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>opaque-token</NextContinuationToken>
  <Contents>
    <Key>recordings/vdi-abc/s1/s1-1798065964.mp4</Key>
    <LastModified>2026-12-28T12:00:00.000Z</LastModified>
    <Size>1</Size>
  </Contents>
  <Contents>
    <Key>recordings/vdi-abc/s1/s1-1798065965.mp4</Key>
    <LastModified>2026-12-28T12:00:00.000Z</LastModified>
    <Size>2</Size>
  </Contents>
</ListBucketResult>`
	s3 := &fakeS3{listXML: truncated}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	page, err := api.ListObjects(context.Background(), "recordings", "recordings/", "", 2)
	if err != nil {
		t.Fatalf("ListObjects() error = %v", err)
	}
	if !page.IsTruncated {
		t.Error("IsTruncated = false, want true")
	}
	if page.NextContinuationToken != "recordings/vdi-abc/s1/s1-1798065965.mp4" {
		t.Errorf("NextContinuationToken = %q, want the last key of the page", page.NextContinuationToken)
	}
}

// A listing that returns no metadata at all must not break the adapter: the
// objects still come back with key/size/LastModified and an EMPTY (never nil)
// metadata map.
func TestMinioAPIListObjects_WithoutMetadataStillReturnsObjects(t *testing.T) {
	noMeta := `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>recordings</Name>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>recordings/vdi-abc/s1/s1-1798065964.mp4</Key>
    <LastModified>2026-12-28T12:00:00.000Z</LastModified>
    <Size>42</Size>
  </Contents>
</ListBucketResult>`
	s3 := &fakeS3{listXML: noMeta}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	page, err := api.ListObjects(context.Background(), "recordings", "recordings/", "", 1000)
	if err != nil {
		t.Fatalf("ListObjects() error = %v", err)
	}
	if len(page.Objects) != 1 {
		t.Fatalf("objects = %d, want 1", len(page.Objects))
	}
	obj := page.Objects[0]
	if obj.Key != "recordings/vdi-abc/s1/s1-1798065964.mp4" || obj.Size != 42 {
		t.Errorf("object = %+v, want key/size from the listing", obj)
	}
	if len(obj.UserMetadata) != 0 {
		t.Errorf("UserMetadata = %v, want empty", obj.UserMetadata)
	}
}

// A S3 error must be mapped onto the package sentinels where they exist, and
// propagated otherwise.
func TestMinioAPIListObjects_MapsNotFoundAndPropagatesOtherErrors(t *testing.T) {
	s3 := &fakeS3{listStatus: http.StatusNotFound}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	if _, err := api.ListObjects(context.Background(), "recordings", "recordings/", "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListObjects() error = %v, want ErrNotFound", err)
	}

	s3.mu.Lock()
	s3.listStatus = http.StatusInternalServerError
	s3.mu.Unlock()
	_, err := api.ListObjects(context.Background(), "recordings", "recordings/", "", 10)
	if err == nil {
		t.Fatal("ListObjects() error = nil, want a propagated S3 error")
	}
	if errors.Is(err, ErrNotFound) {
		t.Errorf("a 500 was mapped to ErrNotFound: %v", err)
	}
}

// GetObject must relay the Range header to S3 and hand the response headers
// back (Content-Range drives the 206 of the operator content route).
func TestMinioAPIGetObject_RelaysRange(t *testing.T) {
	s3 := &fakeS3{getBody: "0123456789"}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	rc, info, hdr, err := api.GetObject(context.Background(), "recordings", "recordings/vdi-abc/s1/s1-1798065964.mp4", NewGetOptions("bytes=2-5"))
	if err != nil {
		t.Fatalf("GetObject() error = %v", err)
	}
	defer rc.Close()
	if info.Key == "" {
		t.Error("info.Key is empty")
	}
	if hdr.Get("Content-Range") == "" {
		t.Errorf("Content-Range was not relayed: %v", hdr)
	}
	reqs := s3.captured()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if got := reqs[0].header.Get("Range"); got != "bytes=2-5" {
		t.Errorf("Range header = %q, want bytes=2-5", got)
	}
}

func TestMinioAPIGetObject_MapsNotFound(t *testing.T) {
	s3 := &fakeS3{getStatus: http.StatusNotFound}
	srv := s3.server(t)
	api := newMinioAPIFor(t, srv)

	_, _, _, err := api.GetObject(context.Background(), "recordings", "recordings/vdi-abc/s1/s1-1798065964.mp4", NewGetOptions(""))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetObject() error = %v, want ErrNotFound", err)
	}
}

// fromMinioObject must lower-case the metadata keys and never return a nil
// map (the handler indexes it directly).
func TestFromMinioObject_LowercasesMetadataAndNeverReturnsNil(t *testing.T) {
	got := fromMinioObject(minio.ObjectInfo{
		Key:          "recordings/vdi-abc/s1/s1-1798065964.mp4",
		Size:         12,
		ContentType:  "video/mp4",
		UserMetadata: minio.StringMap{"Username": "alice", "SHA256": "abc"},
	})
	if got.UserMetadata["username"] != "alice" || got.UserMetadata["sha256"] != "abc" {
		t.Errorf("UserMetadata = %v, want lower-cased keys", got.UserMetadata)
	}
	empty := fromMinioObject(minio.ObjectInfo{Key: "k"})
	if empty.UserMetadata == nil {
		t.Error("UserMetadata is nil, want an empty map")
	}
}

func TestMapError_MapsTheSentinels(t *testing.T) {
	if mapError(nil) != nil {
		t.Error("mapError(nil) must be nil")
	}
	for _, code := range []string{"NoSuchKey", "NoSuchObject"} {
		if !errors.Is(mapError(minio.ErrorResponse{Code: code}), ErrNotFound) {
			t.Errorf("mapError(%s) did not map to ErrNotFound", code)
		}
	}
	if !errors.Is(mapError(minio.ErrorResponse{StatusCode: http.StatusNotFound}), ErrNotFound) {
		t.Error("mapError(404) did not map to ErrNotFound")
	}
	other := minio.ErrorResponse{Code: "InternalError", StatusCode: http.StatusInternalServerError}
	if err := mapError(other); errors.Is(err, ErrNotFound) || err == nil {
		t.Errorf("mapError(500) = %v, want the original error", err)
	}
}

// The XML the fake serves must really be the shape minio-go decodes; this
// guards the fixtures above from silently drifting.
func TestListXMLFixtureIsDecodableByEncodingXML(t *testing.T) {
	var parsed struct {
		XMLName  xml.Name `xml:"ListBucketResult"`
		Contents []struct {
			Key          string `xml:"Key"`
			UserMetadata struct {
				Username string `xml:"username"`
			} `xml:"UserMetadata"`
		} `xml:"Contents"`
	}
	if err := xml.Unmarshal([]byte(listXMLWithMetadata()), &parsed); err != nil {
		t.Fatalf("fixture is not valid XML: %v", err)
	}
	if len(parsed.Contents) != 1 || parsed.Contents[0].UserMetadata.Username != "alice" {
		t.Fatalf("fixture = %+v, want one object with username alice", parsed.Contents)
	}
}
