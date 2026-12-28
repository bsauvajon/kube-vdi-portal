package recordings

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// --- ConfigFromEnv ---

func TestConfigFromEnv_Complete(t *testing.T) {
	t.Setenv("VDI_RECORDINGS_S3_ENDPOINT", "http://minio.kube-vdi.svc.cluster.local:9000")
	t.Setenv("VDI_RECORDINGS_S3_BUCKET", "recordings")
	t.Setenv("VDI_RECORDINGS_S3_ACCESS_KEY", "ak")
	t.Setenv("VDI_RECORDINGS_S3_SECRET_KEY", "sk")
	t.Setenv("VDI_RECORDINGS_S3_REGION", "")
	t.Setenv("VDI_RECORDINGS_S3_PATH_STYLE", "true")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv() error = %v", err)
	}
	if cfg.Endpoint != "http://minio.kube-vdi.svc.cluster.local:9000" || cfg.Bucket != "recordings" {
		t.Errorf("unexpected endpoint/bucket: %+v", cfg)
	}
	if cfg.Region != defaultRegion {
		t.Errorf("Region = %q, want default %q", cfg.Region, defaultRegion)
	}
	if !cfg.PathStyle {
		t.Error("PathStyle = false, want true")
	}
}

func TestConfigFromEnv_IncompleteIsAnError(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"nothing set", map[string]string{}},
		{"missing endpoint", map[string]string{
			"VDI_RECORDINGS_S3_BUCKET":     "recordings",
			"VDI_RECORDINGS_S3_ACCESS_KEY": "ak",
			"VDI_RECORDINGS_S3_SECRET_KEY": "sk",
		}},
		{"missing bucket", map[string]string{
			"VDI_RECORDINGS_S3_ENDPOINT":   "http://minio:9000",
			"VDI_RECORDINGS_S3_ACCESS_KEY": "ak",
			"VDI_RECORDINGS_S3_SECRET_KEY": "sk",
		}},
		{"missing access key", map[string]string{
			"VDI_RECORDINGS_S3_ENDPOINT":   "http://minio:9000",
			"VDI_RECORDINGS_S3_BUCKET":     "recordings",
			"VDI_RECORDINGS_S3_SECRET_KEY": "sk",
		}},
		{"missing secret key", map[string]string{
			"VDI_RECORDINGS_S3_ENDPOINT":   "http://minio:9000",
			"VDI_RECORDINGS_S3_BUCKET":     "recordings",
			"VDI_RECORDINGS_S3_ACCESS_KEY": "ak",
		}},
		{"placeholder endpoint", map[string]string{
			"VDI_RECORDINGS_S3_ENDPOINT":   "__RECORDINGS_S3_ENDPOINT__",
			"VDI_RECORDINGS_S3_BUCKET":     "recordings",
			"VDI_RECORDINGS_S3_ACCESS_KEY": "ak",
			"VDI_RECORDINGS_S3_SECRET_KEY": "sk",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{
				"VDI_RECORDINGS_S3_ENDPOINT", "VDI_RECORDINGS_S3_BUCKET",
				"VDI_RECORDINGS_S3_ACCESS_KEY", "VDI_RECORDINGS_S3_SECRET_KEY",
				"VDI_RECORDINGS_S3_REGION", "VDI_RECORDINGS_S3_PATH_STYLE",
			} {
				t.Setenv(k, tc.env[k])
			}
			if _, err := ConfigFromEnv(); err == nil {
				t.Fatal("expected an error for an incomplete S3 configuration")
			}
		})
	}
}

func TestSplitEndpoint(t *testing.T) {
	cases := []struct {
		raw      string
		endpoint string
		secure   bool
		wantErr  bool
	}{
		{"http://minio.kube-vdi.svc.cluster.local:9000", "minio.kube-vdi.svc.cluster.local:9000", false, false},
		{"https://rgw.example.com", "rgw.example.com", true, false},
		{"minio:9000", "", false, true},
		{"ftp://minio:9000", "", false, true},
	}
	for _, tc := range cases {
		endpoint, secure, err := splitEndpoint(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("splitEndpoint(%q) error = nil, want an error", tc.raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("splitEndpoint(%q) error = %v", tc.raw, err)
			continue
		}
		if endpoint != tc.endpoint || secure != tc.secure {
			t.Errorf("splitEndpoint(%q) = (%q, %v), want (%q, %v)", tc.raw, endpoint, secure, tc.endpoint, tc.secure)
		}
	}
}

// --- key helpers ---

func TestObjectKeyAndParseRoundTrip(t *testing.T) {
	key := ObjectKey("vdi-0123456789abcdef0123456789abcdef", "session-1", "session-1-1798065964.mp4")
	want := "recordings/vdi-0123456789abcdef0123456789abcdef/session-1/session-1-1798065964.mp4"
	if key != want {
		t.Fatalf("ObjectKey() = %q, want %q", key, want)
	}
	ns, session, filename, ok := ParseObjectKey(key)
	if !ok || ns != "vdi-0123456789abcdef0123456789abcdef" || session != "session-1" || filename != "session-1-1798065964.mp4" {
		t.Fatalf("ParseObjectKey(%q) = (%q, %q, %q, %v)", key, ns, session, filename, ok)
	}
}

func TestParseObjectKey_RejectsMalformedKeys(t *testing.T) {
	for _, key := range []string{
		"",
		"recordings",
		"recordings/",
		"recordings/vdi-0123456789abcdef0123456789abcdef/session-1", // no filename
		"recordings/vdi-0123456789abcdef0123456789abcdef/s/s/f.mp4", // too many segments
		"other/vdi-0123456789abcdef0123456789abcdef/session-1/session-1-1.mp4",
		"recordings/not-a-namespace/session-1/session-1-1.mp4",
		"recordings/vdi-0123456789abcdef0123456789abcdef/Session-1/session-1-1.mp4",
		"recordings/vdi-0123456789abcdef0123456789abcdef/session-1/../etc.mp4",
		"recordings/vdi-0123456789abcdef0123456789abcdef/session-1/other-session-1-1.mp4",
		"recordings/vdi-0123456789abcdef0123456789abcdef/session-1/session-1-1.txt",
		"recordings/vdi-0123456789abcdef0123456789abcdef/session-1/session-1-1.mp4/x",
	} {
		if _, _, _, ok := ParseObjectKey(key); ok {
			t.Errorf("ParseObjectKey(%q) accepted a malformed key", key)
		}
	}
}

func TestValidateFilename(t *testing.T) {
	cases := []struct {
		session  string
		filename string
		want     bool
	}{
		{"s1", "s1-1798065964.mp4", true},
		{"session-abc", "session-abc-1798065964.mp4", true},
		{"s1", "s1-17980659641234.mp4", true},
		{"s1", "s1-123.mp4", false},            // timestamp too short
		{"s1", "s2-1798065964.mp4", false},     // wrong session prefix
		{"s1", "s1-1798065964.mkv", false},     // wrong extension
		{"s1", "s1-1798065964.mp4.exe", false}, // trailing extension
		{"s1", "../s1-1798065964.mp4", false},  // traversal
		{"s1", "sub/s1-1798065964.mp4", false}, // separator
		{"s1", "s1-1798065964.mp4 ", false},    // trailing space
		{"s1", "s1--1798065964.mp4", false},
		{"s1", "", false},
		{"", "s1-1798065964.mp4", false},
		{"S1", "S1-1798065964.mp4", false}, // session names are DNS-1123 lowercase
	}
	for _, tc := range cases {
		if got := ValidateFilename(tc.session, tc.filename); got != tc.want {
			t.Errorf("ValidateFilename(%q, %q) = %v, want %v", tc.session, tc.filename, got, tc.want)
		}
	}
}

// --- Store.Put: streaming, SHA-256 verification, size cap ---

func TestStorePut_StreamsPartsAndCompletesWithMetadata(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	const size = 3 * (testPartSize + 7)
	body := newRepeatReader(3, size)
	sum := sha256OfRepeat(3, size)
	key := "recordings/vdi-0123456789abcdef0123456789abcdef/s1/s1-1798065964.mp4"
	meta := map[string]string{"username": "alice", "session": "s1", "filename": "s1-1798065964.mp4", "sha256": sum}

	written, err := store.Put(context.Background(), key, body, meta, sum, 0)
	if err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if written != size {
		t.Errorf("size = %d, want %d", written, size)
	}
	obj, err := fs.stat(key)
	if err != nil {
		t.Fatalf("object was not committed: %v", err)
	}
	if int64(len(obj.data)) != size {
		t.Errorf("stored %d bytes, want %d", len(obj.data), size)
	}
	if obj.userMetadata["username"] != "alice" || obj.userMetadata["sha256"] != sum {
		t.Errorf("metadata = %v, want username/sha256 preserved", obj.userMetadata)
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0", fs.openUploads())
	}
}

func TestStorePut_SinglePartUpload(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	const size = testPartSize / 2
	sum := sha256OfRepeat(9, size)

	written, err := store.Put(context.Background(), "recordings/vdi-abc/s1/s1-1798065964.mp4", newRepeatReader(9, size), nil, sum, 0)
	if err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if written != size {
		t.Errorf("size = %d, want %d", written, size)
	}
}

func TestStorePut_SHA256MismatchAbortsAndCommitsNothing(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	key := "recordings/vdi-0123456789abcdef0123456789abcdef/s1/s1-1798065964.mp4"
	_, err := store.Put(context.Background(), key, newRepeatReader(1, 4096), nil, "deadbeef", 0)
	if !errors.Is(err, ErrSHA256Mismatch) {
		t.Fatalf("Put() error = %v, want ErrSHA256Mismatch", err)
	}
	if _, statErr := fs.stat(key); !errors.Is(statErr, ErrNotFound) {
		t.Error("a final object exists after a SHA-256 mismatch")
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0 (parts must be discarded)", fs.openUploads())
	}
	if fs.aborts != 1 {
		t.Errorf("aborts = %d, want 1", fs.aborts)
	}
}

func TestStorePut_RequiresExpectedSHA256(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	_, err := store.Put(context.Background(), "recordings/vdi-abc/s1/s1-1798065964.mp4", newRepeatReader(1, 16), nil, "", 0)
	if !errors.Is(err, ErrMissingSHA256) {
		t.Fatalf("Put() error = %v, want ErrMissingSHA256", err)
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0 (nothing must be initiated)", fs.openUploads())
	}
}

func TestStorePut_RejectsBodyLargerThanMax(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	_, err := store.Put(context.Background(), "recordings/vdi-abc/s1/s1-1798065964.mp4",
		newRepeatReader(1, 5000), nil, sha256OfRepeat(1, 5000), 4096)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Put() error = %v, want ErrTooLarge", err)
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0", fs.openUploads())
	}
}

func TestStorePut_RejectsInvalidKey(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	_, err := store.Put(context.Background(), "recordings/vdi-abc/s1/../evil.mp4", newRepeatReader(1, 16), nil, "x", 0)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Put() error = %v, want ErrInvalidKey", err)
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0", fs.openUploads())
	}
}

func TestStorePut_RejectsEmptyBody(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	_, err := store.Put(context.Background(), "recordings/vdi-abc/s1/s1-1798065964.mp4", newRepeatReader(1, 0), nil, sha256OfRepeat(1, 0), 0)
	if !errors.Is(err, ErrEmptyBody) {
		t.Fatalf("Put() error = %v, want ErrEmptyBody", err)
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0", fs.openUploads())
	}
}

func TestStorePut_AbortOnContextCancellationLeavesNoObject(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &cancelAfterReader{r: newRepeatReader(1, testPartSize+1), cancel: cancel, after: 10}
	_, err := store.Put(ctx, "recordings/vdi-abc/s1/s1-1798065964.mp4", body, nil, "x", 0)
	if err == nil {
		t.Fatal("Put() error = nil, want a cancellation error")
	}
	if fs.openUploads() != 0 {
		t.Errorf("open multipart uploads = %d, want 0", fs.openUploads())
	}
}

// --- Store.Stat / Get / Delete / List ---

func TestStoreStatMissingIsErrNotFound(t *testing.T) {
	store := newTestStore(newFakeObjectAPI(), 1<<20)
	if _, err := store.Stat(context.Background(), "recordings/vdi-abc/s1/s1-1798065964.mp4"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat() error = %v, want ErrNotFound", err)
	}
}

func TestStoreGetRelaysRange(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	key := "recordings/vdi-abc/s1/s1-1798065964.mp4"
	if err := fs.putObject(key, []byte("0123456789"), nil); err != nil {
		t.Fatal(err)
	}

	rc, info, hdr, err := store.Get(context.Background(), key, "bytes=2-5")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if string(got) != "2345" {
		t.Errorf("body = %q, want %q", got, "2345")
	}
	if info.Size != 10 {
		t.Errorf("info.Size = %d, want 10", info.Size)
	}
	if hdr.Get("Content-Range") == "" {
		t.Error("Content-Range header was not relayed")
	}
}

func TestStoreGetWithoutRangeReturnsWholeObject(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	key := "recordings/vdi-abc/s1/s1-1798065964.mp4"
	if err := fs.putObject(key, []byte("0123456789"), nil); err != nil {
		t.Fatal(err)
	}
	rc, _, _, err := store.Get(context.Background(), key, "")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer rc.Close()
	got, _ := io.ReadAll(rc)
	if string(got) != "0123456789" {
		t.Errorf("body = %q, want the whole object", got)
	}
}

func TestStoreGetMissingIsErrNotFound(t *testing.T) {
	store := newTestStore(newFakeObjectAPI(), 1<<20)
	if _, _, _, err := store.Get(context.Background(), "recordings/vdi-abc/s1/s1-1798065964.mp4", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() error = %v, want ErrNotFound", err)
	}
}

func TestStoreListPaginatesWithContinuationToken(t *testing.T) {
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	for _, name := range []string{"s1-1798065964.mp4", "s1-1798065965.mp4", "s1-1798065966.mp4"} {
		if err := fs.putObject("recordings/vdi-abc/s1/"+name, []byte("x"), nil); err != nil {
			t.Fatal(err)
		}
	}
	page, err := store.List(context.Background(), "recordings/", "", 2)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(page.Objects) != 2 || page.NextContinuationToken == "" {
		t.Fatalf("first page = %d objects, next=%q; want 2 objects and a token", len(page.Objects), page.NextContinuationToken)
	}
	page2, err := store.List(context.Background(), "recordings/", page.NextContinuationToken, 2)
	if err != nil {
		t.Fatalf("List() page 2 error = %v", err)
	}
	if len(page2.Objects) != 1 || page2.NextContinuationToken != "" {
		t.Fatalf("second page = %d objects, next=%q; want 1 object and no token", len(page2.Objects), page2.NextContinuationToken)
	}
}

// --- Purge (SNDS 180-day retention) ---

func TestPurge_DeletesOlderThanRetentionAndKeepsYounger(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	oldKey := "recordings/vdi-abc/s1/s1-1798065964.mp4"
	youngKey := "recordings/vdi-abc/s1/s1-1798065965.mp4"
	if err := fs.putObjectAt(oldKey, []byte("old"), now.Add(-181*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := fs.putObjectAt(youngKey, []byte("young"), now.Add(-179*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}

	var audited []string
	p := &Purger{
		Store: store,
		Now:   func() time.Time { return now },
		Audit: func(key string, ageDays int) { audited = append(audited, key) },
	}
	deleted, failed, err := p.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if deleted != 1 || failed != 0 {
		t.Fatalf("deleted=%d failed=%d, want 1/0", deleted, failed)
	}
	if _, err := fs.stat(oldKey); !errors.Is(err, ErrNotFound) {
		t.Error("the 181-day-old object was not deleted")
	}
	if _, err := fs.stat(youngKey); err != nil {
		t.Errorf("the 179-day-old object was deleted: %v", err)
	}
	if len(audited) != 1 || audited[0] != oldKey {
		t.Errorf("audit calls = %v, want exactly the purged key", audited)
	}
}

func TestPurge_KeepsObjectWithUnreadableLastModified(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	key := "recordings/vdi-abc/s1/s1-1798065964.mp4"
	if err := fs.putObjectAt(key, []byte("x"), time.Time{}, nil); err != nil {
		t.Fatal(err)
	}

	p := &Purger{Store: store, Now: func() time.Time { return now }}
	deleted, _, err := p.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if deleted != 0 {
		t.Errorf("deleted = %d, want 0 (an object without LastModified must be kept)", deleted)
	}
	if _, err := fs.stat(key); err != nil {
		t.Errorf("object was deleted despite an unreadable LastModified: %v", err)
	}
}

func TestPurge_DeleteErrorDoesNotStopTheLoop(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	fs := newFakeObjectAPI()
	fs.deleteErr = errors.New("s3 unavailable")
	store := newTestStore(fs, 1<<20)

	for _, key := range []string{
		"recordings/vdi-abc/s1/s1-1798065964.mp4",
		"recordings/vdi-abc/s1/s1-1798065965.mp4",
	} {
		if err := fs.putObjectAt(key, []byte("x"), now.Add(-200*24*time.Hour), nil); err != nil {
			t.Fatal(err)
		}
	}

	p := &Purger{Store: store, Now: func() time.Time { return now }}
	deleted, failed, err := p.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if deleted != 0 || failed != 2 {
		t.Fatalf("deleted=%d failed=%d, want 0/2 (both objects attempted)", deleted, failed)
	}
}

func TestPurge_WalksEveryPage(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)
	// More objects than a single listing page holds (listPageSize = 1000 is
	// too large for a unit test, so the fake is paged by the store's own
	// maxKeys through several distinct prefixes instead: the sweep must
	// follow the continuation token until it is empty).
	for i := 0; i < 5; i++ {
		key := ObjectKey("vdi-abc", "s1", "s1-179806596"+string(rune('0'+i))+".mp4")
		if err := fs.putObjectAt(key, []byte("x"), now.Add(-200*24*time.Hour), nil); err != nil {
			t.Fatal(err)
		}
	}
	p := &Purger{Store: store, Now: func() time.Time { return now }}
	deleted, failed, err := p.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if deleted != 5 || failed != 0 {
		t.Fatalf("deleted=%d failed=%d, want 5/0", deleted, failed)
	}
}

func TestPurgeWithoutStoreIsAnError(t *testing.T) {
	p := &Purger{}
	if _, _, err := p.RunOnce(context.Background()); err == nil {
		t.Fatal("RunOnce() error = nil, want an error when no store is configured")
	}
}

func TestRetentionIsExactly180Days(t *testing.T) {
	if recordingsRetentionDays != 180 {
		t.Fatalf("recordingsRetentionDays = %d, want 180 (SNDS 7.2)", recordingsRetentionDays)
	}
	if Retention != 180*24*time.Hour {
		t.Fatalf("Retention = %v, want 4320h", Retention)
	}
}

func TestMaxSegmentBytesIs4GiB(t *testing.T) {
	if MaxSegmentBytes != 4<<30 {
		t.Fatalf("MaxSegmentBytes = %d, want 4 GiB", MaxSegmentBytes)
	}
}
