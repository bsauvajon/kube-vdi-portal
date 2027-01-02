package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"kube-vdi/backend/internal/recordings"
)

// fakeRecordingObject is one object held by fakeRecordingsStore.
type fakeRecordingObject struct {
	data         []byte
	lastModified time.Time
	userMetadata map[string]string
}

// fakeRecordingsStore is the in-memory stand-in for *recordings.Store used by
// the handler tests. It reproduces the contract the handlers rely on (stream
// + SHA-256 verification, abort leaving no object, idempotence via Stat,
// continuation tokens) so the HTTP orchestration is exercised end-to-end
// without an S3 endpoint. The multipart/abort behaviour itself is covered by
// the recordings package's own tests against the real Store.
type fakeRecordingsStore struct {
	mu      sync.Mutex
	objects map[string]fakeRecordingObject

	// putErr, when set, is returned by Put instead of storing anything.
	putErr error
	// puts records every Put call (key, announced sha256, size).
	puts []fakePutCall
	// gets records every Get call (key, range header).
	gets []fakeGetCall
	// deletes records every deleted key.
	deletes []string
	// stripListMetadata reproduces Ceph RGW / AWS S3, which ignore MinIO's
	// `metadata=true` listing extension: List returns no UserMetadata even
	// though Stat on the same object does.
	stripListMetadata bool
}

type fakePutCall struct {
	key      string
	sha256   string
	metadata map[string]string
	limit    int64
}

type fakeGetCall struct {
	key    string
	range_ string
}

func newFakeRecordingsStore() *fakeRecordingsStore {
	return &fakeRecordingsStore{objects: map[string]fakeRecordingObject{}}
}

func (f *fakeRecordingsStore) seed(key string, data []byte, userMetadata map[string]string, lastModified time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = fakeRecordingObject{
		data:         append([]byte(nil), data...),
		lastModified: lastModified,
		userMetadata: userMetadata,
	}
}

func (f *fakeRecordingsStore) object(key string) (fakeRecordingObject, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj, ok := f.objects[key]
	return obj, ok
}

func (f *fakeRecordingsStore) putCalls() []fakePutCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakePutCall(nil), f.puts...)
}

func (f *fakeRecordingsStore) Put(ctx context.Context, key string, body io.Reader, userMetadata map[string]string, expectedSHA256 string, limit int64) (int64, error) {
	f.mu.Lock()
	f.puts = append(f.puts, fakePutCall{key: key, sha256: expectedSHA256, metadata: userMetadata, limit: limit})
	putErr := f.putErr
	f.mu.Unlock()
	if putErr != nil {
		return 0, putErr
	}
	if expectedSHA256 == "" {
		return 0, recordings.ErrMissingSHA256
	}
	if _, _, _, ok := recordings.ParseObjectKey(key); !ok {
		return 0, recordings.ErrInvalidKey
	}
	if limit <= 0 {
		limit = recordings.MaxSegmentBytes
	}

	hasher := sha256.New()
	counter := &limitedCounter{limit: limit}
	if _, err := io.Copy(io.MultiWriter(hasher, counter), body); err != nil {
		return 0, err
	}
	if counter.exceeded {
		return 0, recordings.ErrTooLarge
	}
	if counter.n == 0 {
		return 0, recordings.ErrEmptyBody
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); !strings.EqualFold(got, expectedSHA256) {
		return 0, recordings.ErrSHA256Mismatch
	}

	data := make([]byte, counter.n)
	// The stream was consumed by the hash pass; re-read is not possible, so
	// the fake stores the digest-verified placeholder content instead. Only
	// the size and metadata are asserted by the handler tests.
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = fakeRecordingObject{
		data:         data,
		lastModified: time.Now().UTC(),
		userMetadata: userMetadata,
	}
	return counter.n, nil
}

type limitedCounter struct {
	n        int64
	limit    int64
	exceeded bool
}

func (c *limitedCounter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	if c.n > c.limit {
		c.exceeded = true
		return len(p), nil
	}
	return len(p), nil
}

func (f *fakeRecordingsStore) Stat(_ context.Context, key string) (recordings.ObjectInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj, ok := f.objects[key]
	if !ok {
		return recordings.ObjectInfo{}, recordings.ErrNotFound
	}
	return recordings.ObjectInfo{
		Key:          key,
		Size:         int64(len(obj.data)),
		LastModified: obj.lastModified,
		UserMetadata: obj.userMetadata,
	}, nil
}

func (f *fakeRecordingsStore) Get(_ context.Context, key, rangeHeader string) (io.ReadCloser, recordings.ObjectInfo, http.Header, error) {
	f.mu.Lock()
	f.gets = append(f.gets, fakeGetCall{key: key, range_: rangeHeader})
	obj, ok := f.objects[key]
	f.mu.Unlock()
	if !ok {
		return nil, recordings.ObjectInfo{}, nil, recordings.ErrNotFound
	}
	hdr := http.Header{}
	data := obj.data
	if rangeHeader != "" {
		start, end, ok := parseFakeRange(rangeHeader, int64(len(data)))
		if !ok {
			return nil, recordings.ObjectInfo{}, nil, fmt.Errorf("unsupported range %q", rangeHeader)
		}
		data = data[start : end+1]
		hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(obj.data)))
		hdr.Set("Content-Length", fmt.Sprint(len(data)))
	}
	return io.NopCloser(strings.NewReader(string(data))), recordings.ObjectInfo{
		Key:          key,
		Size:         int64(len(obj.data)),
		LastModified: obj.lastModified,
		UserMetadata: obj.userMetadata,
	}, hdr, nil
}

func parseFakeRange(header string, size int64) (start, end int64, ok bool) {
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return 0, 0, false
	}
	first, last, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false
	}
	var err error
	start, err = parseInt64(first)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	if last == "" {
		return start, size - 1, true
	}
	end, err = parseInt64(last)
	if err != nil || end < start {
		return 0, 0, false
	}
	if end > size-1 {
		end = size - 1
	}
	return start, end, true
}

func parseInt64(s string) (int64, error) {
	var v int64
	if _, err := fmt.Sscanf(s, "%d", &v); err != nil {
		return 0, err
	}
	return v, nil
}

func (f *fakeRecordingsStore) Delete(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, key)
	f.deletes = append(f.deletes, key)
	return nil
}

// ListObjects pages with S3's start-after semantics: the cursor is the last
// key of the previous page and the next page starts strictly after it.
func (f *fakeRecordingsStore) List(_ context.Context, prefix, startAfter string, maxKeys int) (recordings.ListPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []string
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	start := 0
	for start < len(keys) && startAfter != "" && keys[start] <= startAfter {
		start++
	}
	end := start + maxKeys
	next := ""
	if end < len(keys) {
		next = keys[end-1]
	} else {
		end = len(keys)
	}
	page := recordings.ListPage{}
	for _, key := range keys[start:end] {
		obj := f.objects[key]
		meta := obj.userMetadata
		if f.stripListMetadata {
			meta = nil
		}
		page.Objects = append(page.Objects, recordings.ObjectInfo{
			Key:          key,
			Size:         int64(len(obj.data)),
			LastModified: obj.lastModified,
			UserMetadata: meta,
		})
	}
	page.NextContinuationToken = next
	page.IsTruncated = next != ""
	return page, nil
}
