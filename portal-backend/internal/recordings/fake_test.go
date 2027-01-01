package recordings

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// testPartSize keeps the multipart tests fast: it is deliberately far below
// S3's 5 MiB floor, which is why Store carries partSize/partFloor as fields
// instead of constants (production always uses partSize = 16 MiB).
const testPartSize int64 = 1024

// --- test doubles for the objectAPI seam ---

type fakeObject struct {
	data         []byte
	lastModified time.Time
	userMetadata map[string]string
}

type fakeUpload struct {
	byNum map[int][]byte
	meta  map[string]string
}

// fakeObjectAPI is an in-memory stand-in for minio.Core. It keeps the same
// semantics the real client gives us for the calls Store/Purger make: object
// identity by key, continuation tokens on List, multipart uploads that only
// become visible on CompleteMultipartUpload, and an Abort that discards every
// uploaded part.
type fakeObjectAPI struct {
	mu      sync.Mutex
	objects map[string]fakeObject
	uploads map[string]*fakeUpload
	order   []string
	aborts  int

	// deleteErr, when set, makes every RemoveObject fail (S3 outage).
	deleteErr error
	// onList, when set, is called with the cursor of every ListObjects call,
	// so a test can assert how many pages the purge really walked.
	onList func(startAfter string)
}

func newFakeObjectAPI() *fakeObjectAPI {
	return &fakeObjectAPI{
		objects: map[string]fakeObject{},
		uploads: map[string]*fakeUpload{},
	}
}

func (f *fakeObjectAPI) stat(key string) (fakeObject, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj, ok := f.objects[key]
	if !ok {
		return fakeObject{}, ErrNotFound
	}
	return obj, nil
}

func (f *fakeObjectAPI) openUploads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads)
}

func (f *fakeObjectAPI) putObject(key string, data []byte, userMetadata map[string]string) error {
	return f.putObjectAt(key, data, time.Now().UTC(), userMetadata)
}

func (f *fakeObjectAPI) putObjectAt(key string, data []byte, lastModified time.Time, userMetadata map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = fakeObject{
		data:         append([]byte(nil), data...),
		lastModified: lastModified,
		userMetadata: userMetadata,
	}
	f.order = append(f.order, key)
	sort.Strings(f.order)
	return nil
}

func (f *fakeObjectAPI) StatObject(_ context.Context, _ string, key string, _ StatOptions) (ObjectInfo, error) {
	obj, err := f.stat(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	return ObjectInfo{
		Key:          key,
		Size:         int64(len(obj.data)),
		LastModified: obj.lastModified,
		UserMetadata: obj.userMetadata,
	}, nil
}

func (f *fakeObjectAPI) NewMultipartUpload(_ context.Context, _ string, key string, opts PutOptions) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	uploadID := fmt.Sprintf("upload-%s-%d", key, len(f.uploads))
	f.uploads[uploadID] = &fakeUpload{byNum: map[int][]byte{}, meta: opts.UserMetadata}
	return uploadID, nil
}

func (f *fakeObjectAPI) PutObjectPart(_ context.Context, _ string, key, uploadID string, partNumber int, data io.Reader, size int64, _ PartOptions) (PartInfo, error) {
	buf, err := io.ReadAll(io.LimitReader(data, size))
	if err != nil {
		return PartInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	upload, ok := f.uploads[uploadID]
	if !ok {
		return PartInfo{}, fmt.Errorf("unknown upload %s for %s", uploadID, key)
	}
	upload.byNum[partNumber] = buf
	return PartInfo{PartNumber: partNumber, ETag: fmt.Sprintf("etag-%d", partNumber), Size: int64(len(buf))}, nil
}

func (f *fakeObjectAPI) CompleteMultipartUpload(_ context.Context, _ string, key, uploadID string, parts []CompletePart, _ PutOptions) (UploadInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	upload, ok := f.uploads[uploadID]
	if !ok {
		return UploadInfo{}, fmt.Errorf("unknown upload %s", uploadID)
	}
	var data []byte
	for _, p := range parts {
		data = append(data, upload.byNum[p.PartNumber]...)
	}
	delete(f.uploads, uploadID)
	f.objects[key] = fakeObject{data: data, lastModified: time.Now().UTC(), userMetadata: upload.meta}
	f.order = append(f.order, key)
	sort.Strings(f.order)
	return UploadInfo{Key: key, Size: int64(len(data))}, nil
}

func (f *fakeObjectAPI) AbortMultipartUpload(_ context.Context, _ string, _, uploadID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.uploads, uploadID)
	f.aborts++
	return nil
}

func (f *fakeObjectAPI) RemoveObject(_ context.Context, _ string, key string, _ RemoveOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if _, ok := f.objects[key]; !ok {
		return ErrNotFound
	}
	delete(f.objects, key)
	return nil
}

// ListObjects pages with S3's start-after semantics: the cursor is the last
// key of the previous page and the next page starts strictly after it.
func (f *fakeObjectAPI) ListObjects(_ context.Context, _ string, prefix, startAfter string, maxKeys int) (ListPage, error) {
	f.mu.Lock()
	if f.onList != nil {
		f.onList(startAfter)
	}
	defer f.mu.Unlock()
	var keys []string
	for _, key := range f.order {
		if _, ok := f.objects[key]; ok && strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	start := 0
	if startAfter != "" {
		start = sort.Search(len(keys), func(i int) bool { return keys[i] > startAfter })
	}
	end := start + maxKeys
	next := ""
	if end < len(keys) {
		next = keys[end-1]
	} else {
		end = len(keys)
	}
	page := ListPage{}
	for _, key := range keys[start:end] {
		obj := f.objects[key]
		page.Objects = append(page.Objects, ObjectInfo{
			Key:          key,
			Size:         int64(len(obj.data)),
			LastModified: obj.lastModified,
			UserMetadata: obj.userMetadata,
		})
	}
	page.NextContinuationToken = next
	page.IsTruncated = next != ""
	return page, nil
}

func (f *fakeObjectAPI) GetObject(_ context.Context, _ string, key string, opts GetOptions) (io.ReadCloser, ObjectInfo, http.Header, error) {
	obj, err := f.stat(key)
	if err != nil {
		return nil, ObjectInfo{}, nil, err
	}
	hdr := http.Header{}
	data := obj.data
	if rangeHeader := opts.Header("Range"); rangeHeader != "" {
		start, end, ok := parseByteRange(rangeHeader, int64(len(data)))
		if !ok {
			return nil, ObjectInfo{}, nil, fmt.Errorf("unsupported range %q", rangeHeader)
		}
		data = data[start : end+1]
		hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(obj.data)))
	}
	hdr.Set("Content-Length", strconv.Itoa(len(data)))
	hdr.Set("Content-Type", "video/mp4")
	return io.NopCloser(strings.NewReader(string(data))), ObjectInfo{
		Key:          key,
		Size:         int64(len(obj.data)),
		LastModified: obj.lastModified,
		UserMetadata: obj.userMetadata,
	}, hdr, nil
}

func parseByteRange(header string, size int64) (start, end int64, ok bool) {
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return 0, 0, false
	}
	first, last, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false
	}
	start, startErr := strconv.ParseInt(first, 10, 64)
	if startErr != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	if last == "" {
		return start, size - 1, true
	}
	end, err := strconv.ParseInt(last, 10, 64)
	if err != nil || end < start {
		return 0, 0, false
	}
	if end > size-1 {
		end = size - 1
	}
	return start, end, true
}

// --- helpers ---

type repeatReader struct {
	b        byte
	total    int64
	consumed int64
}

func newRepeatReader(b byte, total int64) *repeatReader {
	return &repeatReader{b: b, total: total}
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.consumed >= r.total {
		return 0, io.EOF
	}
	n := int64(len(p))
	if remaining := r.total - r.consumed; n > remaining {
		n = remaining
	}
	for i := int64(0); i < n; i++ {
		p[i] = r.b
	}
	r.consumed += n
	return int(n), nil
}

func sha256OfRepeat(b byte, total int64) string {
	h := sha256.New()
	_, _ = io.Copy(h, newRepeatReader(b, total))
	return hex.EncodeToString(h.Sum(nil))
}

// cancelAfterReader cancels the context after `after` bytes, simulating a
// client that hangs up mid-upload.
type cancelAfterReader struct {
	r      io.Reader
	cancel context.CancelFunc
	after  int64
	read   int64
}

func (c *cancelAfterReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	if c.read >= c.after {
		c.cancel()
	}
	return n, err
}

func newTestStore(api objectAPI, maxBytes int64) *Store {
	return &Store{api: api, bucket: "recordings", partSize: testPartSize, partFloor: 1, maxBytes: maxBytes}
}
