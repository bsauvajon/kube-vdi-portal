package api

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kube-vdi/backend/internal/recordings"
)

// captureSlog redirects the default slog logger to a thread-safe buffer for
// the duration of the test.
func captureSlog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

// setRecordingsEnv sets (or clears, with "") every recordings storage variable
// read by recordings.ConfigFromEnv.
func setRecordingsEnv(t *testing.T, endpoint, bucket, accessKey, secretKey string) {
	t.Helper()
	t.Setenv("VDI_RECORDINGS_S3_ENDPOINT", endpoint)
	t.Setenv("VDI_RECORDINGS_S3_BUCKET", bucket)
	t.Setenv("VDI_RECORDINGS_S3_ACCESS_KEY", accessKey)
	t.Setenv("VDI_RECORDINGS_S3_SECRET_KEY", secretKey)
	t.Setenv("VDI_RECORDINGS_S3_REGION", "")
	t.Setenv("VDI_RECORDINGS_S3_PATH_STYLE", "true")
}

// InitRecordingsStore must build the process-wide store from the environment
// and start the retention purge (spec §5/§6): the first purge pass runs at
// startup, which is observable as a ListObjectsV2 call on the S3 endpoint.
func TestInitRecordingsStore_ConfiguresStoreAndStartsThePurge(t *testing.T) {
	old := RecordingsStore
	t.Cleanup(func() { RecordingsStore = old })

	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		if r.URL.Query().Get("list-type") == "2" {
			listCalls.Add(1)
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>recordings</Name>
  <IsTruncated>false</IsTruncated>
</ListBucketResult>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	setRecordingsEnv(t, srv.URL, "recordings", "ak", "sk")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	InitRecordingsStore(ctx)

	store, ok := RecordingsStore.(*recordings.Store)
	if !ok || store == nil {
		t.Fatalf("RecordingsStore = %#v, want a *recordings.Store", RecordingsStore)
	}
	if store.Bucket() != "recordings" {
		t.Errorf("Bucket() = %q, want recordings", store.Bucket())
	}

	deadline := time.Now().Add(2 * time.Second)
	for listCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if listCalls.Load() == 0 {
		t.Fatal("no ListObjectsV2 request was sent: the startup purge pass did not run")
	}

	cancel()
}

// An absent or incomplete configuration is NOT fatal: the store stays nil
// (uploads answer 503) and any previous store is cleared.
func TestInitRecordingsStore_AbsentConfigDisablesUploads(t *testing.T) {
	old := RecordingsStore
	t.Cleanup(func() { RecordingsStore = old })

	withFakeRecordingsStore(t)
	setRecordingsEnv(t, "", "", "", "")

	InitRecordingsStore(context.Background())
	if RecordingsStore != nil {
		t.Fatalf("RecordingsStore = %#v, want nil when the S3 configuration is absent", RecordingsStore)
	}
}

// A placeholder endpoint (unsubstituted manifest) is treated like an absent
// configuration, never as an endpoint to connect to.
func TestInitRecordingsStore_PlaceholderConfigDisablesUploads(t *testing.T) {
	old := RecordingsStore
	t.Cleanup(func() { RecordingsStore = old })

	withFakeRecordingsStore(t)
	setRecordingsEnv(t, "__RECORDINGS_S3_ENDPOINT__", "recordings", "ak", "sk")

	InitRecordingsStore(context.Background())
	if RecordingsStore != nil {
		t.Fatalf("RecordingsStore = %#v, want nil for an unsubstituted placeholder", RecordingsStore)
	}
}

// An endpoint without a scheme cannot build a client: uploads stay disabled
// instead of panicking on a malformed URL.
func TestInitRecordingsStore_InvalidEndpointDisablesUploads(t *testing.T) {
	old := RecordingsStore
	t.Cleanup(func() { RecordingsStore = old })

	withFakeRecordingsStore(t)
	setRecordingsEnv(t, "minio.kube-vdi.svc.cluster.local:9000", "recordings", "ak", "sk")

	InitRecordingsStore(context.Background())
	if RecordingsStore != nil {
		t.Fatalf("RecordingsStore = %#v, want nil for an invalid endpoint", RecordingsStore)
	}
}

// The startup log must never carry the S3 secret or the signing key: only the
// endpoint and the bucket are named.
func TestInitRecordingsStore_DoesNotLogSecrets(t *testing.T) {
	old := RecordingsStore
	t.Cleanup(func() { RecordingsStore = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`))
	}))
	defer srv.Close()

	const secret = "super-secret-s3-key-value"
	setRecordingsEnv(t, srv.URL, "recordings", "ak", secret)
	t.Setenv("RECORDINGS_URL_SIGNING_KEY", "super-secret-signing-key-value")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logBuf := captureSlog(t)
	InitRecordingsStore(ctx)
	cancel()

	captured := logBuf.String()
	if captured == "" {
		t.Fatal("no startup log was captured, the probe would be vacuous")
	}
	if strings.Contains(captured, secret) || strings.Contains(captured, "super-secret-signing-key-value") {
		t.Errorf("InitRecordingsStore logged a secret: %s", captured)
	}
}
