package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"kube-vdi/backend/internal/recordings"
)

// --- F2: non-finite durations ---

// A non-finite duration (NaN, +Inf, -Inf) must be refused at upload: stored
// as object metadata it later makes json.Marshal fail on the operator listing,
// which answers 200 with an EMPTY body and breaks the page for every row.
func TestAgentRecordingUpload_RejectsNonFiniteDuration(t *testing.T) {
	seedRecordingAgent(t)
	withFakeRecordingsStore(t)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	for _, duration := range []string{"NaN", "nan", "+Inf", "-Inf", "Inf", "infinity", "-infinity"} {
		req := uploadRequest(t, recToken(t), recSession+"-1798065964.mp4", recSHA256(body), duration, body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("duration %q: expected 400, got %d (%s)", duration, w.Code, w.Body.String())
		}
	}
}

// Defence in depth: an object whose metadata already carries a non-finite
// duration-seconds (written by an older backend, or by a store that is not
// ours) must not break the listing — the row is returned with the duration
// dropped rather than a 200 with an empty body.
func TestListOperatorRecordings_NonFiniteMetadataDurationDoesNotBreakTheListing(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	ns := HashUserNamespace("alice")
	filename := "s1-1798065964.mp4"
	fake.seed(recordings.ObjectKey(ns, "s1", filename), []byte("x"), map[string]string{
		"username":         "alice",
		"session":          "s1",
		"filename":         filename,
		"sha256":           strings.Repeat("b", 64),
		"uploaded-at":      time.Now().UTC().Format(time.RFC3339),
		"duration-seconds": "NaN",
	}, time.Now().UTC())

	w := operatorRecordingsRequest(t, nil, "/api/v1/operator/recordings?userId=alice", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if w.Body.Len() == 0 {
		t.Fatal("the listing answered 200 with an empty body")
	}
	rows := decodeRecordingRows(t, w)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1: %s", len(rows), w.Body.String())
	}
	if rows[0].DurationSeconds != 0 {
		t.Errorf("durationSeconds = %v, want 0 (a non-finite value must be dropped)", rows[0].DurationSeconds)
	}
}

// The listing must stay JSON-serialisable when a finite duration is present.
func TestListOperatorRecordings_FiniteDurationIsReturned(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	ns := HashUserNamespace("alice")
	filename := "s1-1798065964.mp4"
	fake.seed(recordings.ObjectKey(ns, "s1", filename), []byte("x"), map[string]string{
		"username":         "alice",
		"session":          "s1",
		"filename":         filename,
		"sha256":           strings.Repeat("b", 64),
		"uploaded-at":      time.Now().UTC().Format(time.RFC3339),
		"duration-seconds": "86.06",
	}, time.Now().UTC())

	w := operatorRecordingsRequest(t, nil, "/api/v1/operator/recordings?userId=alice", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	rows := decodeRecordingRows(t, w)
	if len(rows) != 1 || rows[0].DurationSeconds != 86.06 {
		t.Fatalf("rows = %+v, want one row with durationSeconds 86.06", rows)
	}
}

// --- F5: audit on an authorization failure of the recordings routes ---

func TestOperatorRecordings_ForbiddenIsAudited(t *testing.T) {
	withFakeRecordingsStore(t)
	buf, _ := setupAuditTest(t, 64)

	for _, path := range []string{
		"/api/v1/operator/recordings",
		"/api/v1/operator/recordings/" + recordings.ObjectKey("vdi-abc", "s1", "s1-1798065964.mp4") + "/url?action=download",
	} {
		buf.Reset()
		w := operatorRecordingsRequest(t, nil, path, "") // no allowlist: fail-closed
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: expected 403, got %d (%s)", path, w.Code, w.Body.String())
		}
		events := waitForEvents(t, buf, 1)
		if len(events) == 0 {
			t.Fatalf("%s: a 403 on a recordings route left no audit trace", path)
		}
		var refusal *AuditEvent
		for i := range events {
			if events[i].Result == "403" {
				refusal = &events[i]
				break
			}
		}
		if refusal == nil {
			t.Fatalf("%s: no audit event carries result 403: %q", path, buf.String())
		}
		if !strings.Contains(refusal.Action, "/api/v1/operator/recordings") {
			t.Errorf("%s: audit action = %q, want the recordings route template", path, refusal.Action)
		}
		if refusal.Category != "D" && refusal.Category != "A" {
			t.Errorf("%s: audit category = %q, want A or D", path, refusal.Category)
		}
		if refusal.UserID != "brice" {
			t.Errorf("%s: audit userId = %q, want the probed identity", path, refusal.UserID)
		}
	}
}

// A successful listing must NOT emit a route-level event (the handler-level
// recording.view/download events stay the audited surface of the feature); the
// middleware table is only there to cover authorization failures.
func TestOperatorRecordings_SuccessfulListingIsNotAuditedByTheMiddleware(t *testing.T) {
	withFakeRecordingsStore(t)
	buf, _ := setupAuditTest(t, 64)

	w := operatorRecordingsRequest(t, nil, "/api/v1/operator/recordings", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	events := waitForEvents(t, buf, 1)
	if len(events) != 0 {
		t.Fatalf("a successful listing emitted %d route event(s): %q", len(events), buf.String())
	}
}

// --- F9: audit on the idempotent 200 ---

func TestAgentRecordingUpload_Idempotent200IsAudited(t *testing.T) {
	seedRecordingAgent(t)
	fake := withFakeRecordingsStore(t)
	buf, _ := setupAuditTest(t, 64)
	r := SetupRouter()

	body := []byte("fake-mp4-payload")
	filename := recSession + "-1798065964.mp4"
	key := recordings.ObjectKey(recNamespace, recSession, filename)
	fake.seed(key, body, map[string]string{
		"sha256":      recSHA256(body),
		"uploaded-at": time.Now().UTC().Format(time.RFC3339),
	}, time.Now().UTC())

	req := uploadRequest(t, recToken(t), filename, recSHA256(body), "12.5", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on an idempotent re-upload, got %d (%s)", w.Code, w.Body.String())
	}

	events := waitForEvents(t, buf, 1)
	var upload *AuditEvent
	for i := range events {
		if events[i].Action == "recording.upload" {
			upload = &events[i]
			break
		}
	}
	if upload == nil {
		t.Fatalf("no recording.upload audit event on the idempotent 200: %q", buf.String())
	}
	if upload.Result != "200" {
		t.Errorf("audit result = %q, want 200", upload.Result)
	}
	if upload.Resource != key {
		t.Errorf("audit resource = %q, want %q", upload.Resource, key)
	}
	if upload.UserID != "alice" {
		t.Errorf("audit userId = %q, want the server-resolved identity", upload.UserID)
	}
	if !strings.Contains(upload.Detail, "sha256="+recSHA256(body)) {
		t.Errorf("audit detail = %q, want the digest", upload.Detail)
	}
	if !strings.Contains(upload.Detail, "durationSeconds=12.5") {
		t.Errorf("audit detail = %q, want the duration", upload.Detail)
	}
}

// --- listing without metadata in the ListObjectsV2 response (F3 / I1) ---

// Ceph RGW (the production target) and AWS S3 ignore MinIO's `metadata=true`
// listing extension: ListObjectsV2 returns keys and sizes only, while a HEAD
// (Stat) on the object still carries the x-amz-meta-* headers. The operator
// listing must hydrate the metadata with Stat so username/sha256/uploadedAt/
// durationSeconds are populated and the from/to filters actually filter.
func TestListOperatorRecordings_HydratesMetadataFromStatWhenListingReturnsNone(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	fake.stripListMetadata = true
	ns := HashUserNamespace("alice")
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	recentAt := now.Add(-2 * time.Hour)
	oldAt := now.Add(-48 * time.Hour)
	sha := strings.Repeat("b", 64)

	seed := func(filename string, uploadedAt time.Time) {
		fake.seed(recordings.ObjectKey(ns, "s1", filename), []byte("video"), map[string]string{
			"username":         "alice",
			"session":          "s1",
			"filename":         filename,
			"sha256":           sha,
			"uploaded-at":      uploadedAt.Format(time.RFC3339),
			"duration-seconds": "86.06",
		}, uploadedAt)
	}
	recentFile := "s1-1798065964.mp4"
	oldFile := "s1-1798061000.mp4"
	seed(recentFile, recentAt)
	seed(oldFile, oldAt)

	r := SetupRouter()
	w := operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	rows := decodeRecordingRows(t, w)
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2: %s", len(rows), w.Body.String())
	}
	for _, row := range rows {
		if row.Username != "alice" {
			t.Errorf("row username = %q, want alice (hydrated from Stat)", row.Username)
		}
		if row.SHA256 != sha {
			t.Errorf("row sha256 = %q, want %q (hydrated from Stat)", row.SHA256, sha)
		}
		if row.DurationSeconds != 86.06 {
			t.Errorf("row durationSeconds = %v, want 86.06 (hydrated from Stat)", row.DurationSeconds)
		}
		if row.UploadedAt == "" {
			t.Errorf("row uploadedAt is empty, want the hydrated metadata value")
		}
		if row.SizeBytes != int64(len("video")) {
			t.Errorf("row sizeBytes = %d, want %d", row.SizeBytes, len("video"))
		}
	}

	// The from/to filters must actually filter once the metadata is hydrated.
	from := url.QueryEscape(now.Add(-24 * time.Hour).Format(time.RFC3339))
	w = operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&from="+from, "brice")
	rows = decodeRecordingRows(t, w)
	if len(rows) != 1 || rows[0].Filename != recentFile {
		t.Fatalf("from filter returned %+v, want only the recent row", rows)
	}

	to := url.QueryEscape(now.Add(-24 * time.Hour).Format(time.RFC3339))
	w = operatorRecordingsRequest(t, r, "/api/v1/operator/recordings?userId=alice&to="+to, "brice")
	rows = decodeRecordingRows(t, w)
	if len(rows) != 1 || rows[0].Filename != oldFile {
		t.Fatalf("to filter returned %+v, want only the old row", rows)
	}
}

// When neither the listing nor the object itself carries any metadata (an
// object written before the metadata contract, or a store whose HEAD fails),
// the listing must still answer a usable JSON body: key-derived fields are
// always present and nothing breaks the page.
func TestListOperatorRecordings_ListingWithoutAnyMetadataStillReturnsRows(t *testing.T) {
	fake := withFakeRecordingsStore(t)
	fake.stripListMetadata = true
	ns := HashUserNamespace("alice")
	filename := "s1-1798065964.mp4"
	fake.seed(recordings.ObjectKey(ns, "s1", filename), []byte("x"), nil, time.Now().UTC())

	w := operatorRecordingsRequest(t, nil, "/api/v1/operator/recordings?userId=alice", "brice")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Data []recordingRow `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, w.Body.String())
	}
	if len(resp.Data) != 1 {
		t.Fatalf("rows = %d, want 1", len(resp.Data))
	}
	row := resp.Data[0]
	if row.Session != "s1" || row.Filename != filename || row.Namespace != ns {
		t.Errorf("key-derived fields = %+v, want namespace/session/filename from the key", row)
	}
}
