package recordings

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func errorsIsNotFound(err error) bool { return errors.Is(err, ErrNotFound) }

// --- F13: the purge must really walk every page ---

// The previous TestPurge_WalksEveryPage seeded 5 objects, far below
// listPageSize, so it never changed page: it verified deletion, not the
// continuation-token walk. PageSize is injectable here so a real page change
// is exercised.
func TestPurge_WalksEveryPage(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	const total = 7
	keys := make([]string, 0, total)
	for i := 0; i < total; i++ {
		key := ObjectKey("vdi-abc", "s1", fmt.Sprintf("s1-179806596%d.mp4", i))
		if err := fs.putObjectAt(key, []byte("x"), now.Add(-200*24*time.Hour), nil); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}

	var listed []string
	fs.onList = func(startAfter string) {
		listed = append(listed, startAfter)
	}

	p := &Purger{Store: store, Now: func() time.Time { return now }, PageSize: 2}
	deleted, failed, err := p.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if deleted != total || failed != 0 {
		t.Fatalf("deleted=%d failed=%d, want %d/0", deleted, failed, total)
	}
	// 7 objects at 2 per page: 4 listing calls, the last one with no cursor
	// left to follow. The first call starts with no cursor.
	if len(listed) != 4 {
		t.Fatalf("listing calls = %d (%v), want 4 page walks", len(listed), listed)
	}
	if listed[0] != "" {
		t.Errorf("first listing cursor = %q, want empty", listed[0])
	}
	for i := 1; i < len(listed); i++ {
		if listed[i] == "" {
			t.Errorf("listing call %d carried no cursor: %v", i, listed)
		}
	}
	for _, key := range keys {
		if _, err := fs.stat(key); !errorsIsNotFound(err) {
			t.Errorf("%s survived the purge: %v", key, err)
		}
	}
}

// An object on a later page that is younger than the retention must survive
// while an older one on the same page is deleted: the walk must not stop at
// the first page whose objects are all young.
func TestPurge_DeletesAcrossPagesAndKeepsYoungOnes(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	fs := newFakeObjectAPI()
	store := newTestStore(fs, 1<<20)

	oldKey := ObjectKey("vdi-abc", "s1", "s1-1798065961.mp4")
	youngKey := ObjectKey("vdi-abc", "s1", "s1-1798065962.mp4")
	olderKey := ObjectKey("vdi-abc", "s1", "s1-1798065963.mp4")
	if err := fs.putObjectAt(oldKey, []byte("x"), now.Add(-200*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := fs.putObjectAt(youngKey, []byte("x"), now.Add(-179*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := fs.putObjectAt(olderKey, []byte("x"), now.Add(-400*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}

	p := &Purger{Store: store, Now: func() time.Time { return now }, PageSize: 1}
	deleted, failed, err := p.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if deleted != 2 || failed != 0 {
		t.Fatalf("deleted=%d failed=%d, want 2/0", deleted, failed)
	}
	if _, err := fs.stat(youngKey); err != nil {
		t.Errorf("the 179-day-old object was deleted: %v", err)
	}
	if _, err := fs.stat(oldKey); !errorsIsNotFound(err) {
		t.Errorf("the 200-day-old object survived: %v", err)
	}
	if _, err := fs.stat(olderKey); !errorsIsNotFound(err) {
		t.Errorf("the 400-day-old object survived: %v", err)
	}
}

// A zero PageSize falls back to the production page size.
func TestPurge_DefaultPageSizeIsListPageSize(t *testing.T) {
	p := &Purger{}
	if got := p.pageSize(); got != listPageSize {
		t.Errorf("pageSize() = %d, want %d", got, listPageSize)
	}
	p.PageSize = 7
	if got := p.pageSize(); got != 7 {
		t.Errorf("pageSize() = %d, want 7", got)
	}
}
