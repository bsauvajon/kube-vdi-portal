package audit

import (
	"sync"
	"testing"
	"time"
)

func TestBuffer_DrainEmpties(t *testing.T) {
	var b Buffer
	b.Add(InVmEvent{Type: EventExec, Ts: time.Now(), Binary: "ls"})
	b.Add(InVmEvent{Type: EventClipboard, Ts: time.Now(), Direction: "out"})
	if b.Len() != 2 {
		t.Fatalf("Len = %d, want 2", b.Len())
	}
	got := b.Drain()
	if len(got) != 2 || got[0].Binary != "ls" || got[1].Direction != "out" {
		t.Fatalf("Drain returned %+v", got)
	}
	if b.Len() != 0 || len(b.Drain()) != 0 {
		t.Fatal("buffer not empty after Drain")
	}
}

func TestBuffer_DropOldestAndCounts(t *testing.T) {
	var b Buffer
	for i := 0; i < BufferCapacity+10; i++ {
		b.Add(InVmEvent{Type: EventExec, Ts: time.Now(), UID: int64(i)})
	}
	if b.Len() != BufferCapacity {
		t.Fatalf("Len = %d, want %d", b.Len(), BufferCapacity)
	}
	if b.Dropped() != 10 {
		t.Fatalf("Dropped = %d, want 10", b.Dropped())
	}
	got := b.Drain()
	if got[0].UID != 10 {
		t.Fatalf("oldest surviving UID = %d, want 10 (drop-oldest)", got[0].UID)
	}
	// The dropped counter survives Drain.
	if b.Dropped() != 10 {
		t.Fatalf("Dropped after Drain = %d, want 10", b.Dropped())
	}
}

func TestBuffer_ConcurrentUse(t *testing.T) {
	var b Buffer
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				b.Add(InVmEvent{Type: EventExec, UID: int64(w)})
			}
			_ = b.Drain()
		}(w)
	}
	wg.Wait()
	if b.Len() > BufferCapacity {
		t.Fatalf("Len = %d exceeds capacity", b.Len())
	}
}
