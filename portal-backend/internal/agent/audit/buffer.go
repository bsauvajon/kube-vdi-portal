package audit

import "sync"

// Buffer is a bounded, thread-safe FIFO of trace events shared between the
// guest collectors (producers) and the heartbeat leg (consumer, via Drain).
// When full, the oldest event is dropped and Dropped is incremented —
// losing old traces rather than new ones, and never blocking the agent.
type Buffer struct {
	mu      sync.Mutex
	events  []InVmEvent
	dropped int64
}

// Add queues one event, applying field truncation and the capacity bound.
func (b *Buffer) Add(e InVmEvent) {
	e = e.TruncateFields()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) >= BufferCapacity {
		copy(b.events, b.events[1:])
		b.events = b.events[:len(b.events)-1]
		b.dropped++
	}
	b.events = append(b.events, e)
}

// Drain returns everything queued and resets the queue. The dropped
// counter survives Drain so the backend can observe loss via Dropped().
func (b *Buffer) Drain() []InVmEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.events
	b.events = nil
	return out
}

// Peek returns a copy of the queued events WITHOUT draining them. The agent's
// final flush needs to observe a recording.stop event while leaving it queued
// for the last heartbeat (which must carry it to the backend).
func (b *Buffer) Peek() []InVmEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]InVmEvent(nil), b.events...)
}

// Dropped reports how many events were lost to the capacity bound.
func (b *Buffer) Dropped() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped
}

// Len reports the queued depth (for tests and diagnostics).
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.events)
}
