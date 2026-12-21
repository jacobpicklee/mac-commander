// Package bus is the in-process event bus. The dashboard's SSE stream, the Discord bot
// and the brain all subscribe to it. Replayable events keep a monotonic id and live in a
// ring of the last 1,000 (or 10 minutes) so a reconnecting stream can catch up
// (docs/spec/dashboard.md SSE-03). Publishing never blocks: a subscriber whose queue is
// full is dropped and told to resync (SSE-06).
package bus

import (
	"encoding/json"
	"sync"
	"time"
)

// Replayable lists the event types that get an id and go into the replay ring.
var Replayable = map[string]bool{
	"activity": true, "chat.message": true, "chat.delta": true, "chat.done": true,
	"approval": true, "incident": true, "mode": true, "brain": true, "toast": true,
	"protected": true, "permissions": true, "discord": true,
}

const (
	ringMax = 1000
	ringAge = 10 * time.Minute
)

// Event is one published fact. Data is compact JSON with no raw newlines.
type Event struct {
	ID   uint64 // 0 for non-replayable events
	Type string
	Data json.RawMessage
	At   time.Time
}

// Sub is one subscriber. Read from C until it is closed; if Overflowed is true when C
// closes, the subscriber fell behind and must resync.
type Sub struct {
	C          chan Event
	filter     func(string) bool
	overflowed bool
	closed     bool
}

// Overflowed reports whether the bus dropped this subscriber because its queue was full.
func (s *Sub) Overflowed() bool { return s.overflowed }

// Bus is safe for concurrent use.
type Bus struct {
	mu     sync.Mutex
	next   uint64
	ring   []Event
	subs   map[*Sub]struct{}
	BootID string
	now    func() time.Time
}

// New makes a bus. bootID identifies this daemon start (SSE-05).
func New(bootID string) *Bus {
	return &Bus{subs: map[*Sub]struct{}{}, BootID: bootID, now: time.Now}
}

// Publish marshals v and delivers it. It never blocks.
func (b *Bus) Publish(typ string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		data = []byte(`{"error":"marshal"}`)
	}
	b.PublishRaw(typ, data)
}

// PublishRaw delivers pre-marshalled JSON.
func (b *Bus) PublishRaw(typ string, data json.RawMessage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ev := Event{Type: typ, Data: data, At: b.now()}
	if Replayable[typ] {
		b.next++
		ev.ID = b.next
		b.ring = append(b.ring, ev)
		b.trimLocked()
	}
	for s := range b.subs {
		if s.filter != nil && !s.filter(typ) {
			continue
		}
		select {
		case s.C <- ev:
		default:
			s.overflowed = true
			b.closeLocked(s)
		}
	}
}

func (b *Bus) trimLocked() {
	cut := 0
	if len(b.ring) > ringMax {
		cut = len(b.ring) - ringMax
	}
	old := b.now().Add(-ringAge)
	for cut < len(b.ring) && b.ring[cut].At.Before(old) {
		cut++
	}
	if cut > 0 {
		b.ring = append(b.ring[:0], b.ring[cut:]...)
	}
}

// LastID is the id of the newest replayable event.
func (b *Bus) LastID() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.next
}

// Subscribe registers a subscriber with a queue of size buf. If lastID > 0 it also
// returns the replayable events after lastID; complete is false when some of them have
// already left the ring (the caller must resync). filter may be nil.
func (b *Bus) Subscribe(buf int, lastID uint64, filter func(string) bool) (s *Sub, backlog []Event, complete bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s = &Sub{C: make(chan Event, buf), filter: filter}
	b.subs[s] = struct{}{}
	complete = true
	if lastID > 0 && lastID < b.next {
		if len(b.ring) == 0 || b.ring[0].ID > lastID+1 {
			complete = false
		}
		for _, ev := range b.ring {
			if ev.ID > lastID && (filter == nil || filter(ev.Type)) {
				backlog = append(backlog, ev)
			}
		}
	}
	return s, backlog, complete
}

// Unsubscribe removes s and closes its channel. Safe to call twice.
func (b *Bus) Unsubscribe(s *Sub) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeLocked(s)
}

func (b *Bus) closeLocked(s *Sub) {
	if s.closed {
		return
	}
	s.closed = true
	delete(b.subs, s)
	close(s.C)
}

// Subscribers is the current subscriber count.
func (b *Bus) Subscribers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}
