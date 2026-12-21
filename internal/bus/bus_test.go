package bus

import (
	"testing"
	"time"
)

func TestReplayAndFilter(t *testing.T) {
	b := New("boot")
	b.Publish("metrics", 1) // not replayable
	b.Publish("toast", map[string]int{"n": 1})
	b.Publish("mode", map[string]int{"n": 2})
	if b.LastID() != 2 {
		t.Fatalf("LastID = %d, want 2", b.LastID())
	}
	s, backlog, complete := b.Subscribe(8, 1, nil)
	defer b.Unsubscribe(s)
	if !complete || len(backlog) != 1 || backlog[0].Type != "mode" {
		t.Fatalf("backlog = %+v complete=%v", backlog, complete)
	}
	s2, _, _ := b.Subscribe(8, 0, func(t string) bool { return t == "toast" })
	defer b.Unsubscribe(s2)
	b.Publish("mode", 3)
	b.Publish("toast", 4)
	if ev := <-s2.C; ev.Type != "toast" {
		t.Fatalf("filtered sub got %s", ev.Type)
	}
}

func TestOverflowDropsSubscriber(t *testing.T) {
	b := New("boot")
	s, _, _ := b.Subscribe(1, 0, nil)
	b.Publish("toast", 1)
	b.Publish("toast", 2) // queue full: dropped, never blocks
	for range s.C {
	}
	if !s.Overflowed() {
		t.Fatal("expected overflow")
	}
	if b.Subscribers() != 0 {
		t.Fatal("subscriber not removed")
	}
	b.Unsubscribe(s) // safe twice
}

func TestRingTrimAndIncompleteReplay(t *testing.T) {
	b := New("boot")
	now := time.Unix(0, 0)
	b.now = func() time.Time { return now }
	for i := 0; i < ringMax+10; i++ {
		b.Publish("toast", i)
	}
	if len(b.ring) != ringMax {
		t.Fatalf("ring = %d, want %d", len(b.ring), ringMax)
	}
	_, _, complete := b.Subscribe(1, 1, nil)
	if complete {
		t.Fatal("replay from an evicted id must be incomplete")
	}
	now = now.Add(ringAge + time.Second)
	b.Publish("toast", "new")
	if len(b.ring) != 1 {
		t.Fatalf("old events not trimmed: %d", len(b.ring))
	}
}
