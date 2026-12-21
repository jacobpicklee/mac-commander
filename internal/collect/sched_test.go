package collect

import (
	"testing"
	"time"
)

func TestLiveCadence(t *testing.T) {
	s := testSampler(t, false)
	now := time.Now()
	for k := range s.next {
		s.last[k] = now
		s.next[k] = now.Add(cadence[k].bg)
	}
	s.updateLive(now)
	if s.live {
		t.Fatal("no viewers: background")
	}
	if s.interval(kFast) != 15*time.Second || s.interval(kProc) != 30*time.Second || s.interval(kSlow) != 60*time.Second {
		t.Fatal("background intervals")
	}

	done := s.d.State.AddViewer()
	t1 := now.Add(time.Second)
	s.updateLive(t1)
	if !s.live || s.interval(kFast) != 2*time.Second || s.interval(kProc) != 5*time.Second || s.interval(kSlow) != 15*time.Second {
		t.Fatal("a viewer makes the cadence live")
	}
	if want := now.Add(2 * time.Second); !s.next[kFast].Equal(want) {
		t.Fatalf("fast next = %v, want last+2s", s.next[kFast].Sub(now))
	}
	if s.next[kRare].Sub(now) != 5*time.Minute {
		t.Fatal("rare is 5 min in both modes")
	}

	done()
	t2 := now.Add(10 * time.Second)
	s.updateLive(t2)
	if !s.live || !s.liveUntil.Equal(t2.Add(liveLinger)) {
		t.Fatal("stays live for 60 s after the last viewer leaves")
	}
	s.updateLive(t2.Add(59 * time.Second))
	if !s.live {
		t.Fatal("still live at 59 s")
	}
	// A viewer coming back inside the linger cancels it (page reload does not flap).
	done = s.d.State.AddViewer()
	s.updateLive(t2.Add(30 * time.Second))
	if !s.live || !s.liveUntil.IsZero() {
		t.Fatal("reload keeps live")
	}
	done()
	t3 := t2.Add(40 * time.Second)
	s.updateLive(t3)
	s.updateLive(t3.Add(61 * time.Second))
	if s.live {
		t.Fatal("background 60 s after the last viewer")
	}
	if s.next[kFast].Before(t3.Add(61 * time.Second)) {
		t.Fatal("next tick must not be in the past")
	}

	// runDue skips missed ticks instead of queueing them (OB-02).
	s.next[kSelf] = now
	s.last[kSelf] = now
	late := now.Add(5 * time.Minute)
	for k := range s.next {
		if k != kSelf {
			s.next[k] = late.Add(time.Hour)
		}
	}
	s.runDue(late)
	if got := s.next[kSelf].Sub(late); got != 30*time.Second {
		t.Fatalf("self next after overrun = %v, want 30s", got)
	}
}
