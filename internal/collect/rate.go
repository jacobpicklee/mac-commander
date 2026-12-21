package collect

import (
	"math"
	"time"
)

// counter is one monotonic counter with its previous reading (observe.md §1.3, OB-03).
type counter struct {
	prev uint64
	ok   bool
}

// delta returns cur - prev. The first reading only seeds (rule 1); a reading below the
// previous one is a reset, wrap or driver reload, so the delta is dropped and the counter
// reseeded (rule 2).
func (c *counter) delta(cur uint64) (uint64, bool) {
	if !c.ok {
		c.prev, c.ok = cur, true
		return 0, false
	}
	if cur < c.prev {
		c.prev = cur
		return 0, false
	}
	d := cur - c.prev
	c.prev = cur
	return d, true
}

func (c *counter) reset() { c.ok = false }

// tickClock decides whether the time since a group's previous tick can carry a rate
// (rule 3). Time is the monotonic clock; a dt over 3x the nominal interval, or a wall
// clock that moved differently from the monotonic one (sleep), is a gap.
type tickClock struct {
	prev        time.Time // carries a monotonic reading
	prevNominal time.Duration
	ok          bool
}

const minDt = 250 * time.Millisecond

// step records now and returns the elapsed seconds and whether a rate may be computed.
// nominal is the interval the group is running at now; the larger of it and the previous
// one sets the gap limit, so a switch between live and background cadence is not a gap.
func (k *tickClock) step(now time.Time, nominal time.Duration) (float64, bool) {
	prev, prevNom, had := k.prev, k.prevNominal, k.ok
	k.prev, k.prevNominal, k.ok = now, nominal, true
	if !had {
		return 0, false
	}
	mono := now.Sub(prev)
	wall := now.Round(0).Sub(prev.Round(0))
	lim := max(nominal, prevNom) * 3
	if mono < minDt || mono > lim {
		return mono.Seconds(), false
	}
	if d := wall - mono; d > 2*time.Second || d < -2*time.Second {
		return mono.Seconds(), false
	}
	return mono.Seconds(), true
}

// cpuPercents turns two host_processor_info readings (4 uint32 ticks per core: user,
// sys, idle, nice) into busy percents. The ticks are 32-bit, so the subtraction is done in
// uint32 and survives one wrap per interval. cores receives per-core busy percent.
func cpuPercents(prev, cur []uint32, n int, cores []float64) (total, user, sys float64, ok bool) {
	var su, ss, si, sn uint64
	for i := 0; i < n; i++ {
		u := uint64(cur[4*i] - prev[4*i])
		s := uint64(cur[4*i+1] - prev[4*i+1])
		id := uint64(cur[4*i+2] - prev[4*i+2])
		ni := uint64(cur[4*i+3] - prev[4*i+3])
		all := u + s + id + ni
		if i < len(cores) {
			if all > 0 {
				cores[i] = float64(u+s+ni) * 100 / float64(all)
			} else {
				cores[i] = 0
			}
		}
		su += u
		ss += s
		si += id
		sn += ni
	}
	all := su + ss + si + sn
	if all == 0 {
		return 0, 0, 0, false
	}
	f := 100 / float64(all)
	user = float64(su+sn) * f
	sys = float64(ss) * f
	return user + sys, user, sys, true
}

// machToNs converts Mach absolute-time ticks with the timebase (rule 4: read it from
// mach_timebase_info, never hard-code 125/3).
func machToNs(ticks, numer, denom uint64) float64 {
	if denom == 0 {
		return float64(ticks)
	}
	return float64(ticks) * float64(numer) / float64(denom)
}

// procCPUPct is a process's CPU as percent of one core (it can exceed 100).
func procCPUPct(dTicks, numer, denom uint64, dtNs float64) float64 {
	if dtNs <= 0 {
		return 0
	}
	return machToNs(dTicks, numer, denom) / dtNs * 100
}

var nan32 = float32(math.NaN())

func isNaN32(f float32) bool { return f != f }
