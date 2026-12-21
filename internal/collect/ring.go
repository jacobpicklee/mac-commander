package collect

import "sort"

// ring holds raw samples of one cadence group (observe.md §2.1, OB-10). Every series of
// the group shares the timestamps; values are float32 with NaN for "not available".
// It is allocated once and appending never allocates.
type ring struct {
	cap, ncols int
	ts         []int64   // unix milliseconds, strictly increasing
	data       []float32 // column-major: data[col*cap + slot]
	head, n    int       // head is the next slot to write
}

func newRing(ncols, capacity int) *ring {
	return &ring{
		cap: capacity, ncols: ncols,
		ts:   make([]int64, capacity),
		data: make([]float32, ncols*capacity),
	}
}

// push appends one sample. vals has one value per column.
func (r *ring) push(t int64, vals []float32) {
	if r.n > 0 {
		if last := r.ts[r.slot(r.n-1)]; t <= last {
			t = last + 1 // keep timestamps strictly increasing even if the wall clock steps back
		}
	}
	s := r.head
	r.ts[s] = t
	for c := 0; c < r.ncols; c++ {
		r.data[c*r.cap+s] = vals[c]
	}
	r.head = (r.head + 1) % r.cap
	if r.n < r.cap {
		r.n++
	}
}

// slot maps a logical index (0 = oldest) to a physical slot.
func (r *ring) slot(i int) int {
	return (r.head - r.n + i + 2*r.cap) % r.cap
}

func (r *ring) tsAt(i int) int64 { return r.ts[r.slot(i)] }

func (r *ring) valAt(col, i int) float32 { return r.data[col*r.cap+r.slot(i)] }

// span returns logical indexes [lo, hi) of samples with from <= ts < to.
func (r *ring) span(from, to int64) (lo, hi int) {
	lo = sort.Search(r.n, func(i int) bool { return r.tsAt(i) >= from })
	hi = sort.Search(r.n, func(i int) bool { return r.tsAt(i) >= to })
	return lo, hi
}

// oldest is the timestamp of the oldest sample, or 0 when empty.
func (r *ring) oldest() int64 {
	if r.n == 0 {
		return 0
	}
	return r.tsAt(0)
}

// latest is the timestamp of the newest sample, or 0 when empty.
func (r *ring) latest() int64 {
	if r.n == 0 {
		return 0
	}
	return r.tsAt(r.n - 1)
}

// agg is min/avg/max/last over a run of samples, skipping NaN.
type agg struct {
	n              int
	sum            float64
	min, max, last float64
}

func (a *agg) add(v float64) {
	if a.n == 0 || v < a.min {
		a.min = v
	}
	if a.n == 0 || v > a.max {
		a.max = v
	}
	a.n++
	a.sum += v
	a.last = v
}

func (a *agg) avg() float64 {
	if a.n == 0 {
		return 0
	}
	return a.sum / float64(a.n)
}

// aggregate folds column col over logical indexes [lo, hi).
func (r *ring) aggregate(col, lo, hi int) agg {
	var a agg
	for i := lo; i < hi; i++ {
		v := r.valAt(col, i)
		if isNaN32(v) {
			continue
		}
		a.add(float64(v))
	}
	return a
}
