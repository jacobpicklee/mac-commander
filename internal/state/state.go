// Package state holds the daemon's live, in-memory picture: the latest metrics, the top
// processes, the mode and the brain's status. /api/snapshot is served from here without
// touching SQLite (dashboard.md PERF-06). Writers publish the matching bus event.
//
// The JSON shapes are the wire format of docs/spec/dashboard.md §6.2.
package state

import (
	"sync"
	"time"

	"maccommander/internal/bus"
)

// Metrics is one `metrics` SSE event (dashboard.md §6.2). Rates are per second.
type Metrics struct {
	T        float64  `json:"t"` // epoch seconds
	Headline Headline `json:"headline"`
	CPU      struct {
		Total        float64   `json:"total"`
		User         float64   `json:"user"`
		Sys          float64   `json:"sys"`
		Load1        float64   `json:"load1"`
		Load5        float64   `json:"load5"`
		Load15       float64   `json:"load15"`
		Cores        []float64 `json:"cores"`
		Unattributed float64   `json:"unattributed"` // busy CPU not seen per process (OB-04)
	} `json:"cpu"`
	Mem struct {
		Used         uint64  `json:"used"`
		Total        uint64  `json:"total"`
		App          uint64  `json:"app"`
		Wired        uint64  `json:"wired"`
		Compressed   uint64  `json:"compressed"`
		Cached       uint64  `json:"cached"`
		Free         uint64  `json:"free"`
		Pressure     string  `json:"pressure"` // normal | warn | critical
		LevelPct     float64 `json:"level_pct"`
		Unattributed uint64  `json:"unattributed"`
	} `json:"mem"`
	Swap struct {
		Used  uint64  `json:"used"`
		Total uint64  `json:"total"`
		InPS  float64 `json:"in_ps"`
		OutPS float64 `json:"out_ps"`
	} `json:"swap"`
	Disk struct {
		Free     uint64  `json:"free"`
		Total    uint64  `json:"total"`
		ReadBps  float64 `json:"read_bps"`
		WriteBps float64 `json:"write_bps"`
	} `json:"disk"`
	Net struct {
		DownBps float64 `json:"down_bps"`
		UpBps   float64 `json:"up_bps"`
	} `json:"net"`
	GPU     float64 `json:"gpu"`
	Thermal string  `json:"thermal"` // nominal | fair | serious | critical | unknown
	Uptime  float64 `json:"uptime_s"`
	Self    struct {
		CommanderdRSS uint64  `json:"commanderd_rss"`
		CPU           float64 `json:"cpu"`
		HelperRSS     uint64  `json:"helper_rss"`
	} `json:"self"`
}

// Headline is the one-line status at the top of the Overview.
type Headline struct {
	Status string `json:"status"` // ok | warn | crit
	Text   string `json:"text"`
}

// Proc is one row of the `procs` event and GET /api/processes.
type Proc struct {
	PID       int     `json:"pid"`
	Start     string  `json:"start"` // ISO 8601; with PID it is the identity (OB-05)
	StartUS   int64   `json:"-"`
	PPID      int     `json:"ppid"`
	UID       int     `json:"uid"`
	Name      string  `json:"name"`
	Path      string  `json:"path,omitempty"`
	CPU       float64 `json:"cpu"` // percent of one core
	Mem       uint64  `json:"mem"` // physical footprint
	DiskR     float64 `json:"disk_r"`
	DiskW     float64 `json:"disk_w"`
	EnergyMW  float64 `json:"energy_mw"`
	Energy    string  `json:"energy"` // low | medium | high
	Threads   int     `json:"threads,omitempty"`
	Denied    bool    `json:"denied,omitempty"` // another user's process: no per-process data
	Protected *string `json:"protected"`        // why it is protected, or null
}

// Brain is the `brain` event payload.
type Brain struct {
	State   string  `json:"state"` // idle | thinking | acting | awaiting_you | paused | unavailable
	RunID   *string `json:"run_id"`
	Queue   int     `json:"queue"`
	Reason  *string `json:"reason"`
	RetryAt *string `json:"retry_at"`
	Windows struct {
		FiveHour *Window `json:"five_hour"`
		Weekly   *Window `json:"weekly"`
	} `json:"windows"`
	Proc struct {
		RSSMB int `json:"rss_mb"`
	} `json:"proc"`
}

type Window struct {
	Pct      float64 `json:"pct"`
	ResetsAt string  `json:"resets_at"`
}

// Mode is the `mode` event payload.
type Mode struct {
	Mode     string  `json:"mode"` // observe | assist | autopilot | paused
	Previous string  `json:"previous,omitempty"`
	By       string  `json:"by,omitempty"`
	PausedBy *string `json:"paused_by"`
}

// State is safe for concurrent use.
type State struct {
	bus *bus.Bus

	mu             sync.RWMutex
	metrics        *Metrics
	procs          []Proc
	procsAt        time.Time
	mode           Mode
	brain          Brain
	viewers        int // visible dashboard tabs (OB-06)
	viewersChanged chan struct{}
}

func New(b *bus.Bus) *State {
	s := &State{bus: b, viewersChanged: make(chan struct{}, 1)}
	s.mode = Mode{Mode: "assist"}
	s.brain = Brain{State: "unavailable"}
	return s
}

func (s *State) Bus() *bus.Bus { return s.bus }

// SetMetrics stores m and publishes it.
func (s *State) SetMetrics(m Metrics) {
	s.mu.Lock()
	s.metrics = &m
	s.mu.Unlock()
	s.bus.Publish("metrics", m)
}

// Metrics returns the latest sample, or nil before the first one.
func (s *State) Metrics() *Metrics {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.metrics
}

// SetProcs stores the latest process rows (sorted by CPU, descending) and publishes the top 25.
func (s *State) SetProcs(rows []Proc, at time.Time) {
	s.mu.Lock()
	s.procs, s.procsAt = rows, at
	s.mu.Unlock()
	top := rows
	if len(top) > 25 {
		top = top[:25]
	}
	s.bus.Publish("procs", map[string]any{"t": float64(at.UnixMilli()) / 1000, "rows": top})
}

// Procs returns the latest process rows and when they were taken.
func (s *State) Procs() ([]Proc, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.procs, s.procsAt
}

func (s *State) SetMode(m Mode) {
	s.mu.Lock()
	s.mode = m
	s.mu.Unlock()
	s.bus.Publish("mode", m)
}

func (s *State) Mode() Mode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mode
}

func (s *State) SetBrain(b Brain) {
	s.mu.Lock()
	s.brain = b
	s.mu.Unlock()
	s.bus.Publish("brain", b)
}

func (s *State) Brain() Brain {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.brain
}

// AddViewer counts a visible dashboard tab; call the returned func when it goes away.
// The sampler watches ViewersChanged to switch between live and background cadence.
func (s *State) AddViewer() (done func()) {
	s.mu.Lock()
	s.viewers++
	s.mu.Unlock()
	s.poke()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.viewers--
			s.mu.Unlock()
			s.poke()
		})
	}
}

func (s *State) Viewers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.viewers
}

// ViewersChanged receives a value whenever the viewer count changes.
func (s *State) ViewersChanged() <-chan struct{} { return s.viewersChanged }

func (s *State) poke() {
	select {
	case s.viewersChanged <- struct{}{}:
	default:
	}
}
