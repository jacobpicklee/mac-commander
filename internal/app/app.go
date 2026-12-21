// Package app holds what every component of commanderd shares: the dependencies handed to
// each one, the interfaces components use to talk to each other, and mode control.
//
// Each component package exposes:
//
//	func New(d app.Deps, ...) (*T, error)
//	func (t *T) Run(ctx context.Context) error // blocks until ctx is done
package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"

	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

// Version is set at build time with -ldflags "-X maccommander/internal/app.Version=…".
var Version = "0.1.0-dev"

// Deps is passed to every component.
type Deps struct {
	Cfg    *config.Config
	Paths  paths.Paths
	DB     *store.DB
	Bus    *bus.Bus
	State  *state.State
	Log    *slog.Logger
	BootID string
	Now    func() time.Time

	// Set by main after the providers are built, before the consumers (web, brain, discord).
	Metrics   MetricsSource
	Inventory InventorySource
	Storage   StorageSource

	// M4. Set by main after internal/protected and internal/actions are built.
	Protected ProtectedSource
	Actions   Actions
	Events    EventSink // the brain manager; may be nil until it starts
}

// Series is a metric history: values at T0, T0+Step, …; nil marks a gap (dashboard.md §11.1).
type Series struct {
	ID   string     `json:"id"`
	T0   float64    `json:"t0"`   // epoch seconds
	Step float64    `json:"step"` // seconds
	V    []*float64 `json:"v"`
}

// MetricsSource answers history queries from the RAM rings and the SQLite rollups.
type MetricsSource interface {
	// Series returns id over the last rng at roughly step resolution (chosen from the
	// ring, metrics_1m or metrics_15m). Unknown ids return an error.
	Series(ctx context.Context, id string, rng, step time.Duration) (Series, error)
	SeriesIDs() []string
}

// InventorySource serves inventory sections (observe.md §3) as JSON documents shaped like
// GET /api/inventory/{section} (dashboard.md §11.3).
type InventorySource interface {
	Sections() []string
	Section(ctx context.Context, name string) (json.RawMessage, error)
	Refresh(ctx context.Context, name string) error
	Changes(ctx context.Context, sinceMs int64, limit int) (json.RawMessage, error)
}

// StorageSource serves the Storage page and the storage tools (observe.md §7).
type StorageSource interface {
	Overview(ctx context.Context) (json.RawMessage, error)               // GET /api/storage
	Reclaimable(ctx context.Context, id string) (json.RawMessage, error) // GET /api/storage/reclaimable/{id}
}

// OwnerMessage is text the owner typed in the dashboard or Discord.
type OwnerMessage struct {
	Channel string // "dashboard" | "discord"
	Text    string
	// MsgID is the chat_messages id the caller already stored ("msg_…"), if any.
	MsgID string
	// Ref is a channel-specific reference to reply to (Discord message id), if any.
	Ref string
	// TurnID, if set, names the turn this message starts (at most 64 bytes). Every event of
	// that turn's reply (assistant chat.message, chat.delta, chat.done, and any system note
	// that ends it) carries it as "turn_id", next to "reply_to" (the owner message's msg_ id),
	// so a channel can route the replies of its own turns. Empty: the brain uses the owner
	// message's msg_ id as the turn id.
	TurnID string
}

// Brain is what the dashboard and the Discord bot need from the brain manager.
// Replies arrive on the bus as chat.message / chat.delta / chat.done events.
type Brain interface {
	// Send queues owner text for the chat session. It returns quickly; ErrPaused when paused.
	Send(ctx context.Context, m OwnerMessage) (runID string, err error)
	// Stop stops the running turn (U10). by is "dashboard" | "discord" | "menubar".
	Stop(ctx context.Context, by string) error
	// NewSession ends the chat session so the next message starts fresh (/new).
	NewSession(ctx context.Context) error
}

var (
	ErrPaused      = errors.New("commander is paused")
	ErrUnavailable = errors.New("brain unavailable")
)

// Modes, as stored in settings['mode'] (data.md §3.1).
const (
	ModeObserve   = "observe"
	ModeAssist    = "assist"
	ModeAutopilot = "autopilot"
	ModePaused    = "paused" // shown in state; stored as settings['paused']
)

// LoadMode restores the mode at start: settings['mode'] if present, else the config seed
// (U34). A PAUSE file or settings['paused'] means paused.
func LoadMode(ctx context.Context, d Deps) (state.Mode, error) {
	mode := d.Cfg.General.Autonomy
	if v, ok, err := d.DB.Setting(ctx, "mode"); err != nil {
		return state.Mode{}, err
	} else if ok {
		var s string
		if json.Unmarshal([]byte(v), &s) == nil && (s == ModeObserve || s == ModeAssist || s == ModeAutopilot) {
			mode = s
		}
	} else {
		b, _ := json.Marshal(mode)
		if err := d.DB.SetSetting(ctx, "mode", string(b), d.Now().UnixMilli()); err != nil {
			return state.Mode{}, err
		}
	}
	m := state.Mode{Mode: mode}
	if _, err := os.Stat(d.Paths.Pause); err == nil {
		by := "file"
		m = state.Mode{Mode: ModePaused, Previous: mode, PausedBy: &by}
	} else if v, ok, _ := d.DB.Setting(ctx, "paused"); ok {
		var p struct {
			By string `json:"by"`
		}
		_ = json.Unmarshal([]byte(v), &p)
		m = state.Mode{Mode: ModePaused, Previous: mode, PausedBy: &p.By}
	}
	return m, nil
}

// modeMu serialises mode changes, so a pause can never be overwritten by a concurrent
// SetMode reading the old mode.
var modeMu sync.Mutex

// SetMode changes the running mode. Autopilot is accepted only from the dashboard (U6).
func SetMode(ctx context.Context, d Deps, mode, by string) error {
	modeMu.Lock()
	defer modeMu.Unlock()
	if mode == ModeAutopilot && by != "dashboard" {
		return errors.New("autopilot can be turned on only from the dashboard")
	}
	if mode != ModeObserve && mode != ModeAssist && mode != ModeAutopilot {
		return errors.New("unknown mode " + mode)
	}
	cur := d.State.Mode()
	b, _ := json.Marshal(mode)
	if err := d.DB.SetSetting(ctx, "mode", string(b), d.Now().UnixMilli()); err != nil {
		return err
	}
	if cur.Mode == ModePaused { // stay paused; only the remembered mode changes
		cur.Previous = mode
		d.State.SetMode(cur)
		return nil
	}
	d.State.SetMode(state.Mode{Mode: mode, Previous: cur.Mode, By: by})
	return nil
}

// Pause turns on the kill switch from any channel (POL-06, U11).
func Pause(ctx context.Context, d Deps, by string) error {
	modeMu.Lock()
	defer modeMu.Unlock()
	cur := d.State.Mode()
	if cur.Mode == ModePaused {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"since": d.Now().UnixMilli(), "by": by, "prev_mode": cur.Mode})
	if err := d.DB.SetSetting(ctx, "paused", string(b), d.Now().UnixMilli()); err != nil {
		return err
	}
	d.State.SetMode(state.Mode{Mode: ModePaused, Previous: cur.Mode, By: by, PausedBy: &by})
	return nil
}

// Resume clears the kill switch. Only the dashboard and Discord may resume (POL-06).
func Resume(ctx context.Context, d Deps, by string) error {
	modeMu.Lock()
	defer modeMu.Unlock()
	if by != "dashboard" && by != "discord" {
		return errors.New("resume only from the dashboard or Discord")
	}
	cur := d.State.Mode()
	if cur.Mode != ModePaused {
		return nil
	}
	if err := d.DB.DeleteSetting(ctx, "paused"); err != nil {
		return err
	}
	if err := os.Remove(d.Paths.Pause); err != nil && !os.IsNotExist(err) {
		return err
	}
	prev := cur.Previous
	if prev == "" || prev == ModePaused {
		prev = ModeAssist
	}
	d.State.SetMode(state.Mode{Mode: prev, Previous: ModePaused, By: by})
	return nil
}

// Paused reports whether the kill switch is on.
func Paused(d Deps) bool { return d.State.Mode().Mode == ModePaused }
