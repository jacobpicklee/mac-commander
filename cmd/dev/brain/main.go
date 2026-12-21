// Command brain is a development harness: the real brain Manager (CLI backend, MCP server,
// tools, audit) with a fake metrics source, driven by one owner message from the command
// line. It never touches the real data folder: MC_ROOT is required.
//
//	MC_ROOT=/tmp/x go run ./cmd/dev/brain "Call system_snapshot and tell me free disk in one sentence."
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/brain"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

type fakeMetrics struct{}

func (fakeMetrics) Series(ctx context.Context, id string, rng, step time.Duration) (app.Series, error) {
	return app.Series{ID: id, T0: float64(time.Now().Add(-rng).Unix()), Step: rng.Seconds()}, nil
}
func (fakeMetrics) SeriesIDs() []string { return []string{"cpu", "disk_free"} }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "brain:", err)
		os.Exit(1)
	}
}

func run() error {
	if os.Getenv("MC_ROOT") == "" || len(os.Args) < 2 {
		return fmt.Errorf("usage: MC_ROOT=<scratch> brain <message>")
	}
	p, err := paths.Default()
	if err != nil {
		return err
	}
	if err := p.Ensure(); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg, _, err := config.Load(p.Config)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	db, err := store.Open(ctx, p.DB)
	if err != nil {
		return err
	}
	defer db.Close()
	b := bus.New("dev")
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b), Log: log, BootID: "dev", Now: time.Now}
	mode, err := app.LoadMode(ctx, d)
	if err != nil {
		return err
	}
	d.State.SetMode(mode)
	var m state.Metrics
	m.T = float64(time.Now().Unix())
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		m.Disk.Free = st.Bavail * uint64(st.Bsize)
		m.Disk.Total = st.Blocks * uint64(st.Bsize)
	}
	m.CPU.Total, m.Mem.Pressure, m.Thermal = 9.5, "normal", "nominal"
	d.State.SetMetrics(m)
	d.Metrics = fakeMetrics{}

	br, err := brain.New(d)
	if err != nil {
		return err
	}
	sub, _, _ := b.Subscribe(1024, 0, nil)
	done := make(chan error, 1)
	go func() { done <- br.Run(ctx) }()

	if _, err := br.Send(ctx, app.OwnerMessage{Channel: "dashboard", Text: os.Args[1]}); err != nil {
		return err
	}
	deadline := time.After(3 * time.Minute)
	var userID string
	var stopped bool
	var stopAt time.Time
loop:
	for {
		select {
		case ev := <-sub.C:
			switch ev.Type {
			case "chat.delta":
				continue
			case "chat.message":
				var x struct{ Message struct{ ID, Role string } }
				_ = json.Unmarshal(ev.Data, &x)
				if x.Message.Role == "owner" && userID == "" {
					userID = x.Message.ID
				}
			}
			fmt.Printf("EVENT %s %s\n", ev.Type, ev.Data)
			if ev.Type == "activity" && os.Getenv("MC_DEV_STOP") != "" && !stopped {
				stopped = true
				stopAt = time.Now()
				fmt.Println("STOP requested")
				_ = br.Stop(ctx, "owner")
			}
			if ev.Type == "chat.done" && stopped {
				fmt.Printf("STOP took %s\n", time.Since(stopAt).Round(time.Millisecond))
			}
			if ev.Type == "chat.done" {
				break loop
			}
		case <-deadline:
			fmt.Println("TIMEOUT")
			break loop
		case <-ctx.Done():
			break loop
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		fmt.Println("manager did not stop in 10 s")
	}
	v, err := audit.Verify(context.Background(), db.R)
	fmt.Printf("AUDIT ok=%v rows=%d problem=%q err=%v\n", v.OK, v.Rows, v.Problem, err)
	return nil
}
