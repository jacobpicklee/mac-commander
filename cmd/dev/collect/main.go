// Command collect runs only the metric sampler, wired like commanderd, for manual checks:
// RSS at background and live cadence, tick cost and observed values. Use MC_ROOT.
//
//	MC_ROOT=/tmp/x/root go run ./cmd/dev/collect -live -print 10s
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/collect"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

func main() {
	live := flag.Bool("live", false, "hold one dashboard viewer (live cadence)")
	every := flag.Duration("print", 0, "print the latest metrics this often")
	flag.Parse()
	if os.Getenv("MC_ROOT") == "" {
		fmt.Fprintln(os.Stderr, "set MC_ROOT")
		os.Exit(2)
	}
	debug.SetMemoryLimit(24 << 20)
	p, err := paths.Default()
	must(err)
	must(p.Ensure())
	cfg, _, err := config.Load(p.Config)
	must(err)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	db, err := store.Open(ctx, p.DB)
	must(err)
	defer db.Close()
	b := bus.New("dev")
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b), Log: log, BootID: "dev", Now: time.Now}
	s, err := collect.New(d)
	must(err)
	if *live {
		done := d.State.AddViewer()
		defer done()
	}
	if *every > 0 {
		go func() {
			t := time.NewTicker(*every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if m := d.State.Metrics(); m != nil {
						j, _ := json.Marshal(m)
						fmt.Println(string(j))
					}
				}
			}
		}()
	}
	must(s.Run(ctx))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
