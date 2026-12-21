// commanderd is the Mac Commander daemon (docs/SPEC.md §4).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/actions/ops"
	"maccommander/internal/app"
	"maccommander/internal/brain"
	"maccommander/internal/bus"
	"maccommander/internal/collect"
	"maccommander/internal/config"
	"maccommander/internal/discord"
	"maccommander/internal/inventory"
	"maccommander/internal/maint"
	"maccommander/internal/paths"
	"maccommander/internal/protected"
	"maccommander/internal/state"
	"maccommander/internal/storage"
	"maccommander/internal/store"
	"maccommander/internal/web"
)

const usage = `usage:
  commanderd [run] [-v]                   run the daemon
  commanderd version
  commanderd setup-link                   before the first passphrase: print and open a working setup link
  commanderd reset-passphrase             forget the dashboard passphrase; prints a new setup link
  commanderd discord import-token [--delete] [path]
                                          store the bot token (default ~/token) in the Keychain
`

func main() {
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		if err := subcommand(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "commanderd:", err)
			os.Exit(1)
		}
		return
	}
	verbose := flag.Bool("v", false, "debug logging to stderr")
	flag.Parse()
	if err := run(*verbose); err != nil {
		fmt.Fprintln(os.Stderr, "commanderd:", err)
		os.Exit(1)
	}
}

func run(verbose bool) error {
	// NFR-01: the daemon's ceiling is 40 MB. The Go heap gets a soft limit well under it;
	// SQLite's C heap has its own hard limit (store pragmas).
	debug.SetMemoryLimit(24 << 20)
	startPprof()

	p, err := paths.Default()
	if err != nil {
		return err
	}
	if err := p.Ensure(); err != nil {
		return err
	}
	log, closeLog, err := openLog(p, verbose)
	if err != nil {
		return err
	}
	defer closeLog()

	cfg, warns, err := config.Load(p.Config)
	if err != nil {
		return err
	}
	for _, w := range warns {
		log.Warn("config", "key", w.Key, "msg", w.Message)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	db, err := store.Open(ctx, p.DB)
	if err != nil {
		return err
	}
	defer db.Close()

	bootID := randomHex(8)
	b := bus.New(bootID)
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b), Log: log, BootID: bootID, Now: time.Now}

	mode, err := app.LoadMode(ctx, d)
	if err != nil {
		return err
	}
	d.State.SetMode(mode)
	log.Info("starting", "version", app.Version, "mode", mode.Mode, "root", p.Root)

	// Providers first, then the consumers that read from them.
	sampler, err := collect.New(d)
	if err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	inv, err := inventory.New(d)
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	stor, err := storage.New(d)
	if err != nil {
		return fmt.Errorf("storage: %w", err)
	}
	d.Metrics, d.Inventory, d.Storage = sampler, inv, stor

	// M4: the protected set, then the action I/O layer and the executor. The executor feeds
	// approval results to the brain, which is built after it, so its event sink binds late.
	prot, err := protected.New(d)
	if err != nil {
		return fmt.Errorf("protected: %w", err)
	}
	d.Protected = prot
	opset, err := ops.New(d, ops.Options{})
	if err != nil {
		return fmt.Errorf("ops: %w", err)
	}
	events := &lateEvents{}
	d.Events = events
	acts, err := actions.New(d, opset, nil)
	if err != nil {
		return fmt.Errorf("actions: %w", err)
	}
	d.Actions = acts

	br, err := brain.New(d)
	if err != nil {
		return fmt.Errorf("brain: %w", err)
	}
	events.bind(br)
	srv, err := web.New(d, br)
	if err != nil {
		return fmt.Errorf("web: %w", err)
	}
	bot, err := discord.New(d, br)
	if err != nil {
		return fmt.Errorf("discord: %w", err)
	}
	mt, err := maint.New(d)
	if err != nil {
		return fmt.Errorf("maint: %w", err)
	}

	type component struct {
		name string
		run  func(context.Context) error
		// critical components stop the daemon when they fail; others are logged and restarted.
		critical bool
	}
	comps := []component{
		{"collect", sampler.Run, true},
		{"web", srv.Run, true},
		{"protected", prot.Run, false},
		{"actions", acts.Run, true},
		{"brain", br.Run, false},
		{"inventory", inv.Run, false},
		{"storage", stor.Run, false},
		{"discord", bot.Run, false},
		{"maint", mt.Run, false},
		{"pausefile", func(ctx context.Context) error { return watchPauseFile(ctx, d) }, false},
	}

	errc := make(chan error, len(comps))
	var wg sync.WaitGroup
	for _, c := range comps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			backoff := time.Second
			for {
				err := safeRun(ctx, c.run)
				if ctx.Err() != nil {
					return
				}
				if c.critical {
					errc <- fmt.Errorf("%s: %w", c.name, err)
					return
				}
				log.Error("component stopped; restarting", "component", c.name, "err", err, "in", backoff)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, 5*time.Minute)
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		cancel()
	}
	wg.Wait()
	log.Info("stopped", "err", runErr)
	return runErr
}

// cliDeps opens the real data folder for a one-shot subcommand. The daemon may be running:
// both use the same database, and settings writes are single statements.
func cliDeps(ctx context.Context) (app.Deps, func(), error) {
	p, err := paths.Default()
	if err != nil {
		return app.Deps{}, nil, err
	}
	if err := p.Ensure(); err != nil {
		return app.Deps{}, nil, err
	}
	cfg, _, err := config.Load(p.Config)
	if err != nil {
		return app.Deps{}, nil, err
	}
	db, err := store.Open(ctx, p.DB)
	if err != nil {
		return app.Deps{}, nil, err
	}
	b := bus.New(randomHex(8))
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now}
	return d, func() { db.Close() }, nil
}

func subcommand(args []string) error {
	ctx := context.Background()
	switch args[0] {
	case "run": // what the LaunchAgent passes (helper.md §8.1)
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		verbose := fs.Bool("v", false, "debug logging to stderr")
		_ = fs.Parse(args[1:])
		return run(*verbose)
	case "version":
		fmt.Println("commanderd", app.Version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "setup-link":
		d, done, err := cliDeps(ctx)
		if err != nil {
			return err
		}
		defer done()
		u, exp, err := web.SetupLink(ctx, d)
		if err != nil {
			return err
		}
		fmt.Printf("Open this link on this Mac to set the dashboard passphrase (valid until %s):\n%s\n", exp.Format("15:04"), u)
		if len(args) < 2 || args[1] != "--no-open" {
			_ = exec.Command("/usr/bin/open", u).Run()
		}
		return nil
	case "reset-passphrase":
		d, done, err := cliDeps(ctx)
		if err != nil {
			return err
		}
		defer done()
		u, err := web.ResetPassphrase(ctx, d)
		if err != nil {
			return err
		}
		fmt.Println("Passphrase cleared. Open this link on this Mac to set a new one:")
		fmt.Println(u)
		return nil
	case "discord":
		if len(args) < 2 || args[1] != "import-token" {
			return errors.New(usage)
		}
		del := false
		path := ""
		for _, a := range args[2:] {
			if a == "--delete" {
				del = true
			} else {
				path = a
			}
		}
		if path == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			path = home + "/token"
		}
		if err := discord.ImportToken(ctx, path, del); err != nil {
			return err
		}
		if del {
			fmt.Println("Token stored in the Keychain and", path, "deleted.")
		} else {
			fmt.Println("Token stored in the Keychain. You can now delete", path)
		}
		return nil
	}
	return errors.New(usage)
}

// safeRun turns a panic in a component into an error so one bad component cannot take
// the daemon down.
func safeRun(ctx context.Context, f func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	err = f(ctx)
	if err == nil && ctx.Err() == nil {
		err = errors.New("returned without error")
	}
	return err
}

// watchPauseFile turns the kill switch on when ~/…/MacCommander/PAUSE appears (POL-06).
func watchPauseFile(ctx context.Context, d app.Deps) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if _, err := os.Stat(d.Paths.Pause); err == nil && !app.Paused(d) {
				if err := app.Pause(ctx, d, "file"); err != nil {
					d.Log.Error("pause", "err", err)
				}
			}
		}
	}
}

func openLog(p paths.Paths, verbose bool) (*slog.Logger, func(), error) {
	f, err := openRotating(p.Logs+"/commanderd.log", 5<<20, 5)
	if err != nil {
		return nil, nil, err
	}
	var w io.Writer = f
	level := slog.LevelInfo
	if verbose {
		w = io.MultiWriter(f, os.Stderr)
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})), func() { f.Close() }, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// lateEvents forwards approval results to the brain once it exists (policy.md §4.7). Until
// then, and if the brain is never built, events are dropped with ErrUnavailable; the
// executor keeps the result in the journal either way.
type lateEvents struct{ sink atomic.Pointer[app.EventSink] }

func (l *lateEvents) bind(s app.EventSink) { l.sink.Store(&s) }

func (l *lateEvents) DeliverEvent(ctx context.Context, sessionID, kind string, body any) error {
	if p := l.sink.Load(); p != nil {
		return (*p).DeliverEvent(ctx, sessionID, kind, body)
	}
	return app.ErrUnavailable
}
