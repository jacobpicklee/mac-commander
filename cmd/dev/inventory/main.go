// Command inventory is a manual run of internal/inventory and internal/storage against the
// real machine. It is read-only: the database lives under MC_ROOT, and nothing is deleted.
//
//	MC_ROOT=/some/scratch/root go run ./cmd/dev/inventory [-only inv|leftovers|storage]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/inventory"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/storage"
	"maccommander/internal/store"
)

func rss() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Maxrss) / (1 << 20) // bytes on Darwin
}

func main() {
	only := flag.String("only", "", "inv | leftovers | storage")
	full := flag.Bool("full", true, "force fresh storage measurements")
	skipTCC := flag.Bool("skip-tcc", true, "skip probes that can raise a consent prompt (Downloads)")
	flag.Parse()
	ctx := context.Background()
	p, err := paths.Default()
	must(err)
	must(p.Ensure())
	cfg := config.Defaults()
	db, err := store.Open(ctx, p.DB)
	must(err)
	defer db.Close()
	b := bus.New("dev")
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b), Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl()})), BootID: "dev", Now: time.Now}
	inv, err := inventory.New(d)
	must(err)
	stor, err := storage.New(d)
	must(err)
	stor.SkipProtectedFolders = *skipTCC

	if *only == "" || *only == "inv" {
		t0 := time.Now()
		for _, s := range inv.Sections() {
			if s == "leftovers" {
				continue
			}
			t := time.Now()
			must(inv.CollectNow(ctx, s))
			raw, err := inv.Section(ctx, s)
			must(err)
			var doc struct {
				Status      string            `json:"status"`
				Unavailable map[string]string `json:"unavailable"`
				Items       []json.RawMessage `json:"items"`
			}
			must(json.Unmarshal(raw, &doc))
			fmt.Printf("%-11s %-12s items=%-4d %6.2fs %s\n", s, doc.Status, len(doc.Items), time.Since(t).Seconds(), doc.Unavailable["needs"])
		}
		fmt.Printf("inventory pass (no leftovers): %.1fs  peak RSS %.1f MB\n", time.Since(t0).Seconds(), rss())
	}
	if *only == "" || *only == "leftovers" {
		t := time.Now()
		must(inv.CollectNow(ctx, "leftovers"))
		ls, err := inv.Leftovers(ctx, true)
		must(err)
		fmt.Printf("leftovers: %d in %.1fs, peak RSS %.1f MB\n", len(ls), time.Since(t).Seconds(), rss())
		for _, l := range ls {
			fmt.Printf("  %-6s %-13s score=%-2d %8.2f MB  owner=%-34s regen=%v user=%v priv=%v paths=%d\n", l.Confidence, l.Kind, l.Score, float64(l.Bytes)/1e6, l.Owner, l.Regenerable, l.UserData, l.Privileged, len(l.Paths))
		}
	}
	if *only == "" || *only == "storage" {
		t := time.Now()
		_, err := stor.Scan(ctx, *full)
		must(err)
		fmt.Printf("storage scan: %.1fs, peak RSS %.1f MB\n", time.Since(t).Seconds(), rss())
		raw, err := stor.Overview(ctx)
		must(err)
		var ov struct {
			Volumes []struct {
				Name        string `json:"name"`
				Total, Free int64
				UsedPct     int `json:"used_pct"`
			} `json:"volumes"`
			Reclaimable []struct {
				ID          string `json:"id"`
				Bytes       int64
				Items       int
				Tier        *string
				Unavailable string
			} `json:"reclaimable"`
		}
		must(json.Unmarshal(raw, &ov))
		for _, v := range ov.Volumes {
			fmt.Printf("  volume %s total=%.1fGB free=%.1fGB used=%d%%\n", v.Name, float64(v.Total)/1e9, float64(v.Free)/1e9, v.UsedPct)
		}
		for _, r := range ov.Reclaimable {
			tier := "-"
			if r.Tier != nil {
				tier = *r.Tier
			}
			fmt.Printf("  %-26s %9.2f MB  items=%-3d %s %s\n", r.ID, float64(r.Bytes)/1e6, r.Items, tier, r.Unavailable)
		}
	}
	ch, _ := inv.Changes(ctx, 0, 20)
	fmt.Println("changes:", string(ch))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func lvl() slog.Level {
	if os.Getenv("MC_DEBUG") != "" {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}
