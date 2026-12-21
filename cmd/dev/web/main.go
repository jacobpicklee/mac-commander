// Command web is a manual test helper: it calls web.ResetPassphrase against MC_ROOT, the way
// `commanderd reset-passphrase` will.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/store"
	"maccommander/internal/web"
)

func main() {
	p, err := paths.Default()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg, _, err := config.Load(p.Config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, p.DB)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer db.Close()
	url, err := web.ResetPassphrase(ctx, app.Deps{Cfg: cfg, Paths: p, DB: db, Now: time.Now})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(url)
}
