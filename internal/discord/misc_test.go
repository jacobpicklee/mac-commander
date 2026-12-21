package discord

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"maccommander/internal/bus"
	"maccommander/internal/state"
)

func TestImportTokenFlow(t *testing.T) {
	tok := strings.Repeat("a", 24) + "." + strings.Repeat("b", 6) + "." + strings.Repeat("c", 30)
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "token")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var stored []byte
	set := func(v []byte) error { stored = append([]byte(nil), v...); return nil }
	get := func() ([]byte, error) { return append([]byte(nil), stored...), nil }
	ctx := context.Background()

	p := write("  " + tok + "\n")
	if err := importToken(ctx, p, false, set, get); err != nil || string(stored) != tok {
		t.Fatalf("import: %v stored=%q", err, stored)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("the file was deleted without deleteSource")
	}
	if err := importToken(ctx, p, true, set, get); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Error("the file was not deleted")
	}
	// The Keychain write fails: the file stays, and the error does not hold the token.
	p = write(tok)
	err := importToken(ctx, p, true, func([]byte) error { return errors.New("boom " + tok) }, get)
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Errorf("err = %v", err)
	}
	if _, e := os.Stat(p); e != nil {
		t.Error("the file was deleted after a failed write")
	}
	// A read-back mismatch keeps the file.
	if err := importToken(ctx, p, true, set, func() ([]byte, error) { return []byte("other"), nil }); err == nil {
		t.Error("mismatch accepted")
	}
	if _, e := os.Stat(p); e != nil {
		t.Error("the file was deleted after a mismatch")
	}
	for _, bad := range []string{"", "short", strings.Repeat("x y ", 20)} {
		if err := importToken(ctx, write(bad), true, set, get); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := importToken(ctx, filepath.Join(dir, "missing"), false, set, get); err == nil {
		t.Error("missing file accepted")
	}
}

func TestDiscordStatusState(t *testing.T) {
	b := bus.New("x")
	s := state.New(b)
	if got := s.Discord(); got.State != "disabled" {
		t.Errorf("default = %+v", got)
	}
	sub, _, _ := b.Subscribe(4, 0, func(t string) bool { return t == "discord" })
	s.SetDiscord(state.DiscordStatus{State: "ready", Channel: "mac-commander", Owner: "jacobpickle", SentThisHour: 2, MaxPerHour: 6, LastReconnect: "2026-12-21T09:00:00Z"})
	if got := s.Discord(); got.State != "ready" || got.SentThisHour != 2 {
		t.Errorf("got %+v", got)
	}
	ev := <-sub.C
	var m map[string]any
	_ = json.Unmarshal(ev.Data, &m)
	for _, k := range []string{"state", "channel", "owner", "last_reconnect", "sent_this_hour", "max_per_hour"} {
		if _, ok := m[k]; !ok {
			t.Errorf("JSON has no %q: %v", k, m)
		}
	}
	if _, ok := m["fatal"]; ok {
		t.Error("fatal should be omitted when empty")
	}
}
