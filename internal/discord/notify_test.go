package discord

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func incEvent(id, display, state, sev, title, line string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"incident": map[string]any{"id": id, "display_id": display, "state": state, "severity": sev, "title": title},
		"event":    map[string]any{"text": line}})
	return b
}

func newNotifyBot(t *testing.T) (*Bot, *world) {
	w := newWorld(t)
	d := newDeps(t)
	d.Cfg.Discord.MaxPerHour = 2
	b := readyBot(t, w, d, &fakeBrain{}, cmdChan)
	return b, w
}

func queued(b *Bot) int {
	var n int
	_ = b.d.DB.R.QueryRow(`SELECT count(*) FROM notification_queue`).Scan(&n)
	return n
}

func TestNotifyBudgetHoldsTheThirdWarn(t *testing.T) {
	b, w := newNotifyBot(t)
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		b.nt.onIncident(ctx, incEvent(fmt.Sprintf("inc_%d", i), fmt.Sprintf("INC-%04d", i), "open", "warn", fmt.Sprintf("Problem %d", i), "found"))
	}
	var alerts, overflow int
	for _, c := range w.callsOf("POST", "/channels/"+cmdChan+"/messages") {
		if strings.Count(c.Path, "/") != 3 {
			continue
		}
		s := string(c.Body)
		switch {
		case strings.Contains(s, `"embeds"`):
			alerts++
			if strings.Contains(s, "<@") {
				t.Error("a warn must not mention the owner")
			}
		case strings.Contains(s, "holding further alerts"):
			overflow++
		}
	}
	if alerts != 2 || overflow != 1 || queued(b) != 1 {
		t.Errorf("alerts=%d overflow=%d queued=%d, want 2/1/1", alerts, overflow, queued(b))
	}
	if b.nt.sentThisHour() != 2 {
		t.Errorf("sent this hour = %d", b.nt.sentThisHour())
	}
	// A fourth warn: still held, but the overflow notice is sent once per hour only.
	b.nt.onIncident(ctx, incEvent("inc_4", "INC-0004", "open", "warn", "Problem 4", ""))
	if queued(b) != 2 {
		t.Errorf("queued = %d", queued(b))
	}
	n := 0
	for _, p := range w.posted(cmdChan) {
		if strings.Contains(p, "holding further alerts") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("overflow notices = %d", n)
	}
	b.publishStatus()
	if st := b.d.State.Discord(); st.SentThisHour != 2 || st.MaxPerHour != 2 {
		t.Errorf("status = %+v", st)
	}
}

func TestNotifyCritMentionsOwnerAndBypassesBudget(t *testing.T) {
	b, w := newNotifyBot(t)
	ctx := context.Background()
	for i := 1; i <= 2; i++ { // use up the cap
		b.nt.onIncident(ctx, incEvent(fmt.Sprintf("inc_w%d", i), "INC-1", "open", "warn", "w", ""))
	}
	const incID = "inc_01JH6V0Z3K2M9T4V7XN5B0CDEF"
	if _, err := b.d.DB.W.Exec(`INSERT INTO incidents (id, number, kind, dedup_key, severity, state, title, opened_at, updated_at, last_seen_at)
		VALUES (?, 42, 'low_disk', 'low_disk:x', 'crit', 'open', 'Disk almost full', 1, 1, 1)`, incID); err != nil {
		t.Fatal(err)
	}
	b.nt.onIncident(ctx, incEvent(incID, "INC-0042", "open", "crit", "Disk almost full", "9.6 GB free"))
	var crit *recCall
	for _, c := range w.callsOf("POST", "/channels/"+cmdChan+"/messages") {
		if strings.Count(c.Path, "/") == 3 && strings.Contains(string(c.Body), "Disk almost full") {
			cc := c
			crit = &cc
		}
	}
	if crit == nil {
		t.Fatal("critical alert not posted at the cap")
	}
	var m struct {
		Content string          `json:"content"`
		Allowed AllowedMentions `json:"allowed_mentions"`
		Embeds  []Embed         `json:"embeds"`
	}
	_ = json.Unmarshal(crit.Body, &m)
	if !strings.HasPrefix(m.Content, "<@"+tOwner+">") || len(m.Allowed.Users) != 1 || m.Allowed.Users[0] != tOwner || len(m.Allowed.Parse) != 0 {
		t.Errorf("content=%q allowed=%+v", m.Content, m.Allowed)
	}
	if m.Embeds[0].Color != colorCrit || !strings.HasPrefix(m.Embeds[0].Title, "INC-0042") {
		t.Errorf("embed = %+v", m.Embeds[0])
	}
	if b.nt.sentThisHour() != 2 {
		t.Error("a critical alert counts against the hourly cap")
	}
	// Thread started from the alert, owner added.
	if len(w.callsOf("POST", "/channels/"+cmdChan+"/messages/")) == 0 || len(w.callsOf("PUT", "/channels/")) == 0 {
		t.Error("no incident thread was started")
	}
	if _, ok := b.threadForIncident(ctx, incID); !ok {
		t.Error("the thread is not recorded in discord_threads")
	}
}

func TestNotifyQuietHoursHoldWarnButNotCrit(t *testing.T) {
	b, w := newNotifyBot(t)
	b.d.Cfg.Discord.MaxPerHour = 6
	ctx := context.Background()
	now := time.Now().Local()
	b.d.Cfg.General.QuietHours = fmt.Sprintf("%02d:%02d-%02d:%02d", now.Add(-time.Hour).Hour(), 0, now.Add(2*time.Hour).Hour(), 0)
	if !b.nt.isQuiet() {
		t.Skip("quiet window math around midnight; covered by TestQuietHours")
	}
	b.nt.onIncident(ctx, incEvent("inc_q1", "INC-1", "open", "warn", "quiet warn", ""))
	b.nt.onIncident(ctx, incEvent("inc_q2", "INC-2", "open", "crit", "loud crit", ""))
	posted := strings.Join(allBodies(w), "\n")
	if strings.Contains(posted, "quiet warn") || !strings.Contains(posted, "loud crit") || queued(b) != 1 {
		t.Errorf("queued=%d; warn held, crit passes", queued(b))
	}
	// Quiet hours end: the queue goes out as one message.
	b.d.Cfg.General.QuietHours = "off"
	b.nt.flushQueue(ctx)
	if queued(b) != 0 {
		t.Errorf("queue not flushed: %d", queued(b))
	}
	var held []string
	for _, p := range w.posted(cmdChan) {
		if strings.HasPrefix(p, "Held back") {
			held = append(held, p)
		}
	}
	if len(held) != 1 || !strings.Contains(held[0], "quiet warn") {
		t.Errorf("held-back messages = %q", held)
	}
}

func TestNotifyDedupeAndInfoIgnored(t *testing.T) {
	b, w := newNotifyBot(t)
	ctx := context.Background()
	toast := func(level, text string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"id": "t_1", "level": level, "text": text})
		return raw
	}
	b.nt.onToast(ctx, toast("warn", "Swap is high"))
	b.nt.onToast(ctx, toast("warn", "Swap is high"))
	b.nt.onToast(ctx, toast("ok", "Saved"))
	b.nt.onToast(ctx, toast("info", "FYI"))
	b.nt.onIncident(ctx, incEvent("inc_i", "INC-9", "open", "info", "just info", ""))
	if n := len(w.posted(cmdChan)); n != 1 {
		t.Errorf("posts = %d, want 1 (dedupe, info stays on the dashboard)", n)
	}
}

func TestNotifyUpdatesAlertInPlaceAndArchivesOnResolve(t *testing.T) {
	b, w := newNotifyBot(t)
	ctx := context.Background()
	b.nt.onIncident(ctx, incEvent("inc_u", "INC-0007", "open", "warn", "Low disk", ""))
	posts := len(w.callsOf("POST", "/channels/"+cmdChan+"/messages"))
	b.nt.onIncident(ctx, incEvent("inc_u", "INC-0007", "acting", "warn", "Low disk", "acting"))
	b.nt.onIncident(ctx, incEvent("inc_u", "INC-0007", "resolved", "warn", "Low disk", "Resolved, freed 20 GB"))
	if got := len(w.callsOf("POST", "/channels/"+cmdChan+"/messages")); got != posts {
		t.Errorf("a state change posted a new alert (%d -> %d)", posts, got)
	}
	edits := w.callsOf("PATCH", "/channels/")
	var sawGreen, renamed bool
	for _, c := range edits {
		s := string(c.Body)
		if strings.Contains(s, fmt.Sprint(colorResolved)) {
			sawGreen = true
		}
		if strings.Contains(s, "✓ INC-0007") && strings.Contains(s, `"archived":true`) {
			renamed = true
		}
	}
	if !sawGreen || !renamed {
		t.Errorf("green edit=%v rename+archive=%v", sawGreen, renamed)
	}
	// A reply for a resolved incident does not re-open the alert.
	n := len(w.calls)
	b.nt.onIncident(ctx, incEvent("inc_u", "INC-0007", "resolved", "warn", "Low disk", "again"))
	if len(w.calls) != n {
		t.Error("a closed alert was edited again")
	}
}

func TestNotifyCritHeldWhenNotConnectedAndDelivered(t *testing.T) {
	b, w := newNotifyBot(t)
	ctx := context.Background()
	b.mu.Lock()
	b.ready = false
	b.mu.Unlock()
	b.nt.onIncident(ctx, incEvent("inc_d", "INC-5", "open", "crit", "Offline crit", ""))
	if queued(b) != 1 || len(w.posted(cmdChan)) != 0 {
		t.Fatalf("queued=%d posted=%v", queued(b), w.posted(cmdChan))
	}
	b.mu.Lock()
	b.ready = true
	b.mu.Unlock()
	b.nt.flushQueue(ctx)
	if queued(b) != 0 || !strings.Contains(strings.Join(allBodies(w), ""), "Offline crit") {
		t.Errorf("queued=%d", queued(b))
	}
}
