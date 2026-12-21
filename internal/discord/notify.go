package discord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"maccommander/internal/bus"
)

// Alerts and the notification budget (discord.md §7.2, §9.1).
//
//	crit  channel message + thread, mentions the owner, exempt from the hourly cap and quiet hours
//	warn  channel message + thread, no mention, counts against max_per_hour, held in quiet hours
//	info  dashboard only

const (
	dedupeWindow  = 6 * time.Hour
	critHourlyCap = 12
	maxKnownAlert = 64
)

type notice struct {
	key        string // dedupe key, '<id>:<severity>'
	severity   string // warn | crit
	title      string
	body       string
	incidentID string
	displayID  string
}

type alertMsg struct {
	channel, msg, thread string
	sev, title, display  string
	closed               bool
}

type notifier struct {
	b        *Bot
	known    map[string]*alertMsg // incident id -> alert message (bounded)
	order    []string
	overflow time.Time
}

func newNotifier(b *Bot) *notifier {
	return &notifier{b: b, known: map[string]*alertMsg{}}
}

func (n *notifier) run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for ctx.Err() == nil {
		sub, _, _ := n.b.d.Bus.Subscribe(64, 0, func(t string) bool { return t == "incident" || t == "toast" })
		n.loop(ctx, sub, tick.C)
		n.b.d.Bus.Unsubscribe(sub)
	}
}

func (n *notifier) loop(ctx context.Context, sub *bus.Sub, tick <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			n.flushQueue(ctx)
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						n.b.log.Error("discord.notify_panic", "panic", fmt.Sprint(r))
					}
				}()
				switch ev.Type {
				case "incident":
					n.onIncident(ctx, ev.Data)
				case "toast":
					n.onToast(ctx, ev.Data)
				}
			}()
		}
	}
}

func normSev(s string) string {
	switch strings.ToLower(s) {
	case "crit", "critical":
		return "crit"
	case "warn", "warning":
		return "warn"
	}
	return "info"
}

func (n *notifier) onIncident(ctx context.Context, data json.RawMessage) {
	// the wire names are lower-case snake_case
	var w struct {
		Incident struct {
			ID        string `json:"id"`
			DisplayID string `json:"display_id"`
			State     string `json:"state"`
			Severity  string `json:"severity"`
			Title     string `json:"title"`
		} `json:"incident"`
		Event struct {
			Text string `json:"text"`
		} `json:"event"`
	}
	if json.Unmarshal(data, &w) != nil || w.Incident.ID == "" {
		return
	}
	inc, sev := w.Incident, normSev(w.Incident.Severity)
	closed := inc.State == "resolved" || inc.State == "dismissed"
	if am := n.lookup(ctx, inc.ID); am != nil {
		n.update(ctx, am, inc.State, sev, w.Event.Text, closed)
		return
	}
	if closed || sev == "info" || inc.State == "snoozed" {
		return // info goes to the dashboard and the digest only
	}
	n.notify(ctx, notice{key: inc.ID + ":" + sev, severity: sev, title: inc.Title, body: w.Event.Text,
		incidentID: inc.ID, displayID: inc.DisplayID})
}

func (n *notifier) onToast(ctx context.Context, data json.RawMessage) {
	var t struct {
		Level      string `json:"level"`
		Text       string `json:"text"`
		Notice     string `json:"notice"`
		ApprovalID string `json:"approval_id"`
	}
	if json.Unmarshal(data, &t) != nil || t.Text == "" {
		return
	}
	if t.Notice == "sudo_wrong_password" && t.ApprovalID != "" {
		return // shown on the approval's card instead (approvalMgr.onExecutorToast)
	}
	sev := normSev(t.Level)
	if sev == "info" {
		return
	}
	sum := sha256.Sum256([]byte(t.Text))
	n.notify(ctx, notice{key: "toast:" + hex.EncodeToString(sum[:6]) + ":" + sev, severity: sev, title: t.Text})
}

// ---- budget ------------------------------------------------------------------------------

func (n *notifier) countSince(q string, since time.Time, args ...any) int {
	var c int
	_ = n.b.d.DB.R.QueryRow(q, append([]any{since.UnixMilli()}, args...)...).Scan(&c)
	return c
}

// sentThisHour counts notifications that count against max_per_hour.
func (n *notifier) sentThisHour() int {
	return n.countSince(`SELECT count(*) FROM notification_log WHERE counted = 1 AND at > ?`, n.b.d.Now().Add(-time.Hour))
}

func (n *notifier) critThisHour() int {
	return n.countSince(`SELECT count(*) FROM notification_log WHERE severity = 'crit' AND at > ?`, n.b.d.Now().Add(-time.Hour))
}

func (n *notifier) isDuplicate(key string) bool {
	return n.countSince(`SELECT count(*) FROM notification_log WHERE at > ? AND key = ?`, n.b.d.Now().Add(-dedupeWindow), key) > 0
}

func (n *notifier) logSent(ctx context.Context, nt notice, counted bool) {
	c := 0
	if counted {
		c = 1
	}
	var inc any
	if nt.incidentID != "" {
		inc = nt.incidentID
	}
	exec := func(inc any) error {
		_, err := n.b.d.DB.W.ExecContext(ctx, `INSERT INTO notification_log (at, key, severity, incident_id, counted) VALUES (?, ?, ?, ?, ?)`,
			n.b.d.Now().UnixMilli(), nt.key, nt.severity, inc, c)
		return err
	}
	if err := exec(inc); err != nil && inc != nil {
		_ = exec(nil) // the incident row may not exist (foreign key)
	}
}

func (n *notifier) enqueue(ctx context.Context, nt notice) {
	text := nt.title
	if nt.displayID != "" {
		text = nt.displayID + " " + text
	}
	var inc any
	if nt.incidentID != "" {
		inc = nt.incidentID
	}
	_, err := n.b.d.DB.W.ExecContext(ctx, `INSERT INTO notification_queue (at, severity, key, text, incident_id) VALUES (?, ?, ?, ?, ?)`,
		n.b.d.Now().UnixMilli(), nt.severity, nt.key, truncate(text, 300), inc)
	if err != nil && inc != nil {
		_, _ = n.b.d.DB.W.ExecContext(ctx, `INSERT INTO notification_queue (at, severity, key, text, incident_id) VALUES (?, ?, ?, ?, NULL)`,
			n.b.d.Now().UnixMilli(), nt.severity, nt.key, truncate(text, 300))
	}
}

func (n *notifier) connected() bool {
	n.b.mu.RLock()
	defer n.b.mu.RUnlock()
	return n.b.ready && n.b.gwState == "ready"
}

// quiet reports whether now is inside general.quiet_hours (local time, may wrap midnight).
func quiet(spec string, now time.Time) bool {
	if spec == "" || spec == "off" || len(spec) != 11 {
		return false
	}
	var h1, m1, h2, m2 int
	if _, err := fmt.Sscanf(spec, "%d:%d-%d:%d", &h1, &m1, &h2, &m2); err != nil {
		return false
	}
	now = now.Local()
	cur := now.Hour()*60 + now.Minute()
	start, end := h1*60+m1, h2*60+m2
	switch {
	case start == end:
		return false
	case start < end:
		return cur >= start && cur < end
	default:
		return cur >= start || cur < end
	}
}

func (n *notifier) isQuiet() bool { return quiet(n.b.d.Cfg.General.QuietHours, n.b.d.Now()) }

// notify applies dedupe, the cap and quiet hours, then posts or holds (DC-89..DC-93).
func (n *notifier) notify(ctx context.Context, nt notice) {
	if n.isDuplicate(nt.key) {
		return // a repeat inside 6 h: the existing thread is not re-notified
	}
	max := n.b.d.Cfg.Discord.MaxPerHour
	switch nt.severity {
	case "crit":
		if !n.connected() {
			n.b.d.Bus.Publish("toast", map[string]any{"id": "t_discord_undelivered", "level": "crit",
				"text": "Not delivered to Discord: " + truncate(nt.title, 120)})
			n.enqueue(ctx, nt)
			return
		}
		if n.critThisHour() >= critHourlyCap {
			n.enqueue(ctx, nt)
			n.overflowNotice(ctx)
			return
		}
		n.deliver(ctx, nt, false)
	default:
		if !n.connected() || n.isQuiet() {
			n.enqueue(ctx, nt)
			return
		}
		if n.sentThisHour() >= max {
			n.enqueue(ctx, nt)
			n.overflowNotice(ctx)
			return
		}
		n.deliver(ctx, nt, true)
	}
	n.b.publishStatus()
}

func (n *notifier) deliver(ctx context.Context, nt notice, counted bool) {
	b := n.b
	ch, owner := b.channel(), b.owner()
	crit := nt.severity == "crit"
	am := &alertMsg{channel: ch, sev: nt.severity, title: nt.title, display: nt.displayID}
	msg := OutMessage{Embeds: []Embed{n.embed(nt, am, "open")}, AllowedMentions: noMentions()}
	if crit {
		c := fmt.Sprintf("<@%s> %s", owner, truncate(escapeMD(nt.title), 100))
		msg.Content = &c
		msg.AllowedMentions = &AllowedMentions{Parse: []string{}, Users: []string{owner}}
	}
	m, err := b.post(ctx, ch, msg)
	if err != nil {
		b.log.Warn("discord.alert_failed", "err", sanitizeErr(err))
		n.enqueue(ctx, nt) // retried by the queue flush
		return
	}
	n.logSent(ctx, nt, counted && !crit)
	am.msg = m.ID
	if nt.incidentID == "" {
		return
	}
	// The alert message is the thread starter; the thread id equals the message id (DC-66).
	name := truncate(strings.TrimSpace(nt.displayID+" · "+nt.title), 100)
	if t, err := b.rest.StartThread(ctx, ch, m.ID, name, 10080); err == nil {
		am.thread = t.ID
		_ = b.rest.AddThreadMember(ctx, t.ID, owner)
		b.mu.Lock()
		b.threads[t.ID] = true
		b.mu.Unlock()
		b.upsertThread(ctx, t.ID, ch, name, "active", nt.incidentID)
	} else {
		b.log.Warn("discord.thread_failed", "err", sanitizeErr(err))
	}
	n.remember(nt.incidentID, am)
}

func (n *notifier) remember(id string, am *alertMsg) {
	if len(n.order) >= maxKnownAlert {
		delete(n.known, n.order[0])
		n.order = n.order[1:]
	}
	n.known[id] = am
	n.order = append(n.order, id)
}

// lookup finds the alert for an incident: in memory, else through discord_threads.
func (n *notifier) lookup(ctx context.Context, incident string) *alertMsg {
	if am, ok := n.known[incident]; ok {
		return am
	}
	if th, ok := n.b.threadForIncident(ctx, incident); ok {
		am := &alertMsg{channel: n.b.channel(), msg: th, thread: th}
		n.remember(incident, am)
		return am
	}
	return nil
}

// update edits the alert in place as the incident changes (DC-64). It never mentions.
func (n *notifier) update(ctx context.Context, am *alertMsg, state, sev, line string, closed bool) {
	b := n.b
	if am.closed || !n.connected() {
		return
	}
	nt := notice{severity: sev, title: am.title, displayID: am.display, body: line}
	color := map[string]int{"crit": colorCrit, "warn": colorWarn}[sev]
	if closed {
		color = colorResolved
	}
	em := n.embed(nt, am, state)
	em.Color = color
	if err := b.rest.EditMessage(ctx, am.channel, am.msg, OutMessage{Embeds: []Embed{em}, AllowedMentions: noMentions()}); err != nil {
		b.log.Warn("discord.alert_edit_failed", "err", sanitizeErr(err))
	}
	if am.thread != "" && line != "" {
		b.say(ctx, am.thread, "-# "+truncate(escapeMD(line), 300))
	}
	if closed && am.thread != "" {
		am.closed = true
		name := truncate("✓ "+strings.TrimSpace(am.display+" · "+am.title), 100)
		_ = b.rest.EditChannel(ctx, am.thread, map[string]any{"name": name, "archived": true}) // one rename at closure
	}
}

func (n *notifier) embed(nt notice, am *alertMsg, state string) Embed {
	title := strings.TrimSpace(nt.displayID + " · " + escapeMD(nt.title))
	if nt.displayID == "" {
		title = escapeMD(nt.title)
	}
	color := map[string]int{"crit": colorCrit, "warn": colorWarn}[nt.severity]
	if color == 0 {
		color = colorInfo
	}
	sevName := map[string]string{"crit": "Critical", "warn": "Warning"}[nt.severity]
	e := Embed{
		Title: truncate(title, 256), Color: color,
		Description: truncate(escapeMD(nt.body), 1000),
		Fields: []Field{
			{Name: "Severity", Value: sevName, Inline: true},
			{Name: "State", Value: truncate(state, 60), Inline: true},
			{Name: "Mode", Value: n.b.d.State.Mode().Mode, Inline: true},
		},
		Timestamp: n.b.d.Now().UTC().Format(time.RFC3339),
	}
	if u := n.b.d.Cfg.Dashboard.PublicURL; u != "" && nt.incidentID != "" {
		e.Footer = &struct {
			Text string `json:"text"`
		}{Text: "Dashboard: " + strings.TrimRight(u, "/") + "/incidents/" + nt.incidentID}
	}
	return e
}

func (n *notifier) overflowNotice(ctx context.Context) {
	now := n.b.d.Now()
	if now.Sub(n.overflow) < time.Hour || !n.connected() {
		return
	}
	n.overflow = now
	held := n.countSince(`SELECT count(*) FROM notification_queue WHERE at > ?`, now.Add(-24*time.Hour))
	n.b.say(ctx, n.b.channel(), fmt.Sprintf("I'm holding further alerts this hour (%d sent). %d are on the dashboard.", n.sentThisHour(), held))
}

// flushQueue posts held notifications: critical ones at once, the rest as one message when
// quiet hours are over and the hourly window has room (DC-92).
func (n *notifier) flushQueue(ctx context.Context) {
	b := n.b
	if !n.connected() {
		return
	}
	type row struct {
		id       int64
		at       int64
		sev, key string
		text     string
		inc      *string
	}
	rows, err := b.d.DB.R.QueryContext(ctx, `SELECT id, at, severity, key, text, incident_id FROM notification_queue ORDER BY at`)
	if err != nil {
		return
	}
	var all []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.id, &r.at, &r.sev, &r.key, &r.text, &r.inc) == nil {
			all = append(all, r)
		}
	}
	rows.Close()
	if len(all) == 0 {
		return
	}
	del := func(id int64) { _, _ = b.d.DB.W.ExecContext(ctx, `DELETE FROM notification_queue WHERE id = ?`, id) }

	var rest []row
	for _, r := range all {
		if r.sev == "crit" && n.critThisHour() < critHourlyCap {
			nt := notice{key: r.key, severity: "crit", title: r.text}
			if r.inc != nil {
				nt.incidentID = *r.inc
			}
			del(r.id) // deliver re-queues on failure
			n.deliver(ctx, nt, false)
			continue
		}
		rest = append(rest, r)
	}
	if len(rest) == 0 || n.isQuiet() || n.sentThisHour() >= b.d.Cfg.Discord.MaxPerHour {
		return
	}
	now := b.d.Now()
	counts := map[string]int{}
	texts := map[string]string{}
	var keys []string
	old := 0
	for _, r := range rest {
		if now.Sub(time.UnixMilli(r.at)) > 24*time.Hour {
			old++
			continue
		}
		if counts[r.key] == 0 {
			keys = append(keys, r.key)
			texts[r.key] = r.text
		}
		counts[r.key]++
	}
	var sb strings.Builder
	sb.WriteString("Held back while I was quiet:\n")
	for _, k := range keys {
		sb.WriteString("• " + truncate(escapeMD(texts[k]), 150))
		if counts[k] > 1 {
			fmt.Fprintf(&sb, " ×%d", counts[k])
		}
		sb.WriteByte('\n')
	}
	if old > 0 {
		fmt.Fprintf(&sb, "• plus %d older ones, on the dashboard\n", old)
	}
	s := truncate(sb.String(), 1900)
	if _, err := b.post(ctx, b.channel(), text(s)); err != nil {
		b.log.Warn("discord.flush_failed", "err", sanitizeErr(err))
		return
	}
	n.logSent(ctx, notice{key: "held:" + fmt.Sprint(now.Unix()), severity: "warn"}, true)
	for _, r := range rest {
		del(r.id)
	}
	b.publishStatus()
}
