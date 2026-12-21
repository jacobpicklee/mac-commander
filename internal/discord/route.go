package discord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"maccommander/internal/app"
)

// Message routing (discord.md §5): only the owner, only in the channel or its threads.
// Everything else is ignored silently, with one structured log line and nothing sent back.

const (
	pausedReply      = "Commander is paused. Use /resume or the dashboard."
	unavailableReply = "Claude isn't available right now, so I can't chat yet. Slash commands still work, for example `/status` and `/top`."
	attachmentMax    = 100 << 10
)

// verdict of the filter.
type verdict int

const (
	vIgnored verdict = iota
	vHandled
	vStale
)

// handleMessage runs one message through the filter and, if it passes, dispatches it.
// caught is true for messages read during catch-up.
func (b *Bot) handleMessage(ctx context.Context, m Message, caught bool) verdict {
	if !caught {
		b.msgMu.Lock()
		if b.catching {
			if len(b.pending) < 256 {
				b.pending = append(b.pending, m)
			}
			b.msgMu.Unlock()
			return vIgnored
		}
		b.msgMu.Unlock()
	}
	return b.processMessage(ctx, m, caught)
}

func (b *Bot) processMessage(ctx context.Context, m Message, caught bool) verdict {
	b.mu.RLock()
	owner, guild, channel, ready := b.ownerID, b.guildID, b.channelID, b.ready
	b.mu.RUnlock()
	ign := func(reason string) verdict {
		b.ign.note(b.log, reason, m.ChannelID, m.Author.ID, len(m.Content))
		return vIgnored
	}
	switch { // discord.md §5.2, in order
	case m.GuildID == "":
		return ign("dm")
	case m.GuildID != guild:
		return ign("other_guild")
	case m.Author.Bot:
		return ign("bot")
	case m.WebhookID != "":
		return ign("webhook")
	case m.Type != 0 && m.Type != 19:
		return ign("system")
	case !ready || owner == "" || m.Author.ID != owner:
		if !ready && m.Author.ID == owner {
			return ign("not_ready")
		}
		return ign("not_owner")
	}
	if !b.channelOK(ctx, m.ChannelID, channel) {
		return ign("other_channel")
	}
	if strings.TrimSpace(m.Content) == "" && len(m.Attachments) == 0 {
		return ign("empty")
	}

	b.procMu.Lock()
	defer b.procMu.Unlock()
	if b.isDuplicate(ctx, m, caught) {
		return ign("duplicate")
	}
	if caught && b.stale(m) {
		b.noteHandled(ctx, m)
		return vStale
	}
	b.dispatch(ctx, m)
	b.noteHandled(ctx, m)
	return vHandled
}

// isDuplicate: the 256-id set catches ids seen out of order; live messages at or below the
// cursor are old. Caught-up messages are checked against the set only, because catch-up reads
// precisely the ids above the cursor (DC-34).
func (b *Bot) isDuplicate(ctx context.Context, m Message, caught bool) bool {
	for _, id := range b.dedupe {
		if id == m.ID {
			return true
		}
	}
	if !caught {
		if last, ok := b.lastSeen(ctx, m.ChannelID); ok && !idLess(last, m.ID) {
			return true
		}
	}
	return false
}

func (b *Bot) noteHandled(ctx context.Context, m Message) {
	b.dedupe[b.dedupeAt] = m.ID
	b.dedupeAt = (b.dedupeAt + 1) % len(b.dedupe)
	b.markSeen(ctx, m.ChannelID, m.ID)
}

func (b *Bot) stale(m Message) bool {
	ms := snowflakeMs(m.ID)
	if ms == 0 {
		return false
	}
	age := b.d.Now().Sub(time.UnixMilli(ms))
	return age > b.d.Cfg.Discord.CatchupMaxAge.Duration
}

// channelOK reports whether id is our channel or a thread of it (§3.4). An unknown id costs
// one GET /channels/{id}, only for the owner; the answer, including "not ours", is cached.
func (b *Bot) channelOK(ctx context.Context, id, channel string) bool {
	if id == channel {
		return true
	}
	b.mu.RLock()
	v, known := b.threads[id]
	b.mu.RUnlock()
	if known {
		return v
	}
	c, err := b.rest.Channel(ctx, id)
	ours := err == nil && c.ParentID == channel && channel != ""
	b.mu.Lock()
	if len(b.threads) > 512 {
		b.threads = map[string]bool{}
	}
	b.threads[id] = ours
	b.mu.Unlock()
	if ours {
		b.upsertThread(ctx, id, channel, c.Name, "active", "")
	}
	return ours
}

// dispatch sends an accepted owner message to the brain.
func (b *Bot) dispatch(ctx context.Context, m Message) {
	reply := func(s string) { b.say(ctx, m.ChannelID, s) }

	if p := ScanSecret(m.Content); p != "" {
		b.secretFound(ctx, m, p)
		return
	}
	body := m.Content
	var notes []string
	for _, a := range m.Attachments {
		txt, note := b.readAttachment(ctx, a)
		if note != "" {
			notes = append(notes, note)
		}
		if txt == "" {
			continue
		}
		if p := ScanSecret(txt); p != "" {
			b.secretFound(ctx, m, p)
			return
		}
		body += "\n\n[attachment " + codeSafe(a.Filename) + "]\n" + txt
	}
	if len(notes) > 0 {
		reply(notes[0]) // once per message
	}
	if strings.TrimSpace(body) == "" {
		return
	}
	body = escapeEnvelope(body)

	if app.Paused(b.d) { // DC-32a: checked at dispatch, after the owner filter
		reply(pausedReply)
		return
	}
	// Replies are routed by this turn's id, which every reply event carries (reply.go).
	// Registered before Send, so the reply cannot outrun the registration.
	turnID := "discord_" + m.ID
	b.rep.register(turnID, m.ChannelID)
	_, err := b.brain.Send(ctx, app.OwnerMessage{Channel: "discord", Text: body, Ref: m.ID, TurnID: turnID})
	if err != nil {
		b.rep.unregister(turnID)
	}
	switch {
	case err == nil:
	case errors.Is(err, app.ErrPaused):
		reply(pausedReply)
	case errors.Is(err, app.ErrUnavailable):
		reply(unavailableReply)
	default:
		b.log.Warn("discord.brain_send_failed", "err", sanitizeErr(err))
		reply("I couldn't pass that on to Claude. Try again in a moment.")
	}
}

// secretFound handles DC-52: the text is not forwarded, stored or logged.
func (b *Bot) secretFound(ctx context.Context, m Message, pattern string) {
	sum := sha256.Sum256([]byte(m.Content))
	b.log.Warn("discord.secret_detected", "pattern", pattern, "sha256", hex.EncodeToString(sum[:8]))
	deleted := b.rest.DeleteMessage(ctx, m.ChannelID, m.ID) == nil // expected to fail: no Manage Messages
	s := "That looked like a password or a secret, so I did not pass it on. "
	if deleted {
		s += "I deleted it. "
	} else {
		s += "I could not delete it; delete it yourself, and rotate the secret if it was real. "
	}
	s += "I never take passwords here. If an action needs your admin password, approve it in the dashboard."
	b.say(ctx, m.ChannelID, s)
	b.d.Bus.Publish("toast", map[string]any{"id": "t_discord_secret", "level": "warn",
		"text": "A secret was pasted into Discord and was not passed on."})
}

// readAttachment fetches a plain-text attachment up to 100 KB (DC-30). It returns the text and
// a note when the file was not passed on.
func (b *Bot) readAttachment(ctx context.Context, a Attachment) (string, string) {
	isText := strings.HasPrefix(a.ContentType, "text/") || (a.ContentType == "" && strings.HasSuffix(strings.ToLower(a.Filename), ".txt"))
	if !isText || a.Size > attachmentMax {
		return "", "I only read text. `" + codeSafe(truncate(a.Filename, 60)) + "` was not passed on."
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "https" || !(u.Host == "cdn.discordapp.com" || u.Host == "media.discordapp.net" || strings.HasSuffix(u.Host, ".discordapp.com")) {
		if b.attachmentHost == "" || u == nil || u.Host != b.attachmentHost {
			return "", "I only read text. `" + codeSafe(truncate(a.Filename, 60)) + "` was not passed on."
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, "GET", a.URL, nil)
	if err != nil {
		return "", ""
	}
	hc := b.hc
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req) // no Authorization header: attachment URLs are public
	if err != nil {
		return "", "I couldn't read `" + codeSafe(truncate(a.Filename, 60)) + "`."
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, attachmentMax+1))
	if err != nil || len(data) > attachmentMax {
		return "", "I only read text up to 100 KB. `" + codeSafe(truncate(a.Filename, 60)) + "` was not passed on."
	}
	return string(data), ""
}

// ---- catch-up (§5.4) ---------------------------------------------------------------------

// catchUp reads what was missed in the channel and its threads, runs fresh messages, and
// reports stale ones. Live messages that arrived meanwhile wait in b.pending.
func (b *Bot) catchUp(ctx context.Context, ch Channel, created bool) {
	defer b.finishCatchUp(ctx)

	type target struct{ id, initial string }
	targets := []target{{ch.ID, firstNonEmpty(ch.LastMessageID, ch.ID)}}
	seen := map[string]bool{ch.ID: true}
	for _, id := range b.threadIDs(ctx) {
		if !seen[id] {
			seen[id] = true
			targets = append(targets, target{id, id})
		}
	}
	if ts, err := b.rest.ActiveThreads(ctx, b.guild()); err == nil {
		for _, t := range ts {
			if t.ParentID == ch.ID && !seen[t.ID] {
				seen[t.ID] = true
				targets = append(targets, target{t.ID, firstNonEmpty(t.LastMessageID, t.ID)})
			}
		}
	}

	var stale []Message
	for _, t := range targets {
		last, ok := b.lastSeen(ctx, t.id)
		if !ok { // new to us: never replay history on first adoption
			b.markSeen(ctx, t.id, t.initial)
			continue
		}
		for ctx.Err() == nil {
			page, err := b.rest.MessagesAfter(ctx, t.id, last)
			if err != nil {
				b.log.Warn("discord.catchup_failed", "err", sanitizeErr(err))
				break
			}
			for _, m := range page {
				m.GuildID = b.guild() // REST messages carry no guild_id
				if m.ChannelID == "" {
					m.ChannelID = t.id
				}
				if b.processMessage(ctx, m, true) == vStale {
					stale = append(stale, m)
				}
			}
			if len(page) == 0 {
				break
			}
			last = page[len(page)-1].ID
			b.markSeen(ctx, t.id, last) // also past messages we ignore, such as our own posts
			if len(page) < 100 {
				break
			}
		}
	}
	if len(stale) > 0 {
		b.staleNote(ctx, ch.ID, stale)
	}
}

func (b *Bot) finishCatchUp(ctx context.Context) {
	for {
		b.msgMu.Lock()
		pend := b.pending
		b.pending = nil
		if len(pend) == 0 {
			b.catching = false
			b.msgMu.Unlock()
			return
		}
		b.msgMu.Unlock()
		for _, m := range pend {
			b.processMessage(ctx, m, false)
		}
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// staleNote posts one note about messages too old to run (DC-35).
func (b *Bot) staleNote(ctx context.Context, ch string, ms []Message) {
	first := ms[0]
	quote := ""
	if ScanSecret(first.Content) == "" {
		quote = " First: `" + codeSafe(truncate(strings.ReplaceAll(first.Content, "\n", " "), 100)) + "`."
	}
	t0 := time.UnixMilli(snowflakeMs(first.ID)).Local().Format("15:04")
	t1 := time.UnixMilli(snowflakeMs(ms[len(ms)-1].ID)).Local().Format("15:04")
	n := "message"
	if len(ms) != 1 {
		n = "messages"
	}
	b.say(ctx, ch, fmt.Sprintf("I was offline and missed %d %s you wrote between %s and %s. I did not run them because they are older than %s.%s Send them again if you still want them.",
		len(ms), n, t0, t1, b.d.Cfg.Discord.CatchupMaxAge.Duration.Round(time.Minute), quote))
}
