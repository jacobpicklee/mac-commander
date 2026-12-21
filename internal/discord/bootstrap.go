package discord

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// bootErr is a bootstrap failure with the sentence the dashboard shows (discord.md §3.1).
type bootErr struct{ msg string }

func (e *bootErr) Error() string { return e.msg }

const helloKey = "discord.hello_sent"

// bootLoop runs bootstrap on every fresh READY and retries failures with backoff.
func (b *Bot) bootLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.bootCh:
		}
		delay := 15 * time.Second
		for ctx.Err() == nil {
			err := b.bootstrap(ctx)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return
			}
			var be *bootErr
			msg := "Discord setup failed. Retrying."
			if errors.As(err, &be) {
				msg = be.msg
			}
			b.log.Warn("discord.bootstrap_failed", "reason", sanitizeErr(err))
			b.setBootFailed(msg)
			if !sleepCtx(ctx, delay) {
				return
			}
			if delay *= 2; delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
		}
	}
}

func (b *Bot) bootstrap(ctx context.Context) error {
	cfg := b.d.Cfg.Discord
	guild := cfg.GuildID

	me, err := b.rest.Me(ctx)
	if err != nil {
		return err
	}
	app, err := b.rest.Application(ctx)
	if err != nil {
		return err
	}
	ownerID, ownerName := "", ""
	switch {
	case app.Team != nil && app.Team.OwnerUserID != "":
		ownerID = app.Team.OwnerUserID
	case app.Owner != nil:
		ownerID, ownerName = app.Owner.ID, app.Owner.Username
	}
	if ownerID == "" {
		return &bootErr{"Could not read the bot's owner from Discord."}
	}
	b.mu.Lock()
	b.botID, b.appID, b.ownerID, b.ownerName, b.guildID = me.ID, app.ID, ownerID, ownerName, guild
	b.mu.Unlock()

	if _, err := b.rest.Guild(ctx, guild); err != nil {
		if IsStatus(err, 404) || isMissingAccess(err) {
			return &bootErr{fmt.Sprintf("Bot isn't in server %s. Invite it: %s", guild, inviteURL(app.ID, guild))}
		}
		return err
	}
	if _, err := b.rest.GuildMember(ctx, guild, ownerID); err != nil {
		if IsStatus(err, 404) {
			return &bootErr{"The bot's owner isn't a member of the server."}
		}
		return err
	}

	ch, created, recreated, err := b.ensureChannel(ctx, guild, me.ID, ownerID)
	if err != nil {
		return err
	}
	b.log.Info("discord.channel", "id", ch.ID, "name", ch.Name, "created", created, "recreated", recreated,
		"private", privateTo(ch.Overwrites, guild), "overwrites", len(ch.Overwrites))
	// From here on, live messages wait in the pending list until catch-up has run.
	b.msgMu.Lock()
	b.catching = true
	b.msgMu.Unlock()

	b.mu.Lock()
	b.channelID, b.channelName, b.bootFailed, b.ready = ch.ID, ch.Name, "", true
	b.threads = map[string]bool{}
	b.mu.Unlock()
	_ = b.saveState(ctx, guild, ch.ID, ch.Name, "ok", nil)
	b.publishStatus()

	if recreated {
		b.resetCursors(ctx)
		b.say(ctx, ch.ID, "Channel was recreated. Old threads are gone.")
	}
	b.hello(ctx, ch.ID)
	b.registerCommands(ctx, app.ID, guild)
	b.loadThreads(ctx, guild, ch.ID)
	b.catchUp(ctx, ch, created)
	b.publishStatus()
	b.log.Info("discord.bootstrap_ok", "owner_known", ownerID != "", "threads", len(b.threads))
	return nil
}

func (b *Bot) overwrites(guild, owner, bot string) []Overwrite {
	allow := strconv.FormatUint(uint64(allowBits), 10)
	return []Overwrite{
		{ID: guild, Type: 0, Allow: "0", Deny: strconv.Itoa(permViewChannel)}, // @everyone: no View
		{ID: owner, Type: 1, Allow: allow, Deny: "0"},
		{ID: bot, Type: 1, Allow: allow, Deny: "0"}, // the bot needs its own overwrite (DC-16)
	}
}

// ensureChannel finds or creates the channel (DC-14). created reports a channel made now;
// recreated reports that a stored channel had vanished.
func (b *Bot) ensureChannel(ctx context.Context, guild, bot, owner string) (ch Channel, created, recreated bool, err error) {
	st, _ := b.loadState(ctx)
	if st.guildID != "" && st.guildID != guild { // config.guild_id changed: forget the old channel
		st.channelID = ""
		b.resetCursors(ctx)
	}
	chans, err := b.rest.GuildChannels(ctx, guild)
	if err != nil {
		return ch, false, false, err
	}
	byID := func(id string) (Channel, bool) {
		for _, c := range chans {
			if c.ID == id && c.Type == 0 {
				return c, true
			}
		}
		return Channel{}, false
	}
	if st.channelID != "" {
		if c, ok := byID(st.channelID); ok {
			return b.verifyPrivate(c, false)
		}
		recreated = true // stored id is gone (DC-14 step 4)
	}
	want := b.d.Cfg.Discord.Channel
	var matches []Channel
	for _, c := range chans {
		if c.Type == 0 && strings.EqualFold(c.Name, want) {
			matches = append(matches, c)
		}
	}
	if len(matches) > 1 {
		var tagged []Channel
		for _, c := range matches {
			if strings.Contains(c.Topic, "["+want+"]") {
				tagged = append(tagged, c)
			}
		}
		matches = tagged
	}
	switch len(matches) {
	case 1:
		_ = b.saveState(ctx, guild, matches[0].ID, matches[0].Name, "bootstrap_failed", nil) // id first (DC-18)
		return b.verifyPrivate(matches[0], false)
	case 0:
	default:
		return ch, false, false, &bootErr{"More than one channel is named #" + want + ". Delete or rename the extras."}
	}

	// Create it, private, with the exact overwrites (DC-16). Never without the @everyone deny.
	nc := NewChannel{Name: want, Type: 0,
		Topic:      "[" + want + "] Private. Only the owner and the bot can see this channel.",
		Overwrites: b.overwrites(guild, owner, bot)}
	ch, err = b.rest.CreateChannel(ctx, guild, nc)
	if err != nil {
		if isMissingAccess(err) {
			return ch, false, false, &bootErr{"The bot can't create its channel (missing permission). Create a private text channel yourself: deny @everyone View Channel, allow the bot View, Send, Read History, Embed, Attach, React, Create Public Threads and Send in Threads. Name it #" + want + " and I'll find it."}
		}
		return ch, false, false, err
	}
	_ = b.saveState(ctx, guild, ch.ID, ch.Name, "bootstrap_failed", nil) // before any other call (DC-18)
	if !privateTo(ch.Overwrites, guild) {
		// The create succeeded but the overwrites are not what we asked for: repair, else remove (DC-20).
		patch := map[string]any{"permission_overwrites": nc.Overwrites}
		if e := b.rest.EditChannel(ctx, ch.ID, patch); e != nil {
			if de := b.rest.DeleteChannel(ctx, ch.ID); de != nil {
				b.log.Error("discord.cleanup_failed")
			}
			_ = b.saveState(ctx, guild, "", "", "bootstrap_failed", nil)
			return ch, false, false, &bootErr{"The new channel could not be made private, so it was removed."}
		}
	}
	return ch, true, recreated, nil
}

func (b *Bot) verifyPrivate(c Channel, created bool) (Channel, bool, bool, error) {
	if !privateTo(c.Overwrites, b.guild()) {
		return c, false, false, &bootErr{"#" + c.Name + " is visible to everyone. Fix it in Discord."}
	}
	return c, created, false, nil
}

// hello posts one greeting per install and channel.
func (b *Bot) hello(ctx context.Context, ch string) {
	if v, ok, _ := b.d.DB.Setting(ctx, helloKey); ok && v == strconv.Quote(ch) {
		return
	}
	_, err := b.post(ctx, ch, text("Mac Commander is online. I listen only to you, here. Try `/status`, or just type a message."))
	if err != nil {
		b.log.Warn("discord.hello_failed", "err", sanitizeErr(err))
		return
	}
	_ = b.d.DB.SetSetting(ctx, helloKey, strconv.Quote(ch), b.d.Now().UnixMilli())
}

func (b *Bot) loadThreads(ctx context.Context, guild, channel string) {
	ts, err := b.rest.ActiveThreads(ctx, guild)
	if err != nil {
		b.log.Warn("discord.threads_failed", "err", sanitizeErr(err))
		return
	}
	for _, t := range ts {
		b.noteThread(ctx, t)
	}
}

// ---- slash commands (§3.5) ---------------------------------------------------------------

func cmd(name, desc string, opts ...map[string]any) map[string]any {
	c := map[string]any{"name": name, "description": desc, "type": 1,
		"default_member_permissions": "0", "contexts": []int{0}, "integration_types": []int{0}}
	if len(opts) > 0 {
		c["options"] = opts
	}
	return c
}

func choices(vals ...string) []map[string]string {
	out := make([]map[string]string, len(vals))
	for i, v := range vals {
		out[i] = map[string]string{"name": v, "value": v}
	}
	return out
}

func commandDefs() []map[string]any {
	return []map[string]any{
		cmd("status", "Health, mode, brain state, pending approvals"),
		cmd("top", "Top processes",
			map[string]any{"type": 3, "name": "sort", "description": "Sort by", "choices": choices("cpu", "memory", "disk", "energy")},
			map[string]any{"type": 4, "name": "limit", "description": "Rows (default 8)", "min_value": 1, "max_value": 15}),
		cmd("storage", "Disk usage and reclaimable space",
			map[string]any{"type": 3, "name": "view", "description": "What to show", "choices": choices("overview", "reclaimable")}),
		cmd("incidents", "List incidents",
			map[string]any{"type": 3, "name": "show", "description": "Which", "choices": []map[string]string{
				{"name": "open", "value": "open"}, {"name": "last 7 days", "value": "recent"}, {"name": "all open or snoozed", "value": "active"}}}),
		cmd("diagnose", "Ask Claude to diagnose now (starts a task session)",
			map[string]any{"type": 3, "name": "incident", "description": "Incident, e.g. INC-0042", "autocomplete": true},
			map[string]any{"type": 3, "name": "question", "description": "What to look at", "max_length": 500}),
		cmd("clean", "Propose a cleanup. Always needs approval",
			map[string]any{"type": 3, "name": "category", "description": "Category (default: all safe ones)", "autocomplete": true}),
		cmd("stop", "Stop the current Claude run"),
		cmd("pause", "Kill switch: block all actions and new Claude runs",
			map[string]any{"type": 3, "name": "reason", "description": "Shown on the dashboard", "max_length": 200}),
		cmd("resume", "Leave pause"),
		cmd("mode", "Switch between Observe and Assist (Autopilot is dashboard-only)",
			map[string]any{"type": 3, "name": "level", "description": "Mode", "required": true, "choices": choices("observe", "assist")}),
		cmd("screenshot", "Screenshots (dashboard-only unless enabled)",
			map[string]any{"type": 3, "name": "target", "description": "What to capture", "choices": []map[string]string{
				{"name": "display", "value": "display"}, {"name": "frontmost window", "value": "window"}}}),
		cmd("new", "Start a fresh chat conversation"),
	}
}

// registerCommands PUTs the command set when its hash differs from the stored one (DC-23).
func (b *Bot) registerCommands(ctx context.Context, appID, guild string) {
	body, err := json.Marshal(commandDefs())
	if err != nil {
		return
	}
	sum := sha256.Sum256(body)
	st, _ := b.loadState(ctx)
	if len(st.hash) == 32 && string(st.hash) == string(sum[:]) {
		return
	}
	if err := b.rest.PutGuildCommands(ctx, appID, guild, body); err != nil {
		if isMissingAccess(err) {
			b.log.Warn("discord.commands_forbidden", "hint", "the invite lacked the applications.commands scope", "invite", inviteURL(appID, guild))
		} else {
			b.log.Warn("discord.commands_failed", "err", sanitizeErr(err))
		}
		return
	}
	cur, _ := b.loadState(ctx)
	_ = b.saveState(ctx, guild, cur.channelID, cur.channelName, "ok", sum[:])
	b.log.Info("discord.commands_registered", "count", len(commandDefs()))
}
