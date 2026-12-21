package discord

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/state"
)

// Interactions (discord.md §6, §8). Order: owner, guild, channel, then respond within 3 s.

const (
	respMessage        = 4 // CHANNEL_MESSAGE_WITH_SOURCE
	respDeferred       = 5 // DEFERRED_CHANNEL_MESSAGE
	respDeferredUpdate = 6
	respUpdate         = 7 // UPDATE_MESSAGE
	respAutocomplete   = 8

	notYet = "That isn't available yet."
)

func (b *Bot) handleInteraction(ctx context.Context, ix *Interaction) {
	uid := ix.UserID()
	owner := b.owner()
	if owner == "" || uid != owner { // not the owner: no answer, no REST call (DSC-01)
		b.ign.note(b.log, "not_owner", ix.ChannelID, uid, 0)
		return
	}
	if ix.GuildID != b.guild() {
		b.ign.note(b.log, "other_guild", ix.ChannelID, uid, 0)
		return
	}
	ch := b.channel()
	inChannel := ch != "" && ix.ChannelID == ch
	inThread := ch != "" && (ix.Channel.ParentID == ch || (!inChannel && b.threadKnown(ix.ChannelID)))
	if !inChannel && !inThread {
		b.ign.note(b.log, "other_channel", ix.ChannelID, uid, 0)
		b.respondMsg(ctx, ix, "Use this in #"+b.channelDisplay()+".", true)
		return
	}
	switch ix.Type {
	case 2:
		b.handleCommand(ctx, ix, inThread)
	case 3:
		b.handleComponent(ctx, ix)
	case 4:
		if ix.Data.Name == "clean" {
			b.autocompleteClean(ctx, ix)
			return
		}
		b.respond(ctx, ix, interactionResponse{Type: respAutocomplete, Data: map[string]any{"choices": []any{}}})
	case 5:
		b.handleModalSubmit(ctx, ix)
	default: // anything newer
		b.respondMsg(ctx, ix, notYet, true)
	}
}

func (b *Bot) threadKnown(id string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.threads[id]
}

func (b *Bot) channelDisplay() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.channelName != "" {
		return b.channelName
	}
	return b.d.Cfg.Discord.Channel
}

// respond sends the first response. It must happen within 3 s of the interaction; a failure
// means the action is not performed (DC-41).
func (b *Bot) respond(ctx context.Context, ix *Interaction, r interactionResponse) bool {
	cctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if err := b.rest.Respond(cctx, ix, r); err != nil {
		b.log.Warn("discord.ack_failed", "err", sanitizeErr(err))
		return false
	}
	return true
}

func (b *Bot) respondMsg(ctx context.Context, ix *Interaction, content string, ephemeral bool) bool {
	return b.respondOut(ctx, ix, respMessage, outFor(content, ephemeral))
}

func outFor(content string, ephemeral bool) OutMessage {
	m := text(redactOutbound(content))
	if ephemeral {
		m.Flags = flagEphemeral
	}
	return m
}

func (b *Bot) respondOut(ctx context.Context, ix *Interaction, typ int, m OutMessage) bool {
	return b.respond(ctx, ix, interactionResponse{Type: typ, Data: m})
}

func (b *Bot) defer5(ctx context.Context, ix *Interaction, ephemeral bool) bool {
	d := map[string]any{}
	if ephemeral {
		d["flags"] = flagEphemeral
	}
	return b.respond(ctx, ix, interactionResponse{Type: respDeferred, Data: d})
}

func (b *Bot) editOriginal(ctx context.Context, ix *Interaction, content string) {
	b.mu.RLock()
	appID := b.appID
	b.mu.RUnlock()
	m := text(redactOutbound(content))
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := b.rest.EditOriginal(cctx, appID, ix, m); err != nil {
		b.log.Warn("discord.edit_original_failed", "err", sanitizeErr(err))
	}
}

func (b *Bot) handleCommand(ctx context.Context, ix *Interaction, inThread bool) {
	name := ix.Data.Name
	b.log.Info("discord.command", "name", name) // audit trail: the command, never its text
	for _, o := range ix.Data.Options {         // DC-51: string options are scanned too
		if p := ScanSecret(ix.opt(o.Name)); p != "" {
			b.log.Warn("discord.secret_detected", "pattern", p, "where", "slash_option")
			b.respondMsg(ctx, ix, "That looked like a secret, so I did not use it. I never take passwords here.", true)
			return
		}
	}
	switch name {
	case "status":
		b.cmdStatus(ctx, ix)
	case "top":
		b.cmdTop(ctx, ix)
	case "pause":
		b.cmdPause(ctx, ix)
	case "resume":
		b.cmdResume(ctx, ix)
	case "stop":
		b.cmdStop(ctx, ix)
	case "new":
		b.cmdNew(ctx, ix, inThread)
	case "mode":
		b.cmdMode(ctx, ix)
	case "screenshot":
		if !b.d.Cfg.Discord.Screenshots {
			b.respondMsg(ctx, ix, "Screenshots are dashboard-only. They are not sent to Discord because Discord stores attachments on its CDN. Turn on `discord.screenshots` in Settings to allow it.", true)
			return
		}
		b.respondMsg(ctx, ix, notYet, true)
	case "clean":
		b.cmdClean(ctx, ix)
	default: // storage, incidents, diagnose
		b.respondMsg(ctx, ix, notYet, true)
	}
}

// ---- /status -----------------------------------------------------------------------------

func fmtBytes(n uint64) string {
	const k = 1024.0
	f := float64(n)
	switch {
	case f >= k*k*k*k:
		return fmt.Sprintf("%.1f TB", f/(k*k*k*k))
	case f >= k*k*k:
		return fmt.Sprintf("%.1f GB", f/(k*k*k))
	case f >= k*k:
		return fmt.Sprintf("%.0f MB", f/(k*k))
	case f >= k:
		return fmt.Sprintf("%.0f KB", f/k)
	}
	return fmt.Sprintf("%d B", n)
}

func (b *Bot) statusEmbed() Embed {
	st := b.d.State
	mode := st.Mode()
	br := st.Brain()
	modeText := strings.ToUpper(mode.Mode[:1]) + mode.Mode[1:]
	if mode.Mode == app.ModePaused {
		if mode.PausedBy != nil {
			modeText += " (by " + codeSafe(*mode.PausedBy) + ")"
		}
	}
	em := Embed{Title: "Mac Commander", Color: colorInfo, Description: "No samples yet."}
	fields := []Field{
		{Name: "Mode", Value: modeText, Inline: true},
		{Name: "Brain", Value: strings.ReplaceAll(br.State, "_", " "), Inline: true},
	}
	if m := st.Metrics(); m != nil {
		em.Description = escapeMD(truncate(m.Headline.Text, 200))
		switch m.Headline.Status {
		case "warn":
			em.Color = colorWarn
		case "crit":
			em.Color = colorCrit
		case "ok":
			em.Color = colorResolved
		}
		fields = append(fields,
			Field{Name: "CPU", Value: fmt.Sprintf("%.0f%%", m.CPU.Total), Inline: true},
			Field{Name: "Memory", Value: fmt.Sprintf("%s of %s, pressure %s", fmtBytes(m.Mem.Used), fmtBytes(m.Mem.Total), m.Mem.Pressure), Inline: true},
			Field{Name: "Swap", Value: fmtBytes(m.Swap.Used), Inline: true},
			Field{Name: "Disk free", Value: fmtBytes(m.Disk.Free), Inline: true},
		)
	}
	d := st.Discord()
	if d.State != "" {
		fields = append(fields, Field{Name: "Discord", Value: d.State, Inline: true})
	}
	if w := br.Windows.FiveHour; w != nil {
		v := fmt.Sprintf("5 h %.0f%%", w.Pct)
		if wk := br.Windows.Weekly; wk != nil {
			v += fmt.Sprintf(", week %.0f%%", wk.Pct)
		}
		fields = append(fields, Field{Name: "Claude plan", Value: v, Inline: true})
	}
	em.Fields = fields
	return em
}

func (b *Bot) cmdStatus(ctx context.Context, ix *Interaction) {
	em := b.statusEmbed()
	if p := b.pendingSummary(ctx); p != "" {
		em.Fields = append(em.Fields, Field{Name: "Pending approvals", Value: p})
	}
	m := OutMessage{Embeds: []Embed{em}, Flags: flagEphemeral, AllowedMentions: noMentions()}
	b.respondOut(ctx, ix, respMessage, m)
}

// ---- /top --------------------------------------------------------------------------------

func (b *Bot) cmdTop(ctx context.Context, ix *Interaction) {
	rows, at := b.d.State.Procs()
	if len(rows) == 0 {
		b.respondMsg(ctx, ix, "No process sample yet.", true)
		return
	}
	sortBy := ix.opt("sort")
	limit := 8
	if v, err := strconv.Atoi(ix.opt("limit")); err == nil && v >= 1 && v <= 15 {
		limit = v
	}
	rs := make([]state.Proc, len(rows)) // do not reorder the shared slice
	copy(rs, rows)
	key := func(p state.Proc) float64 {
		switch sortBy {
		case "memory":
			return float64(p.Mem)
		case "disk":
			return p.DiskR + p.DiskW
		case "energy":
			return p.EnergyMW
		}
		return p.CPU
	}
	sort.SliceStable(rs, func(i, j int) bool { return key(rs[i]) > key(rs[j]) })
	if len(rs) > limit {
		rs = rs[:limit]
	}
	var sb strings.Builder
	sb.WriteString("```\n")
	fmt.Fprintf(&sb, "%-6s %-22s %6s %9s %9s\n", "PID", "NAME", "CPU%", "MEM", "DISK/s")
	anyProt := false
	for _, p := range rs {
		name := truncate(codeSafe(p.Name), 22)
		if p.Protected != nil {
			name += "*"
			anyProt = true
		}
		if p.Denied {
			fmt.Fprintf(&sb, "%-6d %-22s %6s %9s %9s\n", p.PID, name, "-", "-", "-")
			continue
		}
		fmt.Fprintf(&sb, "%-6d %-22s %6.1f %9s %9s\n", p.PID, name, p.CPU, fmtBytes(p.Mem), fmtBytes(uint64(p.DiskR+p.DiskW)))
	}
	sb.WriteString("```")
	if anyProt {
		sb.WriteString("\n-# * protected")
	}
	if !at.IsZero() {
		sb.WriteString(fmt.Sprintf("\n-# sample %s", at.Local().Format("15:04:05")))
	}
	b.respondMsg(ctx, ix, sb.String(), true)
}

// ---- /pause /resume /stop /new /mode -----------------------------------------------------

func (b *Bot) cmdPause(ctx context.Context, ix *Interaction) {
	if err := app.Pause(ctx, b.d, "discord"); err != nil {
		b.log.Warn("discord.pause_failed", "err", err)
		b.respondMsg(ctx, ix, "I could not pause. Check the dashboard.", true)
		return
	}
	s := "Paused. No actions and no new Claude runs, chat included. Deny and /stop still work."
	if r := strings.TrimSpace(ix.opt("reason")); r != "" {
		s += "\nReason: " + escapeMD(truncate(r, 200))
	}
	b.respondMsg(ctx, ix, s, false) // public so it is visible
}

func (b *Bot) cmdResume(ctx context.Context, ix *Interaction) {
	if !app.Paused(b.d) {
		b.respondMsg(ctx, ix, "Not paused.", true)
		return
	}
	row := []any{map[string]any{"type": 1, "components": []any{
		map[string]any{"type": 2, "style": 3, "label": "Resume", "custom_id": CustomID{KindConfirm, "pause", 1, "resume", ""}.String()},
		map[string]any{"type": 2, "style": 2, "label": "Cancel", "custom_id": CustomID{KindConfirm, "pause", 1, "cancel", ""}.String()},
	}}}
	m := outFor("Resume Commander? Actions and Claude runs will start again.", true)
	m.Components = row
	b.respondOut(ctx, ix, respMessage, m)
}

func (b *Bot) cmdStop(ctx context.Context, ix *Interaction) {
	if !b.defer5(ctx, ix, true) {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch err := b.brain.Stop(sctx, "discord"); {
	case err == nil:
		b.editOriginal(ctx, ix, "Stopped.")
	case errors.Is(err, app.ErrUnavailable):
		b.editOriginal(ctx, ix, "Nothing is running. Claude isn't available yet.")
	default:
		b.log.Warn("discord.stop_failed", "err", sanitizeErr(err))
		b.editOriginal(ctx, ix, "I could not confirm the stop. Check the dashboard.")
	}
}

func (b *Bot) cmdNew(ctx context.Context, ix *Interaction, inThread bool) {
	if inThread {
		b.respondMsg(ctx, ix, "`/new` only applies to the chat in the channel, not to a thread.", true)
		return
	}
	if !b.defer5(ctx, ix, false) {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch err := b.brain.NewSession(sctx); {
	case err == nil:
		b.editOriginal(ctx, ix, "New conversation started "+b.d.Now().Local().Format("15:04"))
	case errors.Is(err, app.ErrUnavailable):
		b.editOriginal(ctx, ix, "Claude isn't available yet, so there is no conversation to restart.")
	default:
		b.log.Warn("discord.new_failed", "err", sanitizeErr(err))
		b.editOriginal(ctx, ix, "I could not start a new conversation.")
	}
}

func (b *Bot) cmdMode(ctx context.Context, ix *Interaction) {
	level := ix.opt("level")
	if level != app.ModeObserve && level != app.ModeAssist { // also catches a forged "autopilot"
		b.respondMsg(ctx, ix, "Only observe or assist can be set from Discord. Autopilot is dashboard-only.", true)
		return
	}
	if err := app.SetMode(ctx, b.d, level, "discord"); err != nil {
		b.log.Warn("discord.mode_failed", "err", sanitizeErr(err))
		b.respondMsg(ctx, ix, "I could not change the mode.", true)
		return
	}
	s := "Mode is now " + strings.ToUpper(level[:1]) + level[1:] + "."
	if app.Paused(b.d) {
		s += " Commander is still paused."
	}
	b.respondMsg(ctx, ix, s, true)
}

// ---- components: the resume confirm here, approval cards in approval_ix.go ----------------

func (b *Bot) handleComponent(ctx context.Context, ix *Interaction) {
	cid, err := ParseCustomID(ix.Data.CustomID)
	if err != nil {
		msg := "That control isn't available."
		if errors.Is(err, ErrCustomIDVersion) {
			msg = "This card is from an older version."
		}
		b.respondMsg(ctx, ix, msg, true)
		return
	}
	if cid.Kind == KindConfirm && cid.Ref == "pause" {
		switch cid.Action {
		case "resume":
			if err := app.Resume(ctx, b.d, "discord"); err != nil {
				b.respondOut(ctx, ix, respUpdate, outFor("I could not resume. Check the dashboard.", true))
				return
			}
			b.respondOut(ctx, ix, respUpdate, withNoComponents(outFor("Resumed. Mode is "+b.d.State.Mode().Mode+".", true)))
		case "cancel":
			b.respondOut(ctx, ix, respUpdate, withNoComponents(outFor("Still paused.", true)))
		default:
			b.respondMsg(ctx, ix, notYet, true)
		}
		return
	}
	if cid.Kind == KindApproval || cid.Kind == KindBatch {
		b.handleApprovalComponent(ctx, ix, cid)
		return
	}
	// Dialog, incident and digest cards arrive later.
	b.respondMsg(ctx, ix, notYet, true)
}

func withNoComponents(m OutMessage) OutMessage {
	m.Components = []any{}
	return m
}
