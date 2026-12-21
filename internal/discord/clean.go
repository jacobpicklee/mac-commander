package discord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// /clean (discord.md §8): it never deletes. It proposes storage_clean as the owner, from
// Discord, unconfirmed, so the engine decides it as if Claude had proposed it (policy.md §3):
// a card that waits for approval. The card itself is posted from the bus "approval" event.

var reCategoryID = regexp.MustCompile(`^[a-z0-9_.]{1,64}$`)

// needsItems lists the categories storage_clean refuses without item_ids (tools.md).
var needsItems = map[string]bool{"app_leftovers": true, "ml_models": true, "large_old_files": true, "ios_backups": true}

type reclaimRow struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Bytes       int64   `json:"bytes"`
	Tier        *string `json:"tier"`
	Blocked     *string `json:"blocked"`
	Unavailable string  `json:"unavailable"`
}

// reclaimable reads the cached categories. It gives up after a second.
func (b *Bot) reclaimable(ctx context.Context) ([]reclaimRow, error) {
	if b.d.Storage == nil {
		return nil, errors.New("no storage source")
	}
	type res struct {
		rows []reclaimRow
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		raw, err := b.d.Storage.Overview(ctx)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		var o struct {
			Reclaimable []reclaimRow `json:"reclaimable"`
		}
		err = json.Unmarshal(raw, &o)
		ch <- res{o.Reclaimable, err}
	}()
	select {
	case r := <-ch:
		return r.rows, r.err
	case <-time.After(time.Second):
		return nil, errors.New("storage data is slow")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *Bot) cmdClean(ctx context.Context, ix *Interaction) {
	if b.d.Actions == nil {
		b.respondMsg(ctx, ix, msgNoApprovals, true)
		return
	}
	if !b.defer5(ctx, ix, true) {
		return
	}
	cat := strings.TrimSpace(ix.opt("category"))
	var cats []string
	switch {
	case cat != "":
		if !reCategoryID.MatchString(cat) {
			b.editOriginal(ctx, ix, "I don't know that category. Pick one from the list.")
			return
		}
		if needsItems[cat] {
			b.editOriginal(ctx, ix, "That category needs you to pick the items. Do it in the dashboard.")
			return
		}
		cats = []string{cat}
	default: // every safe (T1) category with something to clean
		rows, err := b.reclaimable(ctx)
		if err != nil {
			b.editOriginal(ctx, ix, "I don't have storage data yet. Try again after the next scan.")
			return
		}
		for _, r := range rows {
			if r.Tier != nil && *r.Tier == "T1" && r.Bytes > 0 && r.Blocked == nil && r.Unavailable == "" && !needsItems[r.ID] && reCategoryID.MatchString(r.ID) {
				cats = append(cats, r.ID)
			}
		}
		sort.Strings(cats)
		if len(cats) > 10 {
			cats = cats[:10]
		}
		if len(cats) == 0 {
			b.editOriginal(ctx, ix, "Nothing safe to clean right now. The dashboard shows the rest.")
			return
		}
	}
	params, _ := json.Marshal(map[string]any{"category_ids": cats, "reason": "Cleanup asked for from Discord with /clean."})
	req := app.ProposeRequest{
		Items:     []app.ProposedItem{{Name: "storage_clean", Params: params}},
		Rationale: "You asked for a cleanup with /clean.",
		Proposer:  policy.Proposer{Kind: policy.ByOwner, Channel: policy.Discord}, // Confirmed stays false
		Actor:     app.Actor{Channel: policy.Discord, ID: ix.UserID()},
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := b.d.Actions.Propose(pctx, req)
	if err != nil {
		var ae *app.ActionError
		if errors.As(err, &ae) {
			b.editOriginal(ctx, ix, "I couldn't propose that: "+truncate(escUntrusted(ae.Message), 200))
		} else {
			b.log.Warn("discord.clean_failed", "err", sanitizeErr(err))
			b.editOriginal(ctx, ix, "I couldn't propose that. Check the dashboard.")
		}
		return
	}
	switch res.Status {
	case app.StatusPendingApproval:
		if res.Deduplicated {
			b.editOriginal(ctx, ix, "That proposal is already waiting for approval.")
		} else {
			b.editOriginal(ctx, ix, "Proposal posted.")
		}
	case app.StatusRefused:
		msg := "Refused."
		if res.Refusal != nil {
			msg = "Refused: " + truncate(escUntrusted(res.Refusal.Message), 300)
		}
		b.editOriginal(ctx, ix, msg)
	default:
		b.editOriginal(ctx, ix, fmt.Sprintf("Status: %s.", escUntrusted(res.Status)))
	}
}

// autocompleteClean answers the category option from the cached storage data.
func (b *Bot) autocompleteClean(ctx context.Context, ix *Interaction) {
	typed := strings.ToLower(ix.opt("category"))
	var out []map[string]string
	if rows, err := b.reclaimable(ctx); err == nil {
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Bytes > rows[j].Bytes })
		for _, r := range rows {
			if r.Tier == nil || r.Bytes <= 0 || needsItems[r.ID] || !reCategoryID.MatchString(r.ID) {
				continue
			}
			label := fmt.Sprintf("%s · %s", oneLine(r.Name), fmtBytes(uint64(r.Bytes)))
			if typed != "" && !strings.Contains(strings.ToLower(label), typed) && !strings.Contains(r.ID, typed) {
				continue
			}
			out = append(out, map[string]string{"name": truncate(label, 100), "value": r.ID})
			if len(out) == 25 {
				break
			}
		}
	}
	if out == nil {
		out = []map[string]string{}
	}
	b.respond(ctx, ix, interactionResponse{Type: respAutocomplete, Data: map[string]any{"choices": out}})
}
