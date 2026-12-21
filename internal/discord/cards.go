package discord

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// Approval cards (discord.md §7.4, policy.md §5.6). This file is pure: it turns an
// app.ApprovalView into the message to send. Every string under Untrusted, every identity and
// every model-written reason is escaped here, and every message carries allowed_mentions none.

const (
	colorProgress    = 0x3E63DD
	colorNeedsMac    = 9276813 // discord.md §7.4: local-only and privileged cards are grey
	maxCardItems     = 25      // select-menu limit; bigger cards are deny-only (DC-71)
	maxButtonItems   = 5       // per-item buttons up to this many, a select menu above it
	paramsBudget     = 940     // characters of "Exact parameters" content (DC-70: 1,000 with the note)
	itemLineMax      = 130
	embedBudget      = 5800 // Discord's total is 6,000
	reasonOfferFor   = 5 * time.Minute
	privilegedFooter = "Passwords never go through Discord."
)

// Component action verbs in a custom_id (mc1:apr:<id>:<rev>:<action>[:<arg>]).
const (
	actOK     = "ok"     // approve: no arg = every pending item the card offers, arg = item index
	actNo     = "no"     // deny: same
	actAlways = "always" // opens the ephemeral confirm
	actSel    = "sel"    // select menu on a batch card
	actRule   = "rule"   // confirm in the ephemeral message
	actCancel = "cancel"
	actReason = "reason" // optional deny reason modal
)

// cardOpts is what a render needs besides the view.
type cardOpts struct {
	DashURL   string       // cfg.Dashboard.PublicURL; "" = no link button
	Selection map[int]bool // batch card: the saved selected item indexes; nil = every approvable item
	Note      string       // daemon note, for example the wrong-password counter
	Reason    string       // the owner's deny reason, shown escaped
	ReasonBtn bool         // offer "Add a reason…" on a denied card
	Loc       *time.Location
}

func apprID(av app.ApprovalView, action, arg string) string {
	kind := KindApproval
	if len(approvable(av)) > maxButtonItems {
		kind = KindBatch
	}
	return CustomID{Kind: kind, Ref: av.ApprovalID, Ver: av.CardRev, Action: action, Arg: arg}.String()
}

// approvable are the items this card lets a Discord click approve: pending, not
// dashboard-only, on a card that is neither local-only nor privileged (policy.md §3).
func approvable(av app.ApprovalView) []app.ApprovalItemView {
	if av.Status != "pending" || av.LocalOnly || av.Privileged {
		return nil
	}
	var out []app.ApprovalItemView
	for _, it := range av.Items {
		if it.Status == string(policy.ItemPending) && it.Approver != "dashboard" {
			out = append(out, it)
		}
	}
	return out
}

// paramsTruncated says whether the card cannot show every parameter (DC-70).
func paramsTruncated(av app.ApprovalView) bool {
	lines := make([]string, 0, len(av.Items))
	for _, it := range av.Items {
		lines = append(lines, fmt.Sprintf("%d %s", it.Index+1, argvJSON(it)))
	}
	_, tr := paramsBlock(lines)
	return tr
}

// denyOnly says whether the card has no Approve at all.
func denyOnly(av app.ApprovalView) bool {
	return av.LocalOnly || av.Privileged || len(approvable(av)) == 0 || len(av.Items) > maxCardItems
}

func aboveT1(tier string) bool { return tier == "T2" || tier == "T3" }

func dashLink(base, id string) string {
	base = strings.TrimRight(base, "/")
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return ""
	}
	return base + "/#/approvals/" + id
}

// oneLine flattens untrusted text so it cannot start a Markdown block.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// escUntrusted neutralises Markdown, masked links and mentions in text that came from outside
// or from the model (DC-26): @everyone, @here, <@id>, <@&role>, <#channel>, `code`, [x](url).
func escUntrusted(s string) string {
	s = escapeMD(oneLine(s))
	return strings.NewReplacer("[", "\\[", "]", "\\]", "(http", "(\u200bhttp").Replace(s)
}

func footerOf(s string) *struct {
	Text string `json:"text"`
} {
	return &struct {
		Text string `json:"text"`
	}{Text: truncate(s, 2000)}
}

func btn(style int, label, id string, disabled bool) map[string]any {
	b := map[string]any{"type": 2, "style": style, "label": label, "custom_id": id}
	if disabled {
		b["disabled"] = true
	}
	return b
}

func linkBtn(label, url string) map[string]any {
	return map[string]any{"type": 2, "style": 5, "label": label, "url": url}
}

func row(cs ...map[string]any) map[string]any {
	return map[string]any{"type": 1, "components": cs}
}

// argvJSON is an item's exact parameters as an array, never a joined shell string.
func argvJSON(it app.ApprovalItemView) string {
	argv := it.Argv
	if len(argv) == 0 {
		argv = []string{it.Action}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(argv) != nil {
		return it.Action
	}
	return codeSafe(strings.TrimSpace(buf.String()))
}

// resultBytes pulls the daemon-produced byte count out of an item result.
func resultBytes(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return 0
	}
	for _, k := range []string{"freed_bytes", "reclaimed_bytes", "moved_to_trash_bytes", "estimated_bytes"} {
		if f, ok := m[k].(float64); ok && f > 0 {
			return int64(f)
		}
	}
	return 0
}

func itemTerminal(s string) bool {
	return policy.ItemState(s).Terminal()
}

// progress counts the items that were approved (everything that is not denied, not run or
// still pending) and how many of them finished.
func progress(av app.ApprovalView) (step, total int) {
	running := false
	for _, it := range av.Items {
		switch policy.ItemState(it.Status) {
		case policy.ItemPending, policy.ItemDenied, policy.ItemNotRun:
			continue
		case policy.ItemRunning:
			running = true
		}
		total++
		if itemTerminal(it.Status) {
			step++
		}
	}
	if running && step < total {
		step++
	}
	return step, total
}

func viaText(av app.ApprovalView) string {
	if av.Channels.AnsweredVia == nil {
		return ""
	}
	switch *av.Channels.AnsweredVia {
	case "dashboard":
		return "in the dashboard"
	case "discord":
		return "from Discord"
	}
	return ""
}

func clock(t time.Time, loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	return t.In(loc).Format("15:04")
}

// cardState is the heading and colour of a card that is no longer pending (DC-74, policy §5.6).
func cardState(av app.ApprovalView, o cardOpts) (line string, color int) {
	via := viaText(av)
	approved := strings.TrimSpace("Approved " + via)
	switch av.Status {
	case "approved", "running":
		line, color = approved, colorProgress
		if step, total := progress(av); total > 1 || av.Privileged {
			line += fmt.Sprintf(" · step %d/%d", step, total)
		}
	case "done":
		line, color = approved, colorResolved
		var freed int64
		done := 0
		for _, it := range av.Items {
			if it.Status == string(policy.ItemDone) {
				done++
			}
			freed += resultBytes(it.Result)
		}
		line += fmt.Sprintf(" · done, %d of %d", done, len(av.Items))
		if freed > 0 {
			line += " · freed " + fmtBytes(uint64(freed))
		}
		if av.Undo.Available {
			line += " · Undo in the dashboard"
		}
	case "partial":
		line, color = approved+" · partly done", colorWarn
		if av.Undo.Available {
			line += " · Undo in the dashboard"
		}
	case "failed":
		line, color = approved+" · failed", colorCrit
		for i, it := range av.Items {
			if it.Status == string(policy.ItemFailed) && it.Error != nil {
				line = fmt.Sprintf("%s · failed at step %d: %s", approved, i+1, truncate(escUntrusted(it.Error.Message), 150))
				break
			}
		}
	case "denied":
		line, color = strings.TrimSpace("Denied "+via), colorInfo
	case "expired":
		line, color = "Expired "+clock(av.Expires, o.Loc), colorInfo
	case "cancelled":
		line, color = "Cancelled", colorInfo
	case "stale":
		line, color = "Stale: something changed, so nothing ran", colorInfo
	case "refused":
		line, color = "Refused", colorInfo
		if av.Refusal != nil {
			line += ": " + truncate(escUntrusted(av.Refusal.Message), 150)
		}
	case "superseded":
		line, color = "Superseded by a newer card", colorInfo
	default:
		line, color = escUntrusted(av.Status), colorInfo
	}
	return line, color
}

func itemMark(status string) string {
	switch policy.ItemState(status) {
	case policy.ItemDone:
		return "✓ "
	case policy.ItemFailed, policy.ItemInterrupted:
		return "✗ "
	case policy.ItemDenied, policy.ItemNotRun, policy.ItemStale:
		return "– "
	case policy.ItemRunning:
		return "… "
	}
	return ""
}

// itemLine is one numbered row: label, identity, detail, estimated bytes. Label and identity
// are escaped; Untrusted names are escaped and shown after the label.
func itemLine(av app.ApprovalView, it app.ApprovalItemView, o cardOpts, struck bool) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%d. %s**%s**", it.Index+1, itemMark(it.Status), escUntrusted(truncate(it.Label, 60))))
	if len(it.Untrusted) > 0 {
		keys := make([]string, 0, len(it.Untrusted))
		for k := range it.Untrusted {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var vals []string
		for _, k := range keys {
			if v := oneLine(it.Untrusted[k]); v != "" {
				vals = append(vals, escUntrusted(truncate(v, 40)))
			}
		}
		if len(vals) > 0 {
			sb.WriteString(" " + strings.Join(vals, ", "))
		}
	}
	if id := oneLine(it.Identity); id != "" {
		sb.WriteString(" · `" + codeSafe(truncate(id, 50)) + "`")
	}
	if d := oneLine(it.Detail); d != "" {
		sb.WriteString(" · " + escUntrusted(truncate(d, 40)))
	}
	if it.EstBytes > 0 {
		sb.WriteString(" · ≈" + fmtBytes(uint64(it.EstBytes)))
	}
	if av.Status == "pending" && it.Status == string(policy.ItemPending) && it.Approver == "dashboard" && !av.LocalOnly && !av.Privileged {
		sb.WriteString(" · approve in the dashboard")
	}
	s := truncate(sb.String(), itemLineMax)
	if struck {
		s = "~~" + strings.ReplaceAll(s, "~~", "") + "~~"
	}
	return s
}

// paramsBlock is the "Exact parameters" field. truncated is true when anything is missing.
func paramsBlock(lines []string) (val string, truncated bool) {
	var sb strings.Builder
	used, shown := 0, 0
	for _, l := range lines {
		if used+len(l)+1 > paramsBudget {
			if shown == 0 { // one long line: cut it, never skip it silently
				sb.WriteString(truncate(l, paramsBudget-1))
				shown, truncated = 1, true
			}
			break
		}
		sb.WriteString(l + "\n")
		used += len(l) + 1
		shown++
	}
	out := strings.TrimRight(sb.String(), "\n")
	if shown < len(lines) {
		truncated = true
		out += fmt.Sprintf("\n+%d more on the dashboard", len(lines)-shown)
	}
	return "```\n" + out + "\n```", truncated
}

func sourceName(s string) string {
	switch s {
	case "claude":
		return "Claude"
	case "playbook":
		return "Playbook"
	case "rule":
		return "Rule"
	case "you":
		return "You"
	}
	return escUntrusted(truncate(s, 20))
}

func (o cardOpts) selected(i int) bool { return o.Selection == nil || o.Selection[i] }

// renderApproval builds the card for av: embed, components, no mentions.
func renderApproval(av app.ApprovalView, o cardOpts) OutMessage {
	pending := av.Status == "pending"
	dashOnly := denyOnly(av)
	link := dashLink(o.DashURL, av.ApprovalID)
	apv := approvable(av)
	selectMode := !dashOnly && len(apv) > maxButtonItems

	// Items and the exact-parameter lines.
	var itemLines, paramLines []string
	for _, it := range av.Items {
		itemLines = append(itemLines, itemLine(av, it, o, selectMode && it.Status == string(policy.ItemPending) && !o.selected(it.Index) && it.Approver != "dashboard"))
		paramLines = append(paramLines, fmt.Sprintf("%d %s", it.Index+1, argvJSON(it)))
	}
	params, truncated := paramsBlock(paramLines)
	if av.Privileged && len(av.PrivilegedOps) > 0 {
		var ops []string
		for _, argv := range av.PrivilegedOps {
			ops = append(ops, argvJSON(app.ApprovalItemView{Argv: argv}))
		}
		params, truncated = paramsBlock(ops)
	}

	title := truncate(escUntrusted(av.Title), 200)
	em := Embed{Color: colorWarn}
	var desc []string
	switch {
	case av.Privileged:
		em.Title = "Admin action · approve in the dashboard"
		em.Color = colorNeedsMac
		desc = append(desc, "**"+title+"**")
		if pending {
			desc = append(desc, "**Approve in the dashboard.** This action needs your admin password, and passwords are never entered through Discord.")
		}
	case av.LocalOnly:
		em.Title = "Needs approval on the Mac · " + title
		em.Color = colorNeedsMac
		if pending {
			desc = append(desc, "**Approve in the dashboard.** This action can only be approved on the Mac.")
		}
	default:
		em.Title = "Approval · " + title
	}
	em.Title = truncate(em.Title, 256)
	if pending && !av.Privileged && !av.LocalOnly && dashOnly {
		if len(av.Items) > maxCardItems {
			desc = append(desc, fmt.Sprintf("**Approve in the dashboard.** This card has %d items, more than Discord can show.", len(av.Items)))
		} else {
			desc = append(desc, "**Approve in the dashboard.**")
		}
	}
	if !pending {
		st, col := cardState(av, o)
		em.Color = col
		desc = append(desc, "**"+st+"**")
	}
	if o.Note != "" && (pending || av.Status == "approved" || av.Status == "running") {
		desc = append(desc, "**"+escUntrusted(truncate(o.Note, 200))+"**")
	}
	if o.Reason != "" {
		desc = append(desc, "Reason: "+escUntrusted(truncate(o.Reason, 500)))
	}
	if pending && truncated && aboveT1(av.Tier) && !dashOnly {
		desc = append(desc, "Not all parameters fit here, so Approve is off. Open the dashboard to see them all.")
	}
	desc = append(desc, strings.Join(itemLines, "\n"))
	em.Description = strings.Join(desc, "\n\n")

	exp := fmt.Sprintf("<t:%d:R>", av.Expires.Unix())
	tier := escUntrusted(truncate(av.Tier, 12))
	if av.Privileged {
		tier += " · privileged"
	} else if av.LocalOnly {
		tier += " · local only"
	}
	em.Fields = []Field{
		{Name: "Source", Value: sourceName(av.Source), Inline: true},
		{Name: "Tier", Value: tier, Inline: true},
		{Name: "Expires", Value: exp, Inline: true},
	}
	if av.Privileged && len(av.PrivilegedOps) > 0 {
		em.Fields = append(em.Fields, Field{Name: "Runs as admin (exact argv)", Value: params})
	} else {
		em.Fields = append(em.Fields, Field{Name: "Exact parameters", Value: params})
	}
	if av.Reason != "" {
		em.Fields = append(em.Fields, Field{Name: "Why (Claude's words)", Value: truncate("> "+escUntrusted(truncate(av.Reason, 500)), 1000)})
	}
	if av.Impact != "" {
		em.Fields = append(em.Fields, Field{Name: "Impact", Value: escUntrusted(truncate(av.Impact, 300))})
	}
	if len(av.ProtectedStops) > 0 {
		var ls []string
		for i, h := range av.ProtectedStops {
			if i == 8 {
				ls = append(ls, fmt.Sprintf("+%d more", len(av.ProtectedStops)-8))
				break
			}
			ls = append(ls, "• "+escUntrusted(truncate(h.Entry, 100)))
		}
		em.Fields = append(em.Fields, Field{Name: "Stops protected processes", Value: truncate(strings.Join(ls, "\n")+"\nApproving it in the dashboard counts as the one-time protected override.", 1000)})
	}
	if av.Undo.Recipe != "" {
		em.Fields = append(em.Fields, Field{Name: "Undo", Value: escUntrusted(truncate(av.Undo.Recipe, 200)), Inline: true})
	}
	foot := fmt.Sprintf("%s · v%d", av.ApprovalID, av.CardRev)
	if av.Privileged {
		foot = privilegedFooter + " · " + foot
	}
	em.Footer = footerOf(foot)
	for embedChars(em) > embedBudget && len(em.Description) > 200 { // last-resort guard
		em.Description = truncate(em.Description, len(em.Description)-300)
	}

	out := OutMessage{Embeds: []Embed{em}, AllowedMentions: noMentions(), Components: []any{}}
	if !pending {
		if o.ReasonBtn && av.Status == "denied" {
			out.Components = []any{row(btn(2, "Add a reason…", apprID(av, actReason, ""), false))}
		}
		return out
	}
	out.Components = cardComponents(av, o, link, apv, dashOnly, selectMode, truncated)
	return out
}

func embedChars(e Embed) int {
	n := utf8.RuneCountInString(e.Title) + utf8.RuneCountInString(e.Description)
	for _, f := range e.Fields {
		n += utf8.RuneCountInString(f.Name) + utf8.RuneCountInString(f.Value)
	}
	if e.Footer != nil {
		n += utf8.RuneCountInString(e.Footer.Text)
	}
	return n
}

// cardComponents builds the button rows.
func cardComponents(av app.ApprovalView, o cardOpts, link string, apv []app.ApprovalItemView, dashOnly, selectMode, truncated bool) []any {
	var rows []any
	if dashOnly {
		// Deny only, plus the link to the dashboard card. Link buttons carry no interaction.
		r := []map[string]any{}
		if link != "" {
			r = append(r, linkBtn("Open dashboard", link))
		}
		r = append(r, btn(4, "Deny", apprID(av, actNo, ""), false))
		return []any{row(r...)}
	}
	approveOff := truncated && aboveT1(av.Tier)
	anyDashOnly := false
	for _, it := range av.Items {
		if it.Status == string(policy.ItemPending) && it.Approver == "dashboard" {
			anyDashOnly = true
		}
	}
	always := av.AlwaysAllow != nil && av.AlwaysAllow.Offered
	var final []map[string]any
	switch {
	case selectMode:
		opts := make([]map[string]any, 0, len(apv))
		nSel := 0
		for _, it := range apv {
			if len(opts) == maxCardItems {
				break
			}
			sel := o.selected(it.Index)
			if sel {
				nSel++
			}
			opt := map[string]any{
				"label":   truncate(fmt.Sprintf("%d. %s", it.Index+1, oneLine(it.Label+" "+it.Identity)), 100),
				"value":   fmt.Sprint(it.Index),
				"default": sel,
			}
			if d := oneLine(it.Detail); d != "" {
				opt["description"] = truncate(d, 100)
			}
			opts = append(opts, opt)
		}
		rows = append(rows, map[string]any{"type": 1, "components": []any{map[string]any{
			"type": 3, "custom_id": apprID(av, actSel, ""), "placeholder": "Items to approve",
			"min_values": 0, "max_values": len(opts), "options": opts}}})
		final = append(final, btn(3, fmt.Sprintf("Approve selected (%d)", nSel), apprID(av, actOK, ""), nSel == 0 || approveOff))
		final = append(final, btn(4, "Deny all", apprID(av, actNo, ""), false))
	case len(apv) == 1 && len(av.Items) == 1:
		final = append(final, btn(3, "Approve", apprID(av, actOK, ""), approveOff))
		final = append(final, btn(4, "Deny", apprID(av, actNo, ""), false))
	default:
		var ap, dn []map[string]any
		for _, it := range apv {
			ap = append(ap, btn(3, fmt.Sprintf("Approve %d", it.Index+1), apprID(av, actOK, fmt.Sprint(it.Index)), approveOff))
		}
		for _, it := range av.Items {
			if it.Status == string(policy.ItemPending) {
				dn = append(dn, btn(4, fmt.Sprintf("Deny %d", it.Index+1), apprID(av, actNo, fmt.Sprint(it.Index)), false))
			}
		}
		if len(ap) > 0 {
			rows = append(rows, row(ap...))
		}
		if len(dn) > 0 && len(dn) <= maxButtonItems {
			rows = append(rows, row(dn...))
		}
		final = append(final, btn(3, "Approve all", apprID(av, actOK, ""), approveOff))
		final = append(final, btn(4, "Deny all", apprID(av, actNo, ""), false))
	}
	if always {
		final = append(final, btn(2, "Always allow…", apprID(av, actAlways, ""), approveOff))
	}
	if anyDashOnly && link != "" {
		final = append(final, linkBtn("Open dashboard", link))
	}
	rows = append(rows, row(final...))
	return rows
}

// ruleSummary is the one-line description of the exact rule "Always allow…" would create,
// from the engine's draft (DC-48). It never comes from the model.
// ruleScopeText says what the exact-match rule of "Always allow…" covers. A storage rule for
// named items covers exactly those items, not the rest of their category.
func ruleScopeText(av app.ApprovalView) string {
	if av.AlwaysAllow != nil && len(av.AlwaysAllow.Draft) > 0 {
		var r policy.Rule
		if json.Unmarshal(av.AlwaysAllow.Draft, &r) == nil {
			if c, ok := r.Match.Params["item_ids"]; ok && c.Eq != nil {
				var ids []string
				if json.Unmarshal(c.Eq, &ids) == nil && len(ids) > 0 {
					what := "these " + strconv.Itoa(len(ids)) + " items"
					if len(ids) == 1 {
						what = "this one item"
					}
					return "Exact match only: " + what + ", not the rest of the category."
				}
			}
		}
	}
	return "Exact match only."
}

func ruleSummary(av app.ApprovalView) string {
	if av.AlwaysAllow != nil && len(av.AlwaysAllow.Draft) > 0 {
		var r policy.Rule
		if json.Unmarshal(av.AlwaysAllow.Draft, &r) == nil && r.Match.Action != "" {
			parts := []string{r.Match.Action}
			keys := make([]string, 0, len(r.Match.Params))
			for k := range r.Match.Params {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if v := strings.Trim(string(r.Match.Params[k].Eq), `"`); v != "" {
					parts = append(parts, k+"="+v)
				}
			}
			return codeSafe(truncate(strings.Join(parts, " "), 200))
		}
	}
	var names []string
	for _, it := range av.Items {
		names = append(names, it.Action+" "+it.Identity)
		if len(names) == 3 {
			break
		}
	}
	return codeSafe(truncate(strings.Join(names, ", "), 200))
}
