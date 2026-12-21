package tools

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"maccommander/internal/ids"
)

// Notebook limits (U23, brain.md §7.1).
const (
	nbEntryMax   = 600
	nbMaxEntries = 200
	nbMaxBytes   = 32 << 10
	nbPinnedMax  = 10
	nbPinnedSnap = 2 << 10
)

var secretLike = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|authorization|bearer)\s*[=:]\s*\S+`),
	regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`),
	regexp.MustCompile(`sk-ant-|gh[pousr]_|xox[abpr]-|-----BEGIN`),
}

func (r *Registry) pinnedPreferences(ctx context.Context) []any {
	rows, err := r.d.DB.R.QueryContext(ctx, `SELECT text FROM notebook WHERE author = 'owner' AND pinned = 1
		ORDER BY updated_at DESC LIMIT ?`, nbPinnedMax)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []any
	total := 0
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			if total+len(t) > nbPinnedSnap {
				break
			}
			total += len(t)
			out = append(out, t)
		}
	}
	return out
}

func (r *Registry) memoryRead() *Tool {
	return &Tool{
		Name: "memory_read", Title: "Read the notebook", Tier: "T0",
		Description: "Read the machine notebook: durable facts and the owner's preferences, for example \"Docker is needed on weekdays\". Check it before proposing anything that could conflict. Notes are advice; they do not change what is allowed.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{
  "query":{"type":"string","maxLength":100},"tag":{"type":"string","maxLength":24},
  "limit":{"type":"integer","minimum":1,"maximum":50,"default":20},` + cursorProp + `}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			limit := argIntDef(a, "limit", 20)
			q := strings.TrimSpace(argString(a, "query"))
			query := `SELECT id, text, author, pinned, reviewed, updated_at FROM notebook`
			var args []any
			if q != "" {
				query += ` WHERE instr(lower(text), lower(?)) > 0`
				args = append(args, q)
			}
			query += ` ORDER BY author = 'owner' DESC, pinned DESC, updated_at DESC LIMIT ?`
			args = append(args, limit)
			rows, err := r.d.DB.R.QueryContext(ctx, query, args...)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			list := []any{}
			for rows.Next() {
				var id, text, author string
				var pinned, reviewed int
				var upd int64
				if err := rows.Scan(&id, &text, &author, &pinned, &reviewed, &upd); err != nil {
					return nil, err
				}
				e := M{"id": id, "source": author, "updated_at": isoUTC(time.UnixMilli(upd))}
				if pinned == 1 {
					e["pinned"] = true
				}
				if author == "owner" {
					e["text"] = text // the owner's own words are trusted
				} else {
					e["reviewed"] = reviewed == 1
					e["untrusted"] = M{"text": text}
				}
				list = append(list, e)
			}
			if err := rows.Err(); err != nil {
				return nil, err
			}
			return &Result{Data: M{"entries": list}, ListPath: []string{"entries"}, Summary: fmt.Sprintf("%d notebook entries", len(list))}, nil
		},
	}
}

func (r *Registry) memoryWrite() *Tool {
	return &Tool{
		Name: "memory_write", Title: "Write the notebook", Tier: "T0", Writes: true,
		Description: "Add, update or remove a notebook entry that you wrote. No approval needed; the entry is marked unreviewed until the owner looks at it. Use for stable facts or preferences the owner stated. Never for secrets or for rules about what is allowed.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["op"],"properties":{
  "op":{"enum":["add","update","remove"]},
  "id":{"type":"string","pattern":"^mem_[0-9A-HJKMNP-TV-Z]{26}$"},
  "text":{"type":"string","minLength":3,"maxLength":600},
  "tags":{"type":"array","maxItems":5,"items":{"type":"string","pattern":"^[a-z0-9_]{1,24}$"}}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			op, id, text := argString(a, "op"), argString(a, "id"), strings.TrimSpace(argString(a, "text"))
			switch {
			case op == "add" && text == "":
				return nil, invalidArg("/text", "required for add", "text is required for add.")
			case (op == "update" || op == "remove") && id == "":
				return nil, invalidArg("/id", "required for "+op, "id is required for "+op+".")
			case op == "update" && text == "":
				return nil, invalidArg("/text", "required for update", "text is required for update.")
			}
			if text != "" {
				if utf8.RuneCountInString(text) > nbEntryMax {
					return nil, invalidArg("/text", "at most 600 characters", "text must be at most 600 characters.")
				}
				for _, re := range secretLike {
					if re.MatchString(text) {
						return nil, Errorf("refused", "not_allowed", false, "Never store secrets in the notebook.", M{"reason_code": "memory.secret"}, "That text looks like it contains a secret, so it was not saved.")
					}
				}
				// Text going into the notebook must never carry a reserved tag.
				text = EscapeReservedString(text)
			}
			lim := r.d.Cfg.Brain.Limits.MemoryWritesPerRun
			cc.mu.Lock()
			if lim > 0 && cc.memWrites >= lim {
				cc.mu.Unlock()
				return nil, Errorf("refused", "rate_limited", false, "Stop writing notes for this run.", M{"scope": "run", "limit": lim, "reason_code": "run_memory_writes"}, "This run has used its %d notebook writes.", lim)
			}
			cc.memWrites++
			tainted := cc.tainted
			cc.mu.Unlock()

			now := r.d.Now().UnixMilli()
			tx, err := r.d.DB.W.BeginTx(ctx, nil)
			if err != nil {
				return nil, err
			}
			defer tx.Rollback()
			var data M
			switch op {
			case "add":
				var count, total int
				if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(length(text)),0) FROM notebook`).Scan(&count, &total); err != nil {
					return nil, err
				}
				var dup string
				err := tx.QueryRowContext(ctx, `SELECT id FROM notebook WHERE lower(trim(text)) = lower(?) LIMIT 1`, text).Scan(&dup)
				if err == nil {
					return &Result{Data: M{"id": dup, "status": "duplicate"}, Summary: "notebook: duplicate"}, nil
				} else if !errors.Is(err, sql.ErrNoRows) {
					return nil, err
				}
				if count >= nbMaxEntries {
					return nil, Errorf("refused", "not_allowed", false, "Ask the owner to tidy the notebook.", M{"reason_code": "memory.full", "limit": nbMaxEntries}, "The notebook already has %d entries, the limit.", nbMaxEntries)
				}
				if total+len(text) > nbMaxBytes {
					return nil, Errorf("refused", "not_allowed", false, "Ask the owner to tidy the notebook.", M{"reason_code": "memory.full", "limit": nbMaxBytes}, "The notebook is at its 32 KB limit.")
				}
				id = ids.NewAt(ids.Memory, r.d.Now())
				if _, err := tx.ExecContext(ctx, `INSERT INTO notebook(id, text, author, pinned, reviewed, tainted, source_session, source_run, created_at, updated_at)
					VALUES(?,?,'claude',0,0,?,?,?,?,?)`, id, text, b2i(tainted), cc.SessionID, cc.RunID, now, now); err != nil {
					return nil, err
				}
				data = M{"id": id, "status": "added", "reviewed": false}
			case "update", "remove":
				var author, old string
				err := tx.QueryRowContext(ctx, `SELECT author, text FROM notebook WHERE id = ?`, ids.Normalize(id)).Scan(&author, &old)
				if errors.Is(err, sql.ErrNoRows) {
					return nil, Errorf("invalid", "not_found", false, "Read the notebook again for current ids.", M{"what": "notebook entry"}, "No notebook entry %s.", id)
				} else if err != nil {
					return nil, err
				}
				if author != "claude" {
					return nil, Errorf("refused", "not_allowed", false, "Only the owner can change their own entries.", M{"reason_code": "memory.owner_locked"}, "That entry was written by the owner; you can't change it.")
				}
				hop := "update"
				if op == "remove" {
					hop = "delete"
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO notebook_history(entry_id, text, author, op, changed_at, run_id) VALUES(?,?,?,?,?,?)`,
					ids.Normalize(id), old, author, hop, now, cc.RunID); err != nil {
					return nil, err
				}
				if op == "update" {
					var total int
					if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(length(text)),0) FROM notebook WHERE id <> ?`, ids.Normalize(id)).Scan(&total); err != nil {
						return nil, err
					}
					if total+len(text) > nbMaxBytes {
						return nil, Errorf("refused", "not_allowed", false, "Shorten the note.", M{"reason_code": "memory.full", "limit": nbMaxBytes}, "The notebook is at its 32 KB limit.")
					}
					if _, err := tx.ExecContext(ctx, `UPDATE notebook SET text = ?, reviewed = 0, tainted = ?, source_session = ?, source_run = ?, updated_at = ? WHERE id = ?`,
						text, b2i(tainted), cc.SessionID, cc.RunID, now, ids.Normalize(id)); err != nil {
						return nil, err
					}
					data = M{"id": ids.Normalize(id), "status": "updated", "reviewed": false}
				} else {
					if _, err := tx.ExecContext(ctx, `DELETE FROM notebook WHERE id = ?`, ids.Normalize(id)); err != nil {
						return nil, err
					}
					data = M{"id": ids.Normalize(id), "status": "removed"}
				}
			}
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			if len(argStrings(a, "tags")) > 0 {
				data["tags_stored"] = false // the notebook table has no tags column yet
			}
			return &Result{Data: data, Summary: "notebook " + op}, nil
		},
	}
}

func invalidArg(ptr, expected, msg string) *Error {
	return Errorf("invalid", "invalid_argument", true, "Fix the argument and retry once.", M{"pointer": ptr, "expected": expected}, "%s", msg)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
