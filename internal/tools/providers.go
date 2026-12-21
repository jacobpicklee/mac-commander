package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	cursorProp   = `"cursor":{"type":"string","pattern":"^c_[A-Za-z0-9_-]{8,200}$"}`
	maxBytesProp = `"max_bytes":{"type":"integer","minimum":1024,"maximum":32768,"default":8192}`
)

func decodeDoc(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// biggestList returns the key of the longest top-level array in m.
func biggestList(m M) string {
	best, n := "", -1
	for k, v := range m {
		if l, ok := v.([]any); ok && len(l) > n {
			best, n = k, len(l)
		}
	}
	return best
}

// asOfOf picks the document's own freshness stamp, if any.
func asOfOf(m M) string {
	for _, k := range []string{"as_of", "collected_at", "taken_at", "updated_at", "scanned_at"} {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// matchQuery reports whether any string inside v contains q (case-insensitive).
func matchQuery(v any, q string) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(strings.ToLower(t), q)
	case M:
		for _, x := range t {
			if matchQuery(x, q) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if matchQuery(x, q) {
				return true
			}
		}
	}
	return false
}

func (r *Registry) inventoryGet() *Tool {
	return &Tool{
		Name: "inventory_get", Title: "Inventory section", Tier: "T0", Cap: LargeCap,
		Description: "One inventory section (apps, startup items, ports, security settings, and so on) with change history. Use to answer \"what is installed or running at startup\". Data may be up to a day old; check meta.as_of.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["section"],"properties":{
  "section":{"enum":["hardware","displays","peripherals","os","updates","security","apps","brew","running_apps",
    "startup_items","extensions","network","ports","volumes","snapshots","smart","time_machine","crash_reports","btm","changes"]},
  "filter":{"type":"object","additionalProperties":false,"properties":{
    "query":{"type":"string","maxLength":100,"description":"Substring of name, label or bundle id."},
    "since":{"type":"string","format":"date-time"},
    "orphan":{"type":"boolean","description":"startup_items and apps: only items whose program or owner app is missing."},
    "scope":{"enum":["user_agent","global_agent","global_daemon","login_item","btm"],"description":"startup_items only."},
    "unused_days":{"type":"integer","minimum":1,"maximum":3650,"description":"apps only: not used for this many days."}}},
  "sort":{"enum":["name","size","last_used","changed_at"],"default":"name"},
  "limit":{"type":"integer","minimum":1,"maximum":100,"default":25},` + cursorProp + `,"max_bytes":{"type":"integer","minimum":1024,"maximum":32768,"default":16384}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Inventory == nil {
				return nil, Errorf("unavailable", "busy", true, "Try again later.", M{"retry_after_s": 60}, "The inventory is not ready yet.")
			}
			section := argString(a, "section")
			filter, _ := a["filter"].(M)
			limit := argIntDef(a, "limit", 25)
			var raw json.RawMessage
			var err error
			if section == "changes" {
				var since int64
				if s, _ := filter["since"].(string); s != "" {
					if t, e := parseTime(s); e == nil {
						since = t.UnixMilli()
					}
				}
				raw, err = r.d.Inventory.Changes(ctx, since, 100)
			} else {
				if !slices.Contains(r.d.Inventory.Sections(), section) {
					return nil, Errorf("invalid", "not_found", false, "Pick another section.", M{"what": "section"}, "The %s section is not collected on this Mac yet.", section)
				}
				raw, err = r.d.Inventory.Section(ctx, section)
			}
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					return nil, Errorf("failed", "timeout", true, "Try again.", M{"budget_s": 60}, "Reading the %s section took too long.", section)
				}
				return nil, Errorf("unavailable", "busy", true, "Try again later.", nil, "The %s section could not be read right now.", section)
			}
			doc, err := decodeDoc(raw)
			if err != nil {
				return nil, err
			}
			m, ok := doc.(M)
			if !ok {
				m = M{"items": doc}
			}
			asOf := asOfOf(m)
			listKey := biggestList(m)
			if listKey != "" {
				l := m[listKey].([]any)
				if q := strings.ToLower(strings.TrimSpace(argString(filter, "query"))); q != "" {
					kept := l[:0:0]
					for _, e := range l {
						if matchQuery(e, q) {
							kept = append(kept, e)
						}
					}
					l = kept
				}
				if o, ok := filter["orphan"].(bool); ok && o {
					kept := l[:0:0]
					for _, e := range l {
						if em, ok := e.(M); ok {
							if om, ok := em["orphan"].(M); ok && om["is"] == true {
								kept = append(kept, e)
							} else if em["orphan"] == true {
								kept = append(kept, e)
							}
						}
					}
					l = kept
				}
				if sc := argString(filter, "scope"); sc != "" {
					kept := l[:0:0]
					for _, e := range l {
						if em, ok := e.(M); ok && em["scope"] == sc {
							kept = append(kept, e)
						}
					}
					l = kept
				}
				total := len(l)
				if len(l) > limit {
					l = l[:limit]
				}
				m[listKey] = l
				m["total"] = total
			}
			delete(m, "next") // the provider's own HTTP paging is not used here
			data := SplitUntrusted(m, r.home).(M)
			data["section"] = section
			res := &Result{Data: data, AsOf: asOf, Summary: fmt.Sprintf("inventory %s", section)}
			if listKey != "" {
				res.ListPath = []string{listKey}
			}
			return res, nil
		},
	}
}

func (r *Registry) storageOverview() *Tool {
	return &Tool{
		Name: "storage_overview", Title: "Storage overview", Tier: "T0",
		Description: "Volume usage, local snapshots, and the largest top-level folders in the home folder. Use for \"how full is the disk and where did it go\". For what can be removed use storage_reclaimable.",
		Schema:      json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Storage == nil {
				return nil, Errorf("unavailable", "busy", true, "Try again later.", nil, "Storage data is not ready yet.")
			}
			raw, err := r.d.Storage.Overview(ctx)
			if err != nil {
				return nil, Errorf("unavailable", "busy", true, "Try again later.", nil, "Storage data could not be read right now.")
			}
			doc, err := decodeDoc(raw)
			if err != nil {
				return nil, err
			}
			m, ok := doc.(M)
			if !ok {
				m = M{"value": doc}
			}
			asOf := asOfOf(m)
			data := SplitUntrusted(m, r.home).(M)
			res := &Result{Data: data, AsOf: asOf, Summary: "storage overview"}
			if k := biggestList(data); k != "" {
				res.ListPath = []string{k}
			}
			return res, nil
		},
	}
}

var categoryEnum = `["user_caches","dev_xcode_derived_data","dev_xcode_archives","dev_xcode_device_support","dev_sim_unavailable",
  "pkg_brew","pkg_pip","pkg_npm","pkg_pnpm","pkg_yarn","pkg_bun","pkg_cargo","pkg_uv","pkg_go_build","container_prune","container_volumes",
  "ml_models","old_installers","large_old_files","ios_backups","app_leftovers","apfs_snapshots","trash","mail_attachments","system_data"]`

func normCat(s string) string {
	return strings.NewReplacer(".", "_", "-", "_").Replace(strings.ToLower(s))
}

func (r *Registry) storageReclaimable() *Tool {
	return &Tool{
		Name: "storage_reclaimable", Title: "Reclaimable space", Tier: "T0",
		Description: "Categorized reclaimable space with sizes, tier and the safe action per category; optionally the items inside. Use to plan cleanup. Items inside protected projects are never offered. Nothing is removed by this call.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{
  "category_ids":{"type":"array","uniqueItems":true,"items":{"enum":` + categoryEnum + `},"description":"Default: all."},
  "include_items":{"type":"boolean","default":false},
  "item_limit":{"type":"integer","minimum":1,"maximum":25,"default":10,"description":"Items per category."},
  "min_bytes":{"type":"integer","minimum":0,"default":0},
  "refresh":{"type":"boolean","default":false,"description":"Queue a rescan if the cache is older than 1 h. Returns the cache now."},
  ` + cursorProp + `,` + maxBytesProp + `}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Storage == nil {
				return nil, Errorf("unavailable", "busy", true, "Try again later.", nil, "Storage data is not ready yet.")
			}
			raw, err := r.d.Storage.Overview(ctx)
			if err != nil {
				return nil, Errorf("unavailable", "busy", true, "Try again later.", nil, "Storage data could not be read right now.")
			}
			doc, err := decodeDoc(raw)
			if err != nil {
				return nil, err
			}
			m, _ := doc.(M)
			want := map[string]bool{}
			for _, c := range argStrings(a, "category_ids") {
				want[normCat(c)] = true
			}
			minBytes := int64(argIntDef(a, "min_bytes", 0))
			itemLimit := argIntDef(a, "item_limit", 10)
			var cats []any
			src, _ := m["reclaimable"].([]any)
			if src == nil {
				src, _ = m["categories"].([]any)
			}
			for _, c := range src {
				cm, ok := c.(M)
				if !ok {
					continue
				}
				id, _ := cm["id"].(string)
				if id == "" {
					id, _ = cm["category_id"].(string)
				}
				if len(want) > 0 && !want[normCat(id)] {
					continue
				}
				if b, ok := cm["bytes"].(json.Number); ok {
					if n, _ := b.Int64(); n < minBytes {
						continue
					}
				}
				if argBool(a, "include_items") && id != "" {
					if ir, err := r.d.Storage.Reclaimable(ctx, id); err == nil {
						if idoc, err := decodeDoc(ir); err == nil {
							if im, ok := idoc.(M); ok {
								if items, ok := im["items"].([]any); ok {
									if len(items) > itemLimit {
										items = items[:itemLimit]
									}
									cm["items"] = items
								}
							}
						}
					}
				}
				cats = append(cats, cm)
			}
			if cats == nil {
				cats = []any{}
			}
			data := M{"categories": cats}
			if sc, ok := m["scan"]; ok {
				data["scan"] = sc
			}
			data = SplitUntrusted(data, r.home).(M)
			return &Result{Data: data, AsOf: asOfOf(m), ListPath: []string{"categories"},
				Summary: fmt.Sprintf("%d categories", len(cats))}, nil
		},
	}
}
