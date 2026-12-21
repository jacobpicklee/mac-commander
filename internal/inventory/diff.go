package inventory

import (
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"sort"
)

// item is one inventory entity: a JSON object with a unique string "key".
type item = map[string]any

// toItems converts a slice of typed entities (each with a json:"key" field) to items, sorted
// by key. The JSON round trip also normalizes number types for diffing.
func toItems(v any) ([]item, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out []item
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return keyOf(out[i]) < keyOf(out[j]) })
	return out, nil
}

func keyOf(it item) string { s, _ := it["key"].(string); return s }

// canonical returns the stored body (all fields) and the hash input (volatile removed), IV-01.
func canonical(items []item, volatile map[string]bool) (body []byte, hash [32]byte, err error) {
	body, err = json.Marshal(map[string]any{"items": items})
	if err != nil {
		return nil, hash, err
	}
	if len(volatile) == 0 {
		return body, sha256.Sum256(body), nil
	}
	stripped := make([]item, len(items))
	for i, it := range items {
		c := make(item, len(it))
		for k, v := range it {
			if !volatile[k] {
				c[k] = v
			}
		}
		stripped[i] = c
	}
	hb, err := json.Marshal(map[string]any{"items": stripped})
	if err != nil {
		return nil, hash, err
	}
	return body, sha256.Sum256(hb), nil
}

// change is one inventory_changes row before it is stored.
type change struct {
	Kind     string // added | removed | changed
	Key      string
	Before   item
	After    item
	Fields   []string
	Security bool
}

// diffRules say which fields count for a section (IV-02).
type diffRules struct {
	volatile map[string]bool
	// watch, when non-nil, restricts `changed` events to these fields.
	watch map[string]bool
	// security marks a change as security-relevant (IV-06).
	security func(c *change) bool
}

// diffItems computes added, removed and changed entities between two sorted item lists.
func diffItems(prev, cur []item, r diffRules) []change {
	pm := make(map[string]item, len(prev))
	for _, p := range prev {
		pm[keyOf(p)] = p
	}
	seen := make(map[string]bool, len(cur))
	var out []change
	for _, c := range cur {
		k := keyOf(c)
		seen[k] = true
		p, ok := pm[k]
		if !ok {
			ch := change{Kind: "added", Key: k, After: c}
			if r.security != nil {
				ch.Security = r.security(&ch)
			}
			out = append(out, ch)
			continue
		}
		var fields []string
		for f, v := range c {
			if r.volatile[f] || f == "key" || (r.watch != nil && !r.watch[f]) {
				continue
			}
			if !reflect.DeepEqual(v, p[f]) {
				fields = append(fields, f)
			}
		}
		for f := range p {
			if _, ok := c[f]; !ok && !r.volatile[f] && f != "key" && (r.watch == nil || r.watch[f]) {
				fields = append(fields, f)
			}
		}
		if len(fields) > 0 {
			sort.Strings(fields)
			ch := change{Kind: "changed", Key: k, Before: p, After: c, Fields: fields}
			if r.security != nil {
				ch.Security = r.security(&ch)
			}
			out = append(out, ch)
		}
	}
	for _, p := range prev {
		if k := keyOf(p); !seen[k] {
			ch := change{Kind: "removed", Key: k, Before: p}
			if r.security != nil {
				ch.Security = r.security(&ch)
			}
			out = append(out, ch)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func hasField(fields []string, names ...string) bool {
	for _, f := range fields {
		for _, n := range names {
			if f == n {
				return true
			}
		}
	}
	return false
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
