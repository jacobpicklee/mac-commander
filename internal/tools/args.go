package tools

import (
	"encoding/json"
	"math"
	"time"
)

func argString(a M, k string) string {
	s, _ := a[k].(string)
	return s
}

func argInt(a M, k string) (int, bool) {
	switch v := a[k].(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return 0, false
		}
		return int(f), true
	case float64:
		return int(v), true
	case int:
		return v, true
	}
	return 0, false
}

func argIntDef(a M, k string, def int) int {
	if n, ok := argInt(a, k); ok {
		return n
	}
	return def
}

func argBool(a M, k string) bool {
	b, _ := a[k].(bool)
	return b
}

func argStrings(a M, k string) []string {
	l, _ := a[k].([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// isoUTC formats t as RFC 3339 UTC with Z (tools.md §1.8).
func isoUTC(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// isoUTCms keeps milliseconds (process start times).
func isoUTCms(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z07:00") }

// round1 rounds to one decimal (percent fields).
func round1(f float64) float64 { return math.Round(f*10) / 10 }
