package discord

import (
	"strings"
	"testing"
)

func TestCustomIDRoundTrip(t *testing.T) {
	cases := []CustomID{
		{Kind: KindApproval, Ref: "apr_01JH6W8Q3K2M9T4V7XN5B0CDEF", Ver: 3, Action: "ok"},
		{Kind: KindBatch, Ref: "apr_01JH6W8Q3K2M9T4V7XN5B0CDEF", Ver: 5, Action: "sel"},
		{Kind: KindDialog, Ref: "dlg_01JH6X1A3K2M9T4V7XN5B0CDEF", Ver: 2, Action: "press", Arg: "1"},
		{Kind: KindIncident, Ref: "inc_01JH6V0Z3K2M9T4V7XN5B0CDEF", Ver: 1, Action: "diag"},
		{Kind: KindConfirm, Ref: "pause", Ver: 1, Action: "resume"},
	}
	for _, c := range cases {
		s := c.String()
		if s == "" || len(s) > 100 {
			t.Fatalf("format %+v = %q", c, s)
		}
		got, err := ParseCustomID(s)
		if err != nil || got != c {
			t.Errorf("round trip %q: %+v, %v", s, got, err)
		}
	}
	if got := (CustomID{Kind: KindApproval, Ref: "apr_01JH6W8Q3K2M9T4V7XN5B0CDEF", Ver: 3, Action: "ok"}).String(); got != "mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:ok" {
		t.Errorf("format = %q", got)
	}
}

func TestCustomIDRejects(t *testing.T) {
	if _, err := ParseCustomID("mc2:apr:apr_x:1:ok"); err != ErrCustomIDVersion {
		t.Errorf("mc2: %v", err)
	}
	for _, s := range []string{"", "garbage", "mc1:zzz:apr_x:1:ok", "mc1:apr:apr_x:x:ok", "mc1:apr::1:ok", "mc1:apr:apr_x:1", "mc1:apr:apr_x:-1:ok", "mc1:apr:a:1:b:c:d", "mc1:apr:" + strings.Repeat("x", 100) + ":1:ok"} {
		if _, err := ParseCustomID(s); err == nil {
			t.Errorf("ParseCustomID(%q) accepted", s)
		}
	}
	// Formatting refuses separators and over-long ids.
	if (CustomID{Kind: "apr", Ref: "a:b", Ver: 1, Action: "ok"}).String() != "" {
		t.Error("separator in ref accepted")
	}
	if (CustomID{Kind: "apr", Ref: strings.Repeat("x", 95), Ver: 1, Action: "ok"}).String() != "" {
		t.Error("over-long id accepted")
	}
}
