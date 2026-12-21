package discord

import (
	"errors"
	"strconv"
	"strings"
)

// custom_id scheme (discord.md §6.2): mc1:<kind>:<ref>:<ver>:<action>[:<arg>], at most 100 chars.
// It carries references, never decisions or parameters (DC-42).

const customIDPrefix = "mc1"

// Kinds.
const (
	KindApproval = "apr"
	KindBatch    = "bat"
	KindDialog   = "dlg"
	KindIncident = "inc"
	KindDigest   = "dig"
	KindRule     = "rul"
	KindConfirm  = "cfm"
)

var customKinds = map[string]bool{
	KindApproval: true, KindBatch: true, KindDialog: true, KindIncident: true,
	KindDigest: true, KindRule: true, KindConfirm: true,
}

var (
	ErrCustomIDVersion = errors.New("custom_id from an older version")
	ErrCustomIDInvalid = errors.New("malformed custom_id")
)

// CustomID is the parsed form.
type CustomID struct {
	Kind   string
	Ref    string // prefixed id as stored (apr_<ULID>); never INC-0042
	Ver    int
	Action string
	Arg    string // optional
}

// String formats c. It returns "" when the result would break Discord's 100-char limit or a
// field contains the separator.
func (c CustomID) String() string {
	for _, f := range []string{c.Kind, c.Ref, c.Action, c.Arg} {
		if strings.Contains(f, ":") {
			return ""
		}
	}
	if c.Kind == "" || c.Ref == "" || c.Action == "" || c.Ver < 0 {
		return ""
	}
	s := customIDPrefix + ":" + c.Kind + ":" + c.Ref + ":" + strconv.Itoa(c.Ver) + ":" + c.Action
	if c.Arg != "" {
		s += ":" + c.Arg
	}
	if len(s) > 100 {
		return ""
	}
	return s
}

// ParseCustomID parses s. A different scheme prefix yields ErrCustomIDVersion so the caller
// can answer "This card is from an older version".
func ParseCustomID(s string) (CustomID, error) {
	if len(s) > 100 {
		return CustomID{}, ErrCustomIDInvalid
	}
	parts := strings.Split(s, ":")
	if len(parts) < 5 || len(parts) > 6 {
		if len(parts) > 0 && strings.HasPrefix(parts[0], "mc") && parts[0] != customIDPrefix {
			return CustomID{}, ErrCustomIDVersion
		}
		return CustomID{}, ErrCustomIDInvalid
	}
	if parts[0] != customIDPrefix {
		if strings.HasPrefix(parts[0], "mc") {
			return CustomID{}, ErrCustomIDVersion
		}
		return CustomID{}, ErrCustomIDInvalid
	}
	if !customKinds[parts[1]] || parts[2] == "" || parts[4] == "" {
		return CustomID{}, ErrCustomIDInvalid
	}
	ver, err := strconv.Atoi(parts[3])
	if err != nil || ver < 0 {
		return CustomID{}, ErrCustomIDInvalid
	}
	c := CustomID{Kind: parts[1], Ref: parts[2], Ver: ver, Action: parts[4]}
	if len(parts) == 6 {
		c.Arg = parts[5]
	}
	return c, nil
}
