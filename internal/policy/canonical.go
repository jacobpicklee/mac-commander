package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode"
	"unicode/utf8"
)

// Canonical parameters (policy.md §1): a JSON object with sorted keys, compact, no HTML
// escaping, numbers kept as written. The encoding matches audit.Canonical, so the audit row's
// params and the hashed params are the same bytes.
//
// Text rules: valid UTF-8, no control characters, no bidi overrides or isolates, no
// zero-width or other format characters, no line or paragraph separators, no U+FFFD (the
// decoder's stand-in for an invalid escape). No M4 field allows control characters; a future
// field that does (a dialog text constraint) must be added to textAllowsControls.
//
// NFC limit: Go's standard library has no Unicode normalization and golang.org/x/text is
// not available, so Prepare does NOT normalize to NFC. Two spellings of the same name in
// different normal forms hash differently. That is safe for policy: every decision about a
// path uses the resolver's realpath (APFS is normalization-insensitive and returns its own
// stored form), bundle ids and labels are ASCII by their patterns, and an unnormalized
// duplicate can only create a second card, never widen one.

const (
	maxParamsBytes = 64 << 10
	maxParamsDepth = 8
)

// textAllowsControls lists JSON pointers whose strings may hold \n and \t: only the tool
// envelope's free-text reason, which Prepare drops before hashing.
func textAllowsControls(ptr string) bool { return ptr == "/reason" }

func verr(code, ptr, msg string) *ValidationError {
	return &ValidationError{Code: code, Pointer: ptr, Message: msg}
}

// canonicalize checks and re-encodes a params object.
func canonicalize(raw json.RawMessage) (Params, *ValidationError) {
	m, ve := parseObject(raw)
	if ve != nil {
		return nil, ve
	}
	out, err := encodeCanonical(m)
	if err != nil {
		return nil, verr("params.encode", "", "the parameters could not be encoded")
	}
	return out, nil
}

// parseObject decodes and checks a params object (numbers stay json.Number).
func parseObject(raw json.RawMessage) (map[string]any, *ValidationError) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, verr("params.missing", "", "the parameters are missing")
	}
	if len(raw) > maxParamsBytes {
		return nil, verr("params.too_large", "", "the parameters are larger than 64 KiB")
	}
	if !utf8.Valid(raw) {
		return nil, verr("text.utf8", "", "the parameters are not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, e := readValue(dec, "", 0)
	if e != nil {
		return nil, e
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, verr("params.not_object", "", "the parameters must be a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, verr("params.trailing", "", "there is data after the parameters object")
	}
	return m, nil
}

// readValue reads one JSON value token by token, so duplicate keys are caught (two parsers
// reading different values from one object is a classic injection).
func readValue(dec *json.Decoder, ptr string, depth int) (any, *ValidationError) {
	if depth > maxParamsDepth {
		return nil, verr("params.depth", ptr, "the parameters nest too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, verr("params.json", ptr, "the parameters are not valid JSON")
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, verr("params.json", ptr, "the parameters are not valid JSON")
				}
				k, ok := kt.(string)
				if !ok {
					return nil, verr("params.json", ptr, "an object key is not a string")
				}
				kp := ptr + "/" + pointerEscape(k)
				if e := checkText(k, kp, false); e != nil {
					return nil, e
				}
				if _, dup := m[k]; dup {
					return nil, verr("params.duplicate_key", kp, "a key appears twice")
				}
				v, e := readValue(dec, kp, depth+1)
				if e != nil {
					return nil, e
				}
				m[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, verr("params.json", ptr, "the parameters are not valid JSON")
			}
			return m, nil
		case '[':
			a := []any{}
			for i := 0; dec.More(); i++ {
				v, e := readValue(dec, ptr+"/"+strconv.Itoa(i), depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, verr("params.json", ptr, "the parameters are not valid JSON")
			}
			return a, nil
		}
		return nil, verr("params.json", ptr, "the parameters are not valid JSON")
	case string:
		if e := checkText(t, ptr, textAllowsControls(ptr)); e != nil {
			return nil, e
		}
		return t, nil
	case json.Number, bool, nil:
		return t, nil
	}
	return nil, verr("params.json", ptr, "the parameters are not valid JSON")
}

func pointerEscape(k string) string {
	if len(k) > 64 {
		k = k[:64]
	}
	b := make([]byte, 0, len(k))
	for i := 0; i < len(k); i++ {
		switch k[i] {
		case '~':
			b = append(b, '~', '0')
		case '/':
			b = append(b, '~', '1')
		default:
			b = append(b, k[i])
		}
	}
	return string(b)
}

// badRune reports characters never allowed in parameter text.
func badRune(r rune, allowControls bool) (string, bool) {
	switch {
	case r == utf8.RuneError:
		return "text.invalid", true
	case allowControls && (r == '\n' || r == '\t'):
		return "", false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return "text.control", true
	case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c:
		return "text.bidi", true
	case (r >= 0x200b && r <= 0x200d) || r == 0x2060 || r == 0xfeff || r == 0x180e:
		return "text.zero_width", true
	case r == 0x2028 || r == 0x2029:
		return "text.control", true
	case unicode.Is(unicode.Cf, r):
		return "text.format", true
	}
	return "", false
}

func checkText(s, ptr string, allowControls bool) *ValidationError {
	for _, r := range s {
		if code, bad := badRune(r, allowControls); bad {
			return verr(code, ptr, "the text holds a control, bidi or invisible character")
		}
	}
	return nil
}

func encodeCanonical(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// envelope keys that belong to the tool call, not to the action (tools.md §3.1): they are
// shown on the card or link the incident, but never change what runs, so they are dropped
// before hashing. A privileged_run tool call's nested "params" object is unwrapped.
func stripEnvelope(name string, v map[string]any) (map[string]any, *ValidationError) {
	if r, ok := v["reason"]; ok {
		s, isStr := r.(string)
		if !isStr || utf8.RuneCountInString(s) < 3 || utf8.RuneCountInString(s) > 300 {
			return nil, verr("reason.invalid", "/reason", "reason must be a string of 3 to 300 characters")
		}
		delete(v, "reason")
	}
	if r, ok := v["incident_id"]; ok {
		s, isStr := r.(string)
		if !isStr || !incidentRe.MatchString(s) {
			return nil, verr("incident_id.invalid", "/incident_id", "incident_id is not a valid incident id")
		}
		delete(v, "incident_id")
	}
	if name == "storage_clean" {
		if d, ok := v["dry_run"]; ok {
			if _, isBool := d.(bool); !isBool {
				return nil, verr("dry_run.invalid", "/dry_run", "dry_run must be a boolean")
			}
			delete(v, "dry_run") // Decide is the same for a dry run (§8.2)
		}
	}
	if isPrivileged(name) {
		if op, ok := v["op"]; ok {
			if s, _ := op.(string); "privileged_run."+s != name {
				return nil, verr("op.mismatch", "/op", "op does not match the action")
			}
			delete(v, "op")
		}
		if inner, ok := v["params"]; ok {
			m, isObj := inner.(map[string]any)
			if !isObj || len(v) != 1 {
				return nil, verr("params.shape", "/params", "params must be the only object next to op and reason")
			}
			v = m
		}
	}
	return v, nil
}

// prepare is Prepare (step 0).
func prepare(name string, params json.RawMessage, e *Env) (Action, *ValidationError) {
	spec, ok := lookup(name)
	if !ok {
		return Action{}, &ValidationError{Code: string(E_UNKNOWN_ACTION), Message: "there is no action with that name"}
	}
	m, ve := parseObject(params)
	if ve != nil {
		return Action{}, ve
	}
	m, ve = stripEnvelope(name, m)
	if ve != nil {
		return Action{}, ve
	}
	c, err := encodeCanonical(m)
	if err != nil {
		return Action{}, verr("params.encode", "", "the parameters could not be encoded")
	}
	if ve := spec.Validate(c, envOr(e)); ve != nil {
		return Action{}, ve
	}
	return Action{Name: name, Params: c, Hash: HashOf(name, c)}, nil
}

// IsUnknownAction reports whether a Prepare error means the name is not in the catalog.
func IsUnknownAction(ve *ValidationError) bool {
	return ve != nil && ve.Code == string(E_UNKNOWN_ACTION)
}

// ValidationReason maps a Prepare or Check error to its step-0 reason code.
func ValidationReason(ve *ValidationError) ReasonCode {
	if IsUnknownAction(ve) {
		return E_UNKNOWN_ACTION
	}
	return E_INVALID_PARAMS
}

// ValidationDecision is the step-0 refusal Decide returns for a Prepare error, for callers
// that refuse before resolving.
func ValidationDecision(name string, ve *ValidationError) Decision {
	return validationDeny(name, ve)
}

func envOr(e *Env) *Env {
	if e == nil {
		return &Env{}
	}
	return e
}
