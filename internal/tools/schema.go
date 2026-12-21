package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// schema is the subset of JSON Schema 2020-12 the catalog uses (tools.md §1.1): object,
// array, string, integer, number, boolean, enum, required, additionalProperties:false,
// min/max, length, pattern, items, minItems/maxItems/uniqueItems, format date-time and
// default. $ref/$defs are inlined in the published text, so they never reach here.
type schema struct {
	Type                 string             `json:"type"`
	Properties           map[string]*schema `json:"properties"`
	Required             []string           `json:"required"`
	AdditionalProperties *bool              `json:"additionalProperties"`
	Enum                 []any              `json:"enum"`
	Minimum              *float64           `json:"minimum"`
	Maximum              *float64           `json:"maximum"`
	MinLength            *int               `json:"minLength"`
	MaxLength            *int               `json:"maxLength"`
	Pattern              string             `json:"pattern"`
	Format               string             `json:"format"`
	Items                *schema            `json:"items"`
	MinItems             *int               `json:"minItems"`
	MaxItems             *int               `json:"maxItems"`
	UniqueItems          bool               `json:"uniqueItems"`
	Default              any                `json:"default"`

	re *regexp.Regexp
}

func parseSchema(raw []byte) (*schema, error) {
	var s schema
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if s.Type != "object" {
		return nil, fmt.Errorf("top-level schema must be an object")
	}
	if err := s.compile(); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *schema) compile() error {
	if s.Pattern != "" {
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return err
		}
		s.re = re
	}
	for _, p := range s.Properties {
		if err := p.compile(); err != nil {
			return err
		}
	}
	if s.Items != nil {
		return s.Items.compile()
	}
	return nil
}

// validationError carries a JSON pointer and what was expected (tools.md §1.4).
type validationError struct {
	Pointer, Expected, Msg string
}

func (e *validationError) Error() string { return e.Msg }

// validate checks v (decoded with UseNumber) against s and fills defaults for missing
// top-level properties of objects.
func (s *schema) validate(v any, ptr string) *validationError {
	bad := func(expected, format string, a ...any) *validationError {
		p := ptr
		if p == "" {
			p = "/"
		}
		return &validationError{Pointer: p, Expected: expected, Msg: fmt.Sprintf(format, a...)}
	}
	name := strings.TrimPrefix(ptr, "/")
	if name == "" {
		name = "arguments"
	}
	if len(s.Enum) > 0 {
		for _, e := range s.Enum {
			if jsonEqual(e, v) {
				return nil
			}
		}
		return bad("one of "+enumList(s.Enum), "%s must be one of %s.", name, enumList(s.Enum))
	}
	switch s.Type {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return bad("object", "%s must be an object.", name)
		}
		for k, x := range m {
			ps, ok := s.Properties[k]
			if !ok {
				if s.AdditionalProperties != nil && !*s.AdditionalProperties {
					return &validationError{Pointer: ptr + "/" + k, Expected: "no such property",
						Msg: fmt.Sprintf("unknown argument %q.", k)}
				}
				continue
			}
			if err := ps.validate(x, ptr+"/"+k); err != nil {
				return err
			}
		}
		for _, r := range s.Required {
			if _, ok := m[r]; !ok {
				return &validationError{Pointer: ptr + "/" + r, Expected: "required", Msg: fmt.Sprintf("%s is required.", r)}
			}
		}
		for k, ps := range s.Properties {
			if _, ok := m[k]; !ok && ps.Default != nil {
				m[k] = ps.Default
			}
		}
	case "array":
		a, ok := v.([]any)
		if !ok {
			return bad("array", "%s must be an array.", name)
		}
		if s.MinItems != nil && len(a) < *s.MinItems {
			return bad(fmt.Sprintf("at least %d items", *s.MinItems), "%s needs at least %d items.", name, *s.MinItems)
		}
		if s.MaxItems != nil && len(a) > *s.MaxItems {
			return bad(fmt.Sprintf("at most %d items", *s.MaxItems), "%s takes at most %d items.", name, *s.MaxItems)
		}
		if s.UniqueItems {
			for i := range a {
				for j := i + 1; j < len(a); j++ {
					if jsonEqual(a[i], a[j]) {
						return bad("unique items", "%s has a repeated item.", name)
					}
				}
			}
		}
		if s.Items != nil {
			for i, x := range a {
				if err := s.Items.validate(x, ptr+"/"+strconv.Itoa(i)); err != nil {
					return err
				}
			}
		}
	case "string":
		str, ok := v.(string)
		if !ok {
			return bad("string", "%s must be a string.", name)
		}
		n := utf8.RuneCountInString(str)
		if s.MinLength != nil && n < *s.MinLength {
			return bad(fmt.Sprintf("string of at least %d characters", *s.MinLength), "%s must be at least %d characters.", name, *s.MinLength)
		}
		if s.MaxLength != nil && n > *s.MaxLength {
			return bad(fmt.Sprintf("string of at most %d characters", *s.MaxLength), "%s must be at most %d characters.", name, *s.MaxLength)
		}
		if s.re != nil && !s.re.MatchString(str) {
			return bad("string matching "+s.Pattern, "%s has the wrong format.", name)
		}
		if s.Format == "date-time" {
			if _, err := time.Parse(time.RFC3339Nano, str); err != nil {
				return bad("RFC 3339 date-time", "%s must be an RFC 3339 time.", name)
			}
		}
	case "integer", "number":
		num, ok := v.(json.Number)
		if !ok {
			return bad(s.Type, "%s must be a number.", name)
		}
		f, err := num.Float64()
		if err != nil {
			return bad(s.Type, "%s must be a number.", name)
		}
		if s.Type == "integer" && f != math.Trunc(f) {
			return bad("integer", "%s must be an integer.", name)
		}
		if (s.Minimum != nil && f < *s.Minimum) || (s.Maximum != nil && f > *s.Maximum) {
			exp := s.Type + " " + rangeText(s.Minimum, s.Maximum)
			return bad(exp, "%s must be %s.", name, exp)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return bad("boolean", "%s must be true or false.", name)
		}
	}
	return nil
}

func rangeText(lo, hi *float64) string {
	f := func(p *float64) string { return strconv.FormatFloat(*p, 'f', -1, 64) }
	switch {
	case lo != nil && hi != nil:
		return f(lo) + ".." + f(hi)
	case lo != nil:
		return ">= " + f(lo)
	case hi != nil:
		return "<= " + f(hi)
	}
	return ""
}

func enumList(e []any) string {
	parts := make([]string, 0, len(e))
	for _, x := range e {
		parts = append(parts, fmt.Sprint(x))
	}
	return strings.Join(parts, ", ")
}

func jsonEqual(a, b any) bool {
	if an, ok := a.(json.Number); ok {
		if bn, ok := b.(json.Number); ok {
			af, _ := an.Float64()
			bf, _ := bn.Float64()
			return af == bf
		}
		return false
	}
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(ab, bb)
}
