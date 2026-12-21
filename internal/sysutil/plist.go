// Package sysutil holds the small system helpers shared by inventory and storage: a plist
// reader (XML and binary), a bounded external-command runner (observe.md IV-03), and a
// getattrlistbulk size walker (observe.md STO-04).
package sysutil

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// ParsePlist decodes an XML or binary (bplist00) property list. Values are
// map[string]any, []any, string, int64, float64, bool, []byte and time.Time.
func ParsePlist(b []byte) (any, error) {
	if bytes.HasPrefix(b, []byte("bplist00")) {
		return parseBinary(b)
	}
	return parseXML(b)
}

// ParsePlistDict is ParsePlist that requires a dictionary at the top.
func ParsePlistDict(b []byte) (map[string]any, error) {
	v, err := ParsePlist(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("plist: top-level value is not a dictionary")
	}
	return m, nil
}

// Str, Int, Bool and Arr read typed values out of a decoded dictionary.
func Str(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func Int(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	}
	return 0
}
func Bool(m map[string]any, k string) bool { b, _ := m[k].(bool); return b }
func Arr(m map[string]any, k string) []any { a, _ := m[k].([]any); return a }
func Dict(m map[string]any, k string) map[string]any {
	d, _ := m[k].(map[string]any)
	return d
}

// ---- XML ----

func parseXML(b []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	for {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := t.(xml.StartElement); ok && se.Name.Local != "plist" {
			return xmlValue(dec, se, 0)
		}
	}
}

func xmlValue(dec *xml.Decoder, se xml.StartElement, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("plist: nesting too deep")
	}
	switch se.Name.Local {
	case "dict":
		m := map[string]any{}
		var key string
		for {
			t, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch e := t.(type) {
			case xml.StartElement:
				if e.Name.Local == "key" {
					s, err := xmlText(dec)
					if err != nil {
						return nil, err
					}
					key = s
					continue
				}
				v, err := xmlValue(dec, e, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			case xml.EndElement:
				return m, nil
			}
		}
	case "array":
		a := []any{}
		for {
			t, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch e := t.(type) {
			case xml.StartElement:
				v, err := xmlValue(dec, e, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			case xml.EndElement:
				return a, nil
			}
		}
	case "string":
		return xmlText(dec)
	case "integer":
		s, err := xmlText(dec)
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s), 0, 64)
		if err != nil {
			u, err2 := strconv.ParseUint(strings.TrimSpace(s), 0, 64)
			if err2 != nil {
				return nil, err
			}
			return int64(u), nil
		}
		return n, nil
	case "real":
		s, err := xmlText(dec)
		if err != nil {
			return nil, err
		}
		f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return f, nil
	case "true":
		_, err := xmlText(dec)
		return true, err
	case "false":
		_, err := xmlText(dec)
		return false, err
	case "date":
		s, err := xmlText(dec)
		if err != nil {
			return nil, err
		}
		t, _ := time.Parse(time.RFC3339, strings.TrimSpace(s))
		return t, nil
	case "data":
		s, err := xmlText(dec)
		if err != nil {
			return nil, err
		}
		d, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		return d, nil
	}
	_, err := xmlText(dec)
	return nil, err
}

// xmlText reads character data up to the matching end element.
func xmlText(dec *xml.Decoder) (string, error) {
	var sb strings.Builder
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch e := t.(type) {
		case xml.CharData:
			sb.Write(e)
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if depth == 0 {
				return sb.String(), nil
			}
			depth--
		}
	}
}

// ---- binary ----

type bplist struct {
	b       []byte
	offs    []uint64
	refSize int
}

var errBplist = errors.New("plist: malformed binary property list")

func parseBinary(b []byte) (any, error) {
	if len(b) < 8+32 {
		return nil, errBplist
	}
	tr := b[len(b)-32:]
	offSize, refSize := int(tr[6]), int(tr[7])
	n := binary.BigEndian.Uint64(tr[8:16])
	top := binary.BigEndian.Uint64(tr[16:24])
	tab := binary.BigEndian.Uint64(tr[24:32])
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 || n > uint64(len(b)) || tab > uint64(len(b)) ||
		tab+n*uint64(offSize) > uint64(len(b)) || top >= n {
		return nil, errBplist
	}
	p := &bplist{b: b, refSize: refSize, offs: make([]uint64, n)}
	for i := uint64(0); i < n; i++ {
		p.offs[i] = readUint(b[tab+i*uint64(offSize) : tab+(i+1)*uint64(offSize)])
	}
	return p.obj(top, 0)
}

func readUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func (p *bplist) obj(ref uint64, depth int) (any, error) {
	if depth > 64 || ref >= uint64(len(p.offs)) {
		return nil, errBplist
	}
	off := p.offs[ref]
	if off >= uint64(len(p.b)) {
		return nil, errBplist
	}
	m := p.b[off]
	typ, ln := m>>4, uint64(m&0xF)
	pos := off + 1
	// length extension for strings, data, arrays, dicts
	if (typ == 0x4 || typ == 0x5 || typ == 0x6 || typ == 0xA || typ == 0xD) && ln == 0xF {
		if pos >= uint64(len(p.b)) {
			return nil, errBplist
		}
		im := p.b[pos]
		if im>>4 != 0x1 {
			return nil, errBplist
		}
		sz := uint64(1) << (im & 0xF)
		if pos+1+sz > uint64(len(p.b)) {
			return nil, errBplist
		}
		ln = readUint(p.b[pos+1 : pos+1+sz])
		pos += 1 + sz
	}
	need := func(n uint64) bool { return pos+n <= uint64(len(p.b)) && n <= uint64(len(p.b)) }
	switch typ {
	case 0x0:
		switch m {
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		}
		return nil, nil
	case 0x1:
		sz := uint64(1) << ln
		if !need(sz) {
			return nil, errBplist
		}
		if sz > 8 {
			return int64(readUint(p.b[pos+sz-8 : pos+sz])), nil
		}
		return int64(readUint(p.b[pos : pos+sz])), nil
	case 0x2:
		sz := uint64(1) << ln
		if !need(sz) {
			return nil, errBplist
		}
		if sz == 4 {
			return float64(math.Float32frombits(uint32(readUint(p.b[pos : pos+4])))), nil
		}
		return math.Float64frombits(readUint(p.b[pos : pos+8])), nil
	case 0x3:
		if !need(8) {
			return nil, errBplist
		}
		secs := math.Float64frombits(readUint(p.b[pos : pos+8]))
		return time.Unix(978307200, 0).Add(time.Duration(secs * float64(time.Second))).UTC(), nil
	case 0x4:
		if !need(ln) {
			return nil, errBplist
		}
		return append([]byte(nil), p.b[pos:pos+ln]...), nil
	case 0x5:
		if !need(ln) {
			return nil, errBplist
		}
		return string(p.b[pos : pos+ln]), nil
	case 0x6:
		if !need(ln * 2) {
			return nil, errBplist
		}
		u := make([]uint16, ln)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(p.b[pos+uint64(i)*2:])
		}
		return string(utf16.Decode(u)), nil
	case 0x8:
		return nil, nil
	case 0xA:
		if !need(ln * uint64(p.refSize)) {
			return nil, errBplist
		}
		a := make([]any, 0, ln)
		for i := uint64(0); i < ln; i++ {
			r := readUint(p.b[pos+i*uint64(p.refSize) : pos+(i+1)*uint64(p.refSize)])
			v, err := p.obj(r, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		return a, nil
	case 0xD:
		rs := uint64(p.refSize)
		if !need(ln * 2 * rs) {
			return nil, errBplist
		}
		d := make(map[string]any, ln)
		for i := uint64(0); i < ln; i++ {
			kr := readUint(p.b[pos+i*rs : pos+(i+1)*rs])
			vr := readUint(p.b[pos+(ln+i)*rs : pos+(ln+i+1)*rs])
			k, err := p.obj(kr, depth+1)
			if err != nil {
				return nil, err
			}
			ks, _ := k.(string)
			v, err := p.obj(vr, depth+1)
			if err != nil {
				return nil, err
			}
			d[ks] = v
		}
		return d, nil
	}
	return nil, errBplist
}

var _ = io.EOF
