package main

// Python-compatible JSON, for the digests and files the Python release defines.
// json.dumps with ensure_ascii=True: every character outside ' '..'~' becomes \uXXXX
// (UTF-16, lowercase hex), and only integers are accepted as numbers.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
)

var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// decode parses one JSON document, keeping numbers exact, and refuses trailing data.
func decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// ordered is a JSON object in a fixed key order, as json.dumps writes a dict literal.
type ordered []field

type field struct {
	key   string
	value any
}

// pyDumps is json.dumps(v, sort_keys=True, separators=(item, key)).
func pyDumps(v any, item, key string) (string, error) {
	var b strings.Builder
	if err := pyEncode(&b, v, item, key); err != nil {
		return "", err
	}
	return b.String(), nil
}

func pyEncode(b *strings.Builder, v any, item, key string) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		if !integer.MatchString(string(t)) {
			return fmt.Errorf("not an integer")
		}
		b.WriteString(string(t))
	case int:
		fmt.Fprintf(b, "%d", t)
	case int64:
		fmt.Fprintf(b, "%d", t)
	case string:
		pyString(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteString(item)
			}
			if err := pyEncode(b, e, item, key); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case ordered:
		b.WriteByte('{')
		for i, f := range t {
			if i > 0 {
				b.WriteString(item)
			}
			pyString(b, f.key)
			b.WriteString(key)
			if err := pyEncode(b, f.value, item, key); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		// Byte order of UTF-8 equals code point order, which is Python's sort order for str.
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(item)
			}
			pyString(b, k)
			b.WriteString(key)
			if err := pyEncode(b, t[k], item, key); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value %T", v)
	}
	return nil
}

func pyString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r >= 0x20 && r <= 0x7e {
				b.WriteRune(r)
			} else if r > 0xffff {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, hi, lo)
			} else {
				fmt.Fprintf(b, `\u%04x`, r)
			}
		}
	}
	b.WriteByte('"')
}

// same compares two decoded JSON values exactly.
func same(a, b any) bool {
	x, err1 := pyDumps(a, ",", ":")
	y, err2 := pyDumps(b, ",", ":")
	return err1 == nil && err2 == nil && x == y
}
