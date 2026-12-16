package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// errUnsupportedInput is input JSON can't carry exactly, so it can't be
// signed: an integer that may already have been rounded, a string with a
// lone surrogate, a duplicate key, or text that isn't UTF-8.
var errUnsupportedInput = errors.New("unsupported_input")

// checkInput refuses arguments whose digest wouldn't pin what the server receives.
func checkInput(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("%w: text that isn't UTF-8", errUnsupportedInput)
	}
	if hasLoneSurrogate(raw) {
		// RFC 8785 §3.2.2.2: an error, not something to repair.
		return fmt.Errorf("%w: a string with a lone surrogate", errUnsupportedInput)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: more than one JSON value", errUnsupportedInput)
	}
	return nil
}

func checkValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", errUnsupportedInput, err)
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return fmt.Errorf("%w: %w", errUnsupportedInput, err)
				}
				k, _ := key.(string)
				if seen[k] {
					return fmt.Errorf("%w: the key %q twice", errUnsupportedInput, k)
				}
				seen[k] = true
				if err := checkValue(dec); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := checkValue(dec); err != nil {
					return err
				}
			}
		}
		_, err := dec.Token() // the closing delimiter
		return err
	case json.Number:
		f, err := strconv.ParseFloat(v.String(), 64)
		if err != nil || math.IsInf(f, 0) {
			return fmt.Errorf("%w: a number out of range", errUnsupportedInput)
		}
		// From 2^53 on, an integer may already have been rounded (2^53 + 1
		// parses to 2^53): refuse it rather than sign a different value.
		if f == math.Trunc(f) && math.Abs(f) >= 1<<53 {
			return fmt.Errorf("%w: an integer from ±2^53 on", errUnsupportedInput)
		}
	}
	return nil
}

// hasLoneSurrogate reports a \uD800–\uDFFF escape that isn't half of a pair.
// encoding/json would quietly replace one with U+FFFD.
func hasLoneSurrogate(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			continue
		}
		if raw[i+1] != 'u' {
			i++ // skip the escaped character, so \\u isn't read as an escape
			continue
		}
		r, ok := escape(raw, i)
		if !ok {
			continue
		}
		switch {
		case r >= 0xD800 && r <= 0xDBFF:
			low, ok := escape(raw, i+6)
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		case r >= 0xDC00 && r <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}

// escape reads the \uXXXX escape at raw[i:].
func escape(raw []byte, i int) (rune, bool) {
	if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
		return 0, false
	}
	v, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
	return rune(v), err == nil
}

// errAmbiguousKeys is a JSON object that two readers could take two ways.
var errAmbiguousKeys = errors.New("a key appears twice, or in another case")

// unambiguousKeys checks that an object's keys read one way only: no key
// twice, and none that Go's decoder, which ignores case, would take for one
// of fields while a server matching keys exactly would not. The gate routes
// on what it decoded but forwards the original bytes, so the two must agree.
func unambiguousKeys(raw []byte, fields ...string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if seen[key] {
			return errAmbiguousKeys
		}
		seen[key] = true
		for _, f := range fields {
			if key != f && strings.EqualFold(key, f) {
				return errAmbiguousKeys
			}
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
	}
	return nil
}
