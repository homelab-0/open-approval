package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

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
