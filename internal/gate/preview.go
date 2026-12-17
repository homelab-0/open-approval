package gate

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gowebpki/jcs"

	"github.com/homelab-0/open-approval/internal/api/gen"
)

// The preview's limits, as the Integration API takes them.
const (
	maxPreviewEntries = 20
	maxPreviewLabel   = 100
	maxPreviewValue   = 200
)

// What looks like a secret: a field's name, a value, or the context of a URL.
var (
	sensitiveKey        = regexp.MustCompile(`(?i)access[-_]?key|account[-_]?key|api[-_]?key|authorization|client[-_]?secret|cookie|credential|password|private[-_]?key|refresh[-_]?token|secret|session|signature|token`)
	sensitiveContext    = regexp.MustCompile(`(?i)^(cookies?|credentials?|headers?|secrets?)$`)
	credentialValue     = regexp.MustCompile(`(?i)^(?:Basic|Bearer)\s+\S+|^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	sensitiveURLContext = regexp.MustCompile(`(?i)callback|download|presigned|signed|temporary|webhook`)
	urlWithAuthority    = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*:)?//`)
)

// specialSchemes are the schemes whose URLs always have a host, so
// "https:host/x" means "https://host/x".
var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true}

// buildPreview is what Reviewers see of the call's arguments: the
// allowlisted fields, in the configured order, never anything that looks
// like a secret, and URLs only as their origin.
func buildPreview(pointers []string, arguments json.RawMessage) []gen.PreviewEntry {
	if len(pointers) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(arguments))
	dec.UseNumber()
	var input any
	if dec.Decode(&input) != nil {
		return nil
	}
	var entries []gen.PreviewEntry
	for _, pointer := range pointers {
		if len(entries) == maxPreviewEntries {
			break
		}
		segments := parsePointer(pointer)
		if hasSensitiveSegment(segments) {
			continue
		}
		value, ok := resolvePointer(input, segments)
		if !ok {
			continue
		}
		shown, ok := reveal(value, segments)
		if !ok {
			continue
		}
		text, ok := shown.(string)
		if !ok {
			data, err := json.Marshal(shown)
			if err != nil {
				continue
			}
			canonical, err := jcs.Transform(data)
			if err != nil {
				continue
			}
			text = string(canonical)
		}
		entries = append(entries, gen.PreviewEntry{Label: truncate(pointer, maxPreviewLabel), Value: truncate(text, maxPreviewValue)})
	}
	return entries
}

func parsePointer(pointer string) []string {
	segments := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for i, s := range segments {
		segments[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	return segments
}

func hasSensitiveSegment(segments []string) bool {
	for _, s := range segments {
		if isSensitiveKey(s) {
			return true
		}
	}
	return false
}

func isSensitiveKey(key string) bool {
	return sensitiveKey.MatchString(key) || sensitiveContext.MatchString(key)
}

var arrayIndex = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

func resolvePointer(input any, segments []string) (any, bool) {
	value := input
	for _, s := range segments {
		switch v := value.(type) {
		case []any:
			if !arrayIndex.MatchString(s) {
				return nil, false
			}
			i, err := strconv.Atoi(s)
			if err != nil || i >= len(v) {
				return nil, false
			}
			value = v[i]
		case map[string]any:
			item, ok := v[s]
			if !ok {
				return nil, false
			}
			value = item
		default:
			return nil, false
		}
	}
	return value, true
}

// reveal is the value as Reviewers may see it, or false if it is, or holds,
// a credential-looking string, a URL that carries a secret, or a field with
// a secret's name.
func reveal(value any, path []string) (any, bool) {
	switch v := value.(type) {
	case string:
		return revealString(v, path)
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			shown, ok := reveal(item, append(path[:len(path):len(path)], strconv.Itoa(i)))
			if !ok {
				return nil, false
			}
			items[i] = shown
		}
		return items, true
	case map[string]any:
		shown := make(map[string]any, len(v))
		for k, item := range v {
			if isSensitiveKey(k) {
				return nil, false
			}
			s, ok := reveal(item, append(path[:len(path):len(path)], k))
			if !ok {
				return nil, false
			}
			shown[k] = s
		}
		return shown, true
	}
	return value, true
}

func revealString(value string, path []string) (any, bool) {
	if credentialValue.MatchString(strings.TrimSpace(value)) {
		return nil, false
	}
	// Judge a URL as a browser's parser reads it: " https://", "https:\\" and
	// "ht\ttps://" are all URLs.
	read := asTheParserReads(value)
	u, parsed := parseURL(read)
	if !urlWithAuthority.MatchString(read) && (!parsed || u.Host == "") {
		return value, true
	}
	// A URL that doesn't parse could hide anything after its host.
	if !parsed {
		return nil, false
	}
	if sensitiveURLContext.MatchString(strings.Join(path, ".")) || u.User != nil || hasUserinfo(read) || hasSensitiveQueryKey(read) {
		return nil, false
	}
	if u.Scheme == "" {
		return "//" + u.Host, true
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host, true
}

// asTheParserReads is the string as a URL parser sees it: without leading
// or trailing C0 controls and spaces, without tabs and newlines, and with
// backslashes as the slashes they are in special URLs, and a special
// scheme followed by the two slashes a parser reads there.
func asTheParserReads(value string) string {
	s := strings.TrimFunc(value, func(r rune) bool { return r <= 0x20 })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	s = strings.ReplaceAll(s, `\`, "/")
	// "https:host", "https:/host" and "https:///host" are all "https://host".
	return specialAuthority.ReplaceAllString(s, "${1}://")
}

// specialAuthority is a special scheme and however many slashes follow it.
var specialAuthority = regexp.MustCompile(`(?i)^(https?|wss?|ftp):/*`)

func parseURL(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, false
	}
	if specialSchemes[strings.ToLower(u.Scheme)] && u.Host == "" && u.Opaque != "" {
		// "https:host/x" is "https://host/x".
		u, err = url.Parse(u.Scheme + "://" + strings.TrimLeft(u.Opaque, "/"))
		if err != nil {
			return nil, false
		}
	}
	return u, true
}

// hasUserinfo reports user@ or user:pass@ in a URL's authority, even in a
// string that doesn't parse as a URL.
func hasUserinfo(s string) bool {
	i := strings.Index(s, "//")
	if i < 0 {
		return false
	}
	for _, c := range s[i+2:] {
		switch c {
		case '@':
			return true
		case '/', '?', '#':
			return false
		}
	}
	return false
}

func hasSensitiveQueryKey(s string) bool {
	_, query, ok := strings.Cut(s, "?")
	if !ok {
		return false
	}
	values, _ := url.ParseQuery(query)
	for k := range values {
		if sensitiveKey.MatchString(k) {
			return true
		}
	}
	return false
}
