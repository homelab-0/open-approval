package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/gowebpki/jcs"

	"github.com/homelab-0/open-approval/internal/api/gen"
)

// digestIntegration is the `integration` in every digest. open-approval only
// compares digests within one Integration.
const digestIntegration = "mcp-gate"

// actionID is the Integration API's pattern for an action id.
var actionID = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$`)

// errLocalRefusal is a call the gate refuses without asking open-approval.
var errLocalRefusal = errors.New("refused by the gate")

// toolCall is one `tools/call` as the gate saw it.
type toolCall struct {
	runtime   string
	server    string
	tool      string
	arguments json.RawMessage
}

// invocation is the Invocation open-approval is asked to authorize for call.
func (g *Gate) invocation(ctx context.Context, c toolCall) (gen.Invocation, error) {
	server := g.servers[c.server]
	action := c.server + "." + c.tool
	if len(action) > 256 || !actionID.MatchString(action) {
		return gen.Invocation{}, fmt.Errorf("%w: the action id %q isn't one open-approval takes", errLocalRefusal, action)
	}
	account := server.Account
	if account == "" {
		account = c.server
	}
	inv := gen.Invocation{
		RuntimeId: c.runtime,
		Connection: gen.Connection{
			Id:      c.server,
			Label:   c.server,
			Account: gen.Account{Id: account, Verified: false},
		},
		Action: gen.Action{Id: action, Title: truncate(c.tool, 200)},
	}
	// The operator's word on a tool wins over the server's.
	permission := server.Tools[c.tool].Permission
	if info, ok := g.tool(ctx, c.server, server, c.tool); ok {
		if permission == "" {
			permission = info.permission()
		}
		if info.Description != "" {
			d := truncate(info.Description, 2000)
			inv.Action.Description = &d
		}
	}
	if permission != "" {
		inv.Action.DeclaredPermission = &permission
	}
	if err := checkInput(c.arguments); err != nil {
		return gen.Invocation{}, err
	}
	digest, err := digestOf(inv, c.arguments)
	if err != nil {
		return gen.Invocation{}, err
	}
	inv.Digest = gen.Digest{Version: 1, Value: digest}
	if entries := buildPreview(server.Tools[c.tool].Preview, c.arguments); len(entries) > 0 {
		inv.Preview = &entries
	}
	return inv, nil
}

// digestOf is SHA-256 over the JCS form (RFC 8785) of the canonical Invocation.
func digestOf(inv gen.Invocation, arguments json.RawMessage) (string, error) {
	doc, err := json.Marshal(struct {
		Version     int             `json:"version"`
		Integration string          `json:"integration"`
		Runtime     string          `json:"runtime"`
		Connection  gen.Connection  `json:"connection"`
		Action      string          `json:"action"`
		Resource    *string         `json:"resource"`
		Input       json.RawMessage `json:"input"`
	}{1, digestIntegration, inv.RuntimeId, inv.Connection, inv.Action.Id, nil, arguments})
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnsupportedInput, err)
	}
	canonical, err := jcs.Transform(doc)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnsupportedInput, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// truncate keeps at most max characters, cut on a code point and marked with an ellipsis.
func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-1]) + "…"
}
