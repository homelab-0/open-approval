package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/callinput"
)

// actionID is the Integration API's pattern for an action id.
var actionID = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$`)

// errLocalRefusal is a call the gate refuses without asking open-approval.
var errLocalRefusal = errors.New("refused by the gate")

// toolCall is one `tools/call` as the gate saw it.
type toolCall struct {
	runtime   string
	server    *mcpServer
	tool      string
	arguments json.RawMessage
}

// invocation is the Invocation open-approval is asked to authorize for call.
func (g *Gate) invocation(ctx context.Context, c toolCall) (gen.Invocation, error) {
	server := c.server
	action := server.name + "." + c.tool
	if len(action) > 256 || !actionID.MatchString(action) {
		return gen.Invocation{}, fmt.Errorf("%w: the action id %q isn't one open-approval takes", errLocalRefusal, action)
	}
	inv := gen.Invocation{
		RuntimeId: c.runtime,
		Connection: gen.Connection{
			Id:      server.name,
			Label:   server.name,
			Account: gen.Account{Id: server.Account, Verified: false},
		},
		Action: gen.Action{Id: action, Title: truncate(c.tool, 200)},
	}
	// The operator's word on a tool wins over the server's.
	permission := server.Tools[c.tool].Permission
	if info, ok := g.tool(ctx, server, c.tool); ok {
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
	if err := callinput.Check(c.arguments); err != nil {
		return gen.Invocation{}, err
	}
	digest, err := callinput.Digest(inv, c.arguments)
	if err != nil {
		return gen.Invocation{}, err
	}
	inv.Digest = gen.Digest{Version: 1, Value: digest}
	if entries := buildPreview(server.Tools[c.tool].Preview, c.arguments); len(entries) > 0 {
		inv.Preview = &entries
	}
	return inv, nil
}

// truncate keeps at most max characters, cut on a code point and marked with an ellipsis.
func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-1]) + "…"
}
