package gate

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/callinput"
)

// message is the part of a JSON-RPC message the gate reads.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// passThrough are the requests that reach a server untouched: discovery only.
var passThrough = map[string]bool{"initialize": true, "ping": true, "tools/list": true}

// JSON-RPC error codes.
const (
	parseError     = -32700
	invalidRequest = -32600
	methodNotFound = -32601
	invalidParams  = -32602
)

// handleMessage passes discovery and notifications through, gates
// `tools/call`, and refuses everything else.
func (g *Gate) handleMessage(w http.ResponseWriter, r *http.Request, server *mcpServer, body []byte, runtime runtimeToken) {
	trimmed := bytes.TrimSpace(body)
	if runtime.enrolled && callinput.CheckOperation(trimmed) != nil {
		writeError(w, nil, invalidParams, "Invalid or reserved input.")
		return
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		writeError(w, nil, invalidRequest, "the gate doesn't accept batches")
		return
	}
	var msg message
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		writeError(w, nil, parseError, "not a JSON-RPC message")
		return
	}
	if err := unambiguousKeys(trimmed, "jsonrpc", "id", "method", "params"); err != nil {
		writeError(w, nil, invalidRequest, "the message's keys must each appear once, in lowercase")
		return
	}
	request := len(msg.ID) > 0 && !bytes.Equal(msg.ID, []byte("null"))
	switch {
	case msg.JSONRPC != "2.0" || msg.Method == "":
		writeError(w, msg.ID, invalidRequest, "the gate takes only JSON-RPC 2.0 requests and notifications")
	case msg.Method == "tools/call" && request:
		g.handleToolCall(w, r, msg, server, body, runtime)
	case runtime.enrolled && msg.Method == "tools/list" && request:
		g.credentialTools(w, r, server, body, msg.ID)
	case passThrough[msg.Method] && request:
		g.forward(w, r, server, body, msg.ID)
	case strings.HasPrefix(msg.Method, "notifications/") && !request:
		g.forward(w, r, server, body, nil)
	default:
		writeError(w, msg.ID, methodNotFound, msg.Method+" isn't available through the gate")
	}
}

// refusalMeta is the _meta key carrying a refusal's code and details. They
// go in _meta, not structuredContent, so a tool's output schema never
// applies to them.
const refusalMeta = "open-approval/refusal"

// handleToolCall lets a `tools/call` through only once open-approval authorizes it.
func (g *Gate) handleToolCall(w http.ResponseWriter, r *http.Request, msg message, server *mcpServer, body []byte, runtime runtimeToken) {
	if err := unambiguousKeys(msg.Params, "name", "arguments"); err != nil {
		writeError(w, msg.ID, invalidParams, "tools/call's params must name each key once, in lowercase")
		return
	}
	var params callParams
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.Name == "" {
		writeError(w, msg.ID, invalidParams, "tools/call needs a tool name")
		return
	}
	args := params.Arguments
	if len(bytes.TrimSpace(args)) == 0 || bytes.Equal(bytes.TrimSpace(args), []byte("null")) {
		args = json.RawMessage(`{}`)
	}
	c := toolCall{runtime: runtime.id, server: server, tool: params.Name, arguments: args}
	if runtime.enrolled {
		g.credentialCall(w, r, msg, c, runtime)
		return
	}
	inv, err := g.invocation(r.Context(), c)
	if err != nil {
		g.log.Warn("call refused", "runtime", runtime.id, "server", server.name, "tool", params.Name, "reason", err.Error())
		writeRefusal(w, msg.ID, notPermitted)
		return
	}
	inv.CredentialId = runtime.credential
	key := uuid.NewString()
	ans, err := g.service.authorize(r.Context(), inv, key)
	if err != nil {
		if r.Context().Err() != nil {
			return // the client went away
		}
		g.unavailable.Inc()
		g.log.Warn("approval unavailable", "runtime", runtime.id, "action", inv.Action.Id, "reason", err.Error())
		writeRefusal(w, msg.ID, approvalUnavailable)
		return
	}
	if ans.authorization == nil {
		writeRefusal(w, msg.ID, ans.refusal)
		return
	}
	outcome := g.dispatch(w, r, server, body, msg.ID)
	if ans.authorization.OutcomeDueBy != nil {
		g.reporting.Add(1)
		go g.report(ans.authorization, key, outcome)
	}
}

// writeRefusal answers a call with a tool result the model reads.
func writeRefusal(w http.ResponseWriter, id json.RawMessage, rf refusal) {
	meta := map[string]any{"code": rf.code}
	for k, v := range rf.fields {
		meta[k] = v
	}
	writeJSON(w, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]any{{"type": "text", "text": rf.message}},
			"isError": true,
			"_meta":   map[string]any{refusalMeta: meta},
		},
	})
}

// writeError answers a request with a JSON-RPC error.
func writeError(w http.ResponseWriter, id json.RawMessage, code int, text string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": text}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
