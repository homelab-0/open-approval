package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/protected"
)

// Protected calls use stateless MCP. A UUID JSON-RPC id identifies a
// delivery across Gate replicas. The same id always retries the same operation.
func (p *Protected) handle(w http.ResponseWriter, r *http.Request, b originRoute) {
	w.Header().Set("Cache-Control", "no-store")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	var m message
	if err != nil || checkInput(raw) != nil || json.Unmarshal(raw, &m) != nil || m.JSONRPC != "2.0" || unambiguousKeys(raw, "jsonrpc", "id", "method", "params") != nil {
		writeError(w, nil, invalidRequest, "invalid protected MCP request")
		return
	}
	if m.Method != "tools/call" {
		p.discovery(w, r, b, m)
		return
	}
	var id uuid.UUID
	var params callParams
	dec := json.NewDecoder(bytes.NewReader(m.Params))
	dec.DisallowUnknownFields()
	if json.Unmarshal(m.ID, &id) != nil || id == uuid.Nil || unambiguousKeys(m.Params, "name", "arguments") != nil || dec.Decode(&params) != nil {
		writeError(w, nil, invalidRequest, "a protected call needs a UUID request id, tool name and arguments")
		return
	}
	tool, ok := b.server.Tools[params.Name]
	if !ok {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	args := bytes.TrimSpace(params.Arguments)
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	if args[0] != '{' {
		writeError(w, m.ID, invalidParams, "expected object arguments")
		return
	}
	// Only the operator-selected connection, tool, declared level and exact
	// arguments participate. Never forward arbitrary client metadata or sessions.
	action := b.Route + "." + params.Name
	connection := gen.Connection{Id: b.Route, Label: b.Route, Account: gen.Account{Id: b.server.Account}}
	digest, err := digestOf(gen.Invocation{RuntimeId: b.runtime, Connection: connection, Action: gen.Action{Id: action}}, args)
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	inv := protected.Invocation{Runtime: b.runtime, Connection: b.Route, Account: b.server.Account, Action: action, Permission: tool.Permission, Digest: digest}
	call := protected.Call{Key: id.String(), Invocation: inv}
	present := func(op string) (protected.Reply, int) {
		peer, err := p.verifier.VerifyPeer(r.TLS)
		if err != nil || peer.ID != b.Origin {
			return protected.Reply{}, http.StatusForbidden
		}
		now := time.Now().UTC()
		expires := now.Add(30 * time.Second)
		if peer.ValidUntil.Before(expires) {
			expires = peer.ValidUntil
		}
		call.Evidence = protected.Evidence{DelegationID: b.DelegationID, Attempt: uuid.New(), Origin: peer.ID, Route: b.Route, Binding: b.Binding, Revision: b.Revision, Audience: p.audience,
			Verified: now, Expires: expires, Digest: protected.Hash(inv)}
		reply, status := p.post(r.Context(), op, call)
		if !p.current(r, b) || !call.Evidence.Fresh(time.Now()) {
			return protected.Reply{}, http.StatusForbidden
		}
		return reply, status
	}
	auth, status := present("authorizations")
	if status != http.StatusOK {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	if auth.AuthorizationID == uuid.Nil {
		switch auth.State {
		case "pending":
			writeRefusal(w, m.ID, approvalPending(auth.URL, ""))
		case "approved":
			writeRefusal(w, m.ID, refusal{code: "approval_observed", message: "Approved. Submit the call with a new request ID."})
		default:
			writeRefusal(w, m.ID, notPermitted)
		}
		return
	}
	call.AuthorizationID = auth.AuthorizationID
	params.Arguments = args
	m.Params, err = json.Marshal(params)
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	payload, err := json.Marshal(m)
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	if owner, status := present("dispatch"); status != http.StatusOK || owner.AuthorizationID != auth.AuthorizationID {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	response, outcome := p.sendOnce(r, b, payload, m.ID)
	if auth.OutcomeDueBy != nil {
		report := protected.Outcome{AuthorizationID: auth.AuthorizationID, Outcome: string(outcome)}
		// A failed settlement leaves a durable claim for unknown Outcome handling.
		_, _ = p.post(context.WithoutCancel(r.Context()), "outcomes", report)
	}
	if response == nil {
		http.Error(w, "provider unavailable", http.StatusBadGateway)
		return
	}
	// Buffer the entire answer, including event streams. No progress, headers
	// or result bytes leave the Gate before fresh origin and service checks.
	if result, status := present("result"); status != http.StatusOK || result.AuthorizationID != auth.AuthorizationID {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	writeJSON(w, json.RawMessage(response))
}

func (p *Protected) current(r *http.Request, b originRoute) bool {
	peer, err := p.verifier.VerifyPeer(r.TLS)
	return err == nil && peer.ID == b.Origin
}

func (p *Protected) sendOnce(r *http.Request, b originRoute, payload, id json.RawMessage) ([]byte, gen.ReportedOutcome) {
	req, err := b.server.newRequest(r.Context(), http.MethodPost, payload, nil)
	if err != nil || !p.current(r, b) {
		return nil, gen.NotExecuted
	}
	res, err := p.provider.Do(req) //nolint:gosec // fixed operator-supplied route
	if err != nil {
		if neverSent(err) {
			return nil, gen.NotExecuted
		}
		return nil, gen.Unknown
	}
	defer res.Body.Close()
	reply, err := readReply(res, id, io.Discard)
	if err != nil || res.StatusCode != http.StatusOK || !succeeded(reply) {
		return nil, gen.Unknown
	}
	return reply, gen.Executed
}

// Discovery is local to the allowed route. It never opens a provider
// session or forwards a connection selector supplied by an agent.
func (p *Protected) discovery(w http.ResponseWriter, r *http.Request, b originRoute, m message) {
	if !p.Ready(r.Context()) || !p.current(r, b) {
		http.Error(w, "protected route unavailable", http.StatusServiceUnavailable)
		return
	}
	result := map[string]any{}
	switch m.Method {
	case "initialize":
		result["protocolVersion"] = protocolVersion
		result["capabilities"] = map[string]any{"tools": map[string]any{}}
		result["serverInfo"] = map[string]string{"name": "open-approval", "version": "2"}
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		var tools []map[string]any
		for name := range b.server.Tools {
			tools = append(tools, map[string]any{"name": name, "inputSchema": map[string]string{"type": "object"}})
		}
		result["tools"] = tools
	case "ping":
	default:
		writeError(w, m.ID, methodNotFound, "unsupported protected method")
		return
	}
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
}
