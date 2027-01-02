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
	"github.com/homelab-0/open-approval/internal/callinput"
	"github.com/homelab-0/open-approval/internal/protected"
)

func (b originRoute) checkInput(raw []byte) error {
	if b.enrolled() {
		return callinput.CheckOperation(raw)
	}
	return callinput.Check(raw)
}

// Protected calls use stateless MCP. A UUID JSON-RPC id identifies a
// delivery across Gate replicas. The same id always retries the same operation.
func (p *Protected) handle(w http.ResponseWriter, r *http.Request, b originRoute) {
	w.Header().Set("Cache-Control", "no-store")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	var m message
	if err != nil || b.checkInput(raw) != nil || json.Unmarshal(raw, &m) != nil || m.JSONRPC != "2.0" || unambiguousKeys(raw, "jsonrpc", "id", "method", "params") != nil {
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
	p.execute(w, r, b, m, id, params, nil)
}

// Both paths converge here. Only a Runtime connection reaches this point.
func (p *Protected) execute(w http.ResponseWriter, r *http.Request, b originRoute, m message, id uuid.UUID, params callParams, proof *confirmed) {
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
	digest, err := callinput.Digest(gen.Invocation{RuntimeId: b.runtime, Connection: connection, Action: gen.Action{Id: action}}, args)
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	inv := protected.Invocation{Runtime: b.runtime, Connection: b.Route, Account: b.server.Account, Action: action, Permission: tool.Permission, Digest: digest}
	call := protected.Call{Key: id.String(), Invocation: inv}
	if proof != nil {
		if proof.Digest != digest {
			rejectShared(w)
			return
		}
		call.Evidence = proof.evidence(b, p.audience, inv)
	}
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
	d := delivery{gate: p, request: r, route: b, proof: proof, key: id, call: &call}
	if b.enrolled() {
		if proof != nil {
			d.generation = proof.generation
		} else {
			var rf refusal
			d.generation, rf = p.captureGeneration(r.Context(), b.checkRoute(params.Name, tool))
			if d.generation == 0 {
				writeRefusal(w, m.ID, rf)
				return
			}
		}
		d.executeOperation(w, m.ID, payload)
		return
	}
	present := func(op string) (protected.Reply, int) {
		// After dispatch, losing local proof prevents a final observation.
		// The provider may already have acted on the request.
		unverified := http.StatusForbidden
		if op == "result" {
			unverified = http.StatusServiceUnavailable
		}
		if !d.refresh() {
			return protected.Reply{}, unverified
		}
		reply, status := p.post(r.Context(), op, call)
		if status == http.StatusForbidden {
			return protected.Reply{}, status
		}
		if !d.current() || !call.Evidence.Fresh(time.Now()) {
			return protected.Reply{}, unverified
		}
		return reply, status
	}
	auth, status := present("authorizations")
	// A broken exchange can hide a committed Authorization. Let the caller
	// recover the same operation with fresh proof without dispatching here.
	if status >= http.StatusInternalServerError {
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return
	}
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
	if owner, status := present("dispatch"); status != http.StatusOK || owner.AuthorizationID != auth.AuthorizationID {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	response, outcome := p.sendOnce(r, b, payload, m.ID, d.current)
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
	result, status := present("result")
	if status >= http.StatusInternalServerError {
		// Dispatch has already happened. A lost result check is neither a
		// denial nor permission to release the buffered provider response.
		writeRefusal(w, m.ID, resultUnavailable)
		return
	}
	if status != http.StatusOK || result.AuthorizationID != auth.AuthorizationID {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	writeJSON(w, json.RawMessage(response))
}

// A delivery retains the original TLS connection and any one-use
// gateway confirmation. A dedicated call makes a fresh observation
// at each step. A shared call must keep the same confirmed evidence.
type delivery struct {
	gate       *Protected
	request    *http.Request
	route      originRoute
	proof      *confirmed
	key        uuid.UUID
	call       *protected.Call
	generation int64
	claimant   uuid.UUID
}

func (d *delivery) current() bool {
	peer, err := d.gate.verifier.VerifyPeer(d.request.TLS)
	return err == nil && peer.ID == d.route.Origin && (d.proof == nil || d.proof.valid(d.gate.verifier) && d.call.Evidence.Fresh(time.Now()))
}

func (d *delivery) refresh() bool {
	if d.proof != nil {
		return d.current()
	}
	peer, err := d.gate.verifier.VerifyPeer(d.request.TLS)
	b := d.route
	if err != nil || peer.ID != b.Origin {
		return false
	}
	now := time.Now().UTC()
	expires := now.Add(30 * time.Second)
	if peer.ValidUntil.Before(expires) {
		expires = peer.ValidUntil
	}
	d.call.Evidence = protected.Evidence{DelegationID: b.DelegationID, Attempt: uuid.New(), Origin: peer.ID, Route: b.Route, Binding: b.Binding, Revision: b.Revision,
		Audience: d.gate.audience, Verified: now, Expires: expires, Digest: protected.Hash(d.call.Invocation)}
	return d.call.Evidence.Fresh(now)
}

func (p *Protected) sendOnce(r *http.Request, b originRoute, payload, id json.RawMessage, current func() bool) ([]byte, gen.ReportedOutcome) {
	req, err := b.server.newRequest(r.Context(), http.MethodPost, payload, nil)
	if err != nil || !current() {
		return nil, gen.NotExecuted
	}
	req.GetBody = nil
	success := succeeded
	if b.enrolled() {
		success = toolSucceeded
	}
	return sendProvider(p.provider, req, id, success)
}

// Discovery is local to the allowed route. It never opens a provider
// session or forwards a connection selector supplied by an agent.
func (p *Protected) discovery(w http.ResponseWriter, r *http.Request, b originRoute, m message) {
	peer, err := p.verifier.VerifyPeer(r.TLS)
	want := b.Origin
	if b.Gateway != "" {
		want = b.Gateway
	}
	if err != nil || peer.ID != want || !p.routeReady(r.Context(), b) {
		http.Error(w, "protected route unavailable", http.StatusServiceUnavailable)
		return
	}
	if peer, err = p.verifier.VerifyPeer(r.TLS); err != nil || peer.ID != want {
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
			schema := map[string]any{"type": "object"}
			if b.Gateway != "" {
				schema["properties"] = map[string]any{"oa_ref": map[string]string{"type": "string"}}
				schema["required"] = []string{"oa_ref"}
				schema["additionalProperties"] = true
			}
			tools = append(tools, map[string]any{"name": name, "inputSchema": schema})
		}
		result["tools"] = tools
	case "ping":
	default:
		writeError(w, m.ID, methodNotFound, "unsupported protected method")
		return
	}
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
}
