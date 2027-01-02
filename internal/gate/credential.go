package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/credential"
)

// A delivery identifier must survive a lost response and a change of
// replica. A local counter or a new UUID on every receipt cannot do that.
func deliveryKey(r *http.Request, id json.RawMessage) (uuid.UUID, bool) {
	var name string
	var number int64
	if json.Unmarshal(id, &name) != nil && json.Unmarshal(id, &number) != nil {
		return uuid.Nil, false
	}
	key, err := uuid.Parse(name)
	supplied := r.Header.Values("Idempotency-Key")
	if len(supplied) == 0 {
		return key, err == nil && key != uuid.Nil
	}
	if len(supplied) != 1 {
		return uuid.Nil, false
	}
	header, parseErr := uuid.Parse(supplied[0])
	return header, parseErr == nil && header != uuid.Nil && (err != nil || header == key)
}

func (g *Gate) credentialCall(w http.ResponseWriter, r *http.Request, m message, c toolCall, rt runtimeToken) {
	key, ok := deliveryKey(r, m.ID)
	if !ok {
		writeError(w, nil, invalidRequest, "Enrolled tool calls require a stable UUID request ID or UUID Idempotency-Key.")
		return
	}
	if !bytes.HasPrefix(bytes.TrimSpace(c.arguments), []byte("{")) {
		writeError(w, m.ID, invalidParams, "Expected unambiguous object arguments.")
		return
	}
	// Rebuild the provider request from exactly the tool and arguments that
	// participate in the digest. Authority and operation metadata stay local.
	params, err := json.Marshal(callParams{Name: c.tool, Arguments: c.arguments})
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	m.Params = params
	payload, err := json.Marshal(m)
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	req, err := c.server.newRequest(r.Context(), http.MethodPost, payload, r.Header)
	if err != nil {
		writeRefusal(w, m.ID, notPermitted)
		return
	}
	req.GetBody = nil
	op, rf := g.prepareCredential(r.Context(), c, rt, key)
	if op == nil {
		writeRefusal(w, m.ID, rf)
		return
	}
	result, rf := g.runCredential(req, *op, m.ID)
	if result == nil {
		writeRefusal(w, m.ID, rf)
		return
	}
	writeJSON(w, result)
}

func (g *Gate) prepareCredential(ctx context.Context, c toolCall, rt runtimeToken, key uuid.UUID) (*credential.Operation, refusal) {
	if g.service.breaker.open() {
		return nil, approvalUnavailable
	}
	attempt := credential.Attempt{Key: key, Capability: credential.PolicyDispatch, RuntimeId: rt.id, CredentialId: rt.credential}
	res := g.exchange(ctx, "attempts", attempt)
	var reg credential.Registration
	if res.status != http.StatusOK {
		return nil, credentialRefusal(res)
	}
	if !credential.Decode(res.body, "Registration", &reg) || reg.Key != key || reg.Generation < 1 {
		return nil, approvalUnavailable
	}
	inv, err := g.invocation(ctx, c)
	if err != nil {
		return nil, notPermitted
	}
	inv.CredentialId = rt.credential
	source := credential.Unknown
	if c.server.Tools[c.tool].Permission != "" {
		source = credential.Operator
	} else if inv.Action.DeclaredPermission != nil {
		source = credential.Provider
	}
	return &credential.Operation{Key: key, Capability: credential.PolicyDispatch, Generation: reg.Generation,
		DeclarationSource: source, Invocation: inv}, refusal{}
}

func (g *Gate) runCredential(req *http.Request, op credential.Operation, id json.RawMessage) (json.RawMessage, refusal) {
	ctx := req.Context()
	res := g.exchange(ctx, "authorizations", op)
	if res.status == http.StatusAccepted {
		return nil, g.observeCredential(ctx, op, res)
	}
	if res.status != http.StatusOK {
		return nil, credentialRefusal(res)
	}
	var auth credential.Authorization
	if !credential.Decode(res.body, "Authorization", &auth) || !coversOperation(auth, op, g.clock.Now()) {
		return nil, approvalUnavailable
	}
	claim := credential.Claim{Operation: op, AuthorizationId: auth.AuthorizationId, ClaimantId: uuid.New()}
	res = g.exchange(ctx, "dispatch", claim)
	if res.status == http.StatusForbidden && credentialRefusal(res).code == notPermitted.code {
		return nil, notPermitted
	}
	var ack credential.Dispatch
	if res.status != http.StatusOK || !credential.Decode(res.body, "Dispatch", &ack) || !confirmsClaim(ack, claim.ClaimantId, auth, g.clock.Now()) {
		return nil, resultUnavailable
	}
	answer, outcome := g.sendCredential(req, id, ack.DispatchBy)
	if ack.OutcomeDueBy != nil && !g.recordCredentialOutcome(ack, outcome) {
		return nil, resultUnavailable
	}
	if outcome == gen.NotExecuted {
		return nil, refusal{code: "provider_unavailable", message: "The Gate could not send this call to the provider. No tool ran."}
	}
	if outcome != gen.Executed {
		return nil, resultUnavailable
	}
	res = g.exchange(ctx, "result", claim)
	var release credential.Release
	if res.status != http.StatusOK || !credential.Decode(res.body, "Release", &release) ||
		release.Key != op.Key || release.AuthorizationId != auth.AuthorizationId || release.ClaimantId != claim.ClaimantId {
		return nil, resultUnavailable
	}
	return answer, refusal{}
}

func confirmsClaim(ack credential.Dispatch, claimant uuid.UUID, auth credential.Authorization, now time.Time) bool {
	if ack.Key != auth.Key || ack.AuthorizationId != auth.AuthorizationId || ack.ClaimantId != claimant ||
		ack.DispatchBy.After(auth.DispatchBy) || !now.Before(ack.DispatchBy) {
		return false
	}
	if auth.Permission == credential.Read {
		return ack.OutcomeDueBy == nil
	}
	return ack.OutcomeDueBy != nil && now.Before(*ack.OutcomeDueBy)
}

// The only provider send for an enrolled call. Consume SSE privately,
// retaining just the matching response. Headers and progress must not
// escape while result access is still undecided.
func (g *Gate) sendCredential(req *http.Request, id json.RawMessage, by time.Time) (json.RawMessage, gen.ReportedOutcome) {
	if req.Context().Err() != nil || !g.clock.Now().Before(by) {
		return nil, gen.NotExecuted
	}
	return sendProvider(g.upstream, req, id, toolSucceeded)
}

// A matching ID alone doesn't establish successful execution. In
// particular a contradictory response must leave the write unsettled.
func toolSucceeded(body []byte) bool {
	var msg struct {
		JSONRPC               string `json:"jsonrpc"`
		Result, Error, Method json.RawMessage
	}
	if json.Unmarshal(body, &msg) != nil || msg.JSONRPC != "2.0" || msg.Error != nil || msg.Method != nil ||
		unambiguousKeys(body, "jsonrpc", "id", "result", "error", "method") != nil ||
		unambiguousKeys(msg.Result, "isError", "content") != nil {
		return false
	}
	var result struct {
		Content []json.RawMessage `json:"content"`
		IsError json.RawMessage   `json:"isError"`
	}
	return json.Unmarshal(msg.Result, &result) == nil && result.Content != nil &&
		(result.IsError == nil || string(result.IsError) == "false")
}

// The first report precedes the result check. If reporting fails, keep
// the result private and retry only the evidence, never the provider call.
func (g *Gate) recordCredentialOutcome(ack credential.Dispatch, outcome gen.ReportedOutcome) bool {
	report := credential.Report{Capability: credential.PolicyDispatch, AuthorizationId: ack.AuthorizationId, ClaimantId: ack.ClaimantId, Outcome: outcome}
	res := g.exchange(g.closing, "outcomes", report)
	if res.status == http.StatusNoContent {
		return true
	}
	if res.status != 0 {
		return false
	}
	g.reporting.Add(1)
	go func() {
		defer g.reporting.Done()
		for attempt := 1; ; attempt++ {
			delay := reportBackoff(attempt)
			if !g.clock.Now().Add(delay).Before(*ack.OutcomeDueBy) {
				return
			}
			select {
			case <-g.closing.Done():
				return
			case <-time.After(delay):
			}
			if g.exchange(g.closing, "outcomes", report).status != 0 {
				return
			}
		}
	}()
	return false
}

func coversOperation(a credential.Authorization, op credential.Operation, now time.Time) bool {
	return coversCall(a, op.Key, op.Invocation.Digest.Value, deref(op.Invocation.Action.DeclaredPermission), op.DeclarationSource == credential.Operator, now)
}

func coversCall(a credential.Authorization, key uuid.UUID, digest, declared string, operator bool, now time.Time) bool {
	if a.Key != key || a.AuthorizationId == uuid.Nil || a.Digest != digest || !now.Before(a.DispatchBy) || a.DispatchBy.After(now.Add(30*time.Second)) {
		return false
	}
	// The service can raise the declaration to a Policy floor. It
	// cannot turn a change into a read or lower an unknown permission.
	switch declared {
	case "read":
	case "write":
		if a.Permission == credential.Read {
			return false
		}
	default:
		if a.Permission != credential.Destructive {
			return false
		}
	}
	switch a.Source {
	case credential.Grant:
		return a.GrantId != nil && *a.GrantId != uuid.Nil && a.RuleIds == nil
	case credential.Policy:
		return a.GrantId == nil && a.RuleIds != nil && operator && a.Permission != credential.Destructive
	}
	return false
}

func (g *Gate) observeCredential(ctx context.Context, op credential.Operation, res apiResponse) refusal {
	var review credential.Review
	if !credential.Decode(res.body, "Review", &review) || review.Key != op.Key || review.RequestId == uuid.Nil {
		return approvalUnavailable
	}
	if review.State == gen.Pending && g.service.wait > 0 {
		query := credential.Observation{Operation: op, RequestId: review.RequestId, WaitSeconds: g.service.wait}
		res = g.exchange(ctx, "status", query)
		if res.status != http.StatusOK {
			return credentialRefusal(res)
		}
		if !credential.Decode(res.body, "Review", &review) || review.Key != op.Key || review.RequestId != query.RequestId {
			return approvalUnavailable
		}
	}
	return reviewRefusal(review)
}

func reviewRefusal(review credential.Review) refusal {
	switch review.State {
	case gen.Pending:
		pending := approvalPending(review.Url, stamp(&review.ExpiresAt))
		pending.message = "Review is pending at " + review.Url + ". No tool ran. Once approved, submit the identical call with a new operation ID. Do not poll by repeating this call."
		return pending
	case gen.Approved:
		return refusal{code: "approval_observed", message: "Approved. No tool ran. Submit the identical call with a new operation ID."}
	case gen.Denied:
		return approvalDenied(stamp(&review.ExpiresAt))
	case gen.Expired, gen.Cancelled:
		return refusal{code: "review_closed", message: "The review closed without dispatch. No tool ran. Ask your user how to proceed."}
	}
	return approvalUnavailable
}

func (g *Gate) exchange(ctx context.Context, path string, body any) apiResponse {
	timeout := g.service.allowance
	if path == "status" {
		timeout += time.Duration(g.service.wait) * time.Second
	}
	deadline, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := g.service.post(deadline, "/credential/v2/"+path, "", body)
	// Only admission can recover a missing reply. The same operation
	// retrieves the original decision subject to current access.
	if path == "authorizations" && deadline.Err() == nil && (err != nil || res.status == http.StatusServiceUnavailable) {
		res, err = g.service.post(deadline, "/credential/v2/"+path, "", body)
	}
	if err != nil || res.status >= 500 {
		if ctx.Err() == nil {
			g.unavailable.Inc()
			g.service.breaker.failed()
			g.log.Warn("credential operation unavailable", "operation", path, "status", res.status, "reason", credentialFailure(err))
		}
		return apiResponse{}
	}
	g.service.breaker.succeeded()
	return res
}

// Do not log transport errors verbatim. They can include a URL or host.
func credentialFailure(err error) string {
	var dns *net.DNSError
	var timeout net.Error
	switch {
	case err == nil:
		return "status"
	case errors.As(err, &dns):
		return "lookup"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case neverSent(err):
		return "connect"
	default:
		return "transport"
	}
}

func credentialRefusal(res apiResponse) refusal {
	var p gen.Problem
	if res.status < 400 || res.status >= 500 || json.Unmarshal(res.body, &p) != nil {
		return approvalUnavailable
	}
	if p.Code == "result_unavailable" {
		return resultUnavailable
	}
	if p.Code == "idempotency_conflict" {
		return notPermitted
	}
	if a, err := readAnswer(res); err == nil {
		return a.refusal
	}
	return approvalUnavailable
}
