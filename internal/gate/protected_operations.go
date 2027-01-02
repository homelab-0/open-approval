package gate

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/credential"
	"github.com/homelab-0/open-approval/internal/protected"
)

const dispatchCapability = string(credential.PolicyDispatch)

func (b originRoute) enrolled() bool { return b.Contract.Value == dispatchCapability }

func (b originRoute) checkRoute(name string, settings Tool) protected.Route {
	return protected.Route{Gateway: b.Gateway, GatewayRoute: b.GatewayRoute, DelegationID: b.DelegationID, Runtime: b.runtime,
		Origin: b.Origin, Binding: b.Binding, Revision: b.Revision, Connection: b.Route, Account: b.server.Account,
		Action: b.Route + "." + name, Permission: settings.Permission}
}

func (p *Protected) captureGeneration(ctx context.Context, route protected.Route) (int64, refusal) {
	res := p.postRaw(ctx, "attempts", protected.Attempt{Route: route, Capability: dispatchCapability})
	if res.status == http.StatusForbidden {
		return 0, notPermitted
	}
	var reply protected.Enrollment
	if res.status != http.StatusOK || protected.Decode(res.body, &reply) != nil || reply.Capability != dispatchCapability || reply.Generation < 1 || reply.RouteHash != protected.Hash(route) {
		return 0, approvalUnavailable
	}
	return reply.Generation, refusal{}
}

func (d *delivery) present(op string) apiResponse {
	if !d.refresh() {
		return apiResponse{status: http.StatusForbidden}
	}
	body := protected.Operation{Call: *d.call, Capability: dispatchCapability, Generation: d.generation, ClaimantID: d.claimant}
	res := d.gate.postRaw(d.request.Context(), op, body)
	if !d.current() || !d.call.Evidence.Fresh(time.Now()) {
		return apiResponse{status: http.StatusServiceUnavailable}
	}
	return res
}

// Only a valid dispatch acknowledgement permits a send. A review, a
// recovered Authorization or an ambiguous claim cannot substitute for it.
func (d *delivery) claim() (*credential.Dispatch, refusal) {
	res := d.present("authorizations")
	if res.status == http.StatusAccepted {
		var review credential.Review
		if !credential.Decode(res.body, "Review", &review) || review.Key != d.key || review.RequestId == uuid.Nil {
			return nil, approvalUnavailable
		}
		return nil, reviewRefusal(review)
	}
	if res.status != http.StatusOK {
		return nil, credentialRefusal(res)
	}
	var auth credential.Authorization
	inv := d.call.Invocation
	if !credential.Decode(res.body, "Authorization", &auth) || !coversCall(auth, d.key, inv.Digest, inv.Permission, true, time.Now()) {
		return nil, approvalUnavailable
	}
	d.call.AuthorizationID = auth.AuthorizationId
	d.claimant = uuid.New()
	res = d.present("dispatch")
	if res.status == http.StatusForbidden {
		return nil, notPermitted
	}
	var ack credential.Dispatch
	if res.status != http.StatusOK || !credential.Decode(res.body, "Dispatch", &ack) || !confirmsClaim(ack, d.claimant, auth, time.Now()) {
		return nil, resultUnavailable
	}
	return &ack, refusal{}
}

func (d *delivery) report(ack *credential.Dispatch, outcome gen.ReportedOutcome) bool {
	report := protected.Report{Capability: dispatchCapability, ClaimantID: d.claimant,
		Outcome: protected.Outcome{AuthorizationID: ack.AuthorizationId, Outcome: string(outcome)}}
	ctx := context.WithoutCancel(d.request.Context())
	res := d.gate.postRaw(ctx, "outcomes", report)
	// Reconcile a lost acknowledgement with the exact same evidence.
	// Never resubmit the claim, provider request or withheld result.
	if res.status >= 500 && time.Now().Before(*ack.OutcomeDueBy) {
		d.gate.postRaw(ctx, "outcomes", report)
	}
	return res.status == http.StatusNoContent
}

func (d *delivery) executeOperation(w http.ResponseWriter, id, payload json.RawMessage) {
	ack, rf := d.claim()
	if ack == nil {
		writeRefusal(w, id, rf)
		return
	}
	response, outcome := d.gate.sendOnce(d.request, d.route, payload, id, func() bool {
		now := time.Now()
		return d.request.Context().Err() == nil && d.current() && d.call.Evidence.Fresh(now) && now.Before(ack.DispatchBy)
	})
	if ack.OutcomeDueBy != nil && !d.report(ack, outcome) {
		writeRefusal(w, id, resultUnavailable)
		return
	}
	if outcome == gen.NotExecuted {
		writeRefusal(w, id, refusal{code: "provider_unavailable", message: "The Gate could not send this call to the provider. No tool ran."})
		return
	}
	if outcome != gen.Executed {
		writeRefusal(w, id, resultUnavailable)
		return
	}
	res := d.present("result")
	var release credential.Release
	if res.status != http.StatusOK || !credential.Decode(res.body, "Release", &release) || release.Key != d.key ||
		release.AuthorizationId != ack.AuthorizationId || release.ClaimantId != d.claimant || !d.current() || !d.call.Evidence.Fresh(time.Now()) {
		writeRefusal(w, id, resultUnavailable)
		return
	}
	writeJSON(w, json.RawMessage(response))
}
