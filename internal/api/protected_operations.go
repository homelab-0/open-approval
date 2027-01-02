package api

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/credential"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
)

// Only ProtectedHandler can supply the authenticated Gate and live TLS
// verifier. Enrolled v2 operations share the dispatch ledger and reply
// schemas with the credential path, never the credential authenticator.
func (s *server) protectedOperation(w http.ResponseWriter, r *http.Request, gate, audience string, i *policy.Integration, op string, raw []byte, verify func() bool) {
	ctx := r.Context()
	const capability = string(credential.PolicyDispatch)
	refuse := func() { s.operationError(w, r, approval.ErrNotPermitted) }
	if !verify() {
		refuse()
		return
	}
	switch op {
	case "attempts":
		var in protected.Attempt
		if protected.Decode(raw, &in) != nil || in.Capability != capability {
			refuse()
			return
		}
		generation, ready := s.Service.ProtectedGeneration(ctx, i, in.Route)
		if !ready || !verify() {
			refuse()
			return
		}
		httpx.WriteJSON(w, 200, protected.Enrollment{Capability: capability, Generation: generation, RouteHash: protected.Hash(in.Route)})
		return
	case "outcomes":
		var report protected.Report
		if protected.Decode(raw, &report) != nil || report.Capability != capability {
			refuse()
			return
		}
		if err := s.Service.ProtectedReport(ctx, s.Policies.Current(), gate, report, verify); err != nil {
			s.operationError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	case "authorizations", "dispatch", "result", "status":
	default:
		refuse()
		return
	}

	var in protected.Operation
	if protected.Decode(raw, &in) != nil || in.Capability != capability || in.Generation < 1 || !in.Valid(audience, op) ||
		(op == "dispatch" || op == "result") != (in.ClaimantID != uuid.Nil) {
		refuse()
		return
	}
	key, err := uuid.Parse(in.Key)
	if err != nil || key == uuid.Nil || key.String() != in.Key {
		refuse()
		return
	}
	x := in.Invocation
	declared := policy.Permission(x.Permission)
	work := approval.Operation{
		Key: in.Key, Generation: in.Generation, DeclarationSource: policy.Operator,
		Invocation: approval.Invocation{RuntimeID: x.Runtime, Connection: approval.Connection{ID: x.Connection, Label: x.Connection, Account: approval.ProviderAccount{ID: x.Account}},
			Action: approval.Action{ID: x.Action, Title: x.Action, DeclaredPermission: &declared}, Resource: x.Resource, Digest: approval.Digest{Version: 1, Value: x.Digest}},
		Workload: &approval.WorkloadProof{Evidence: in.Evidence, Audience: audience, Verify: verify},
	}
	switch op {
	case "authorizations":
		a, err := s.Service.AuthorizeOperation(ctx, i, work)
		if err != nil {
			s.operationError(w, r, err)
			return
		}
		s.writeAuthorization(w, key, x.Digest, a)
	case "status":
		req, err := s.Service.WaitOperation(ctx, i, work, in.RequestID, waitFor(&in.Wait))
		if err != nil {
			s.operationError(w, r, err)
			return
		}
		s.writeReview(w, http.StatusOK, key, req)
	case "dispatch":
		claim, err := s.Service.ClaimDispatch(ctx, i, work, in.AuthorizationID, in.ClaimantID)
		if err != nil {
			s.operationError(w, r, err)
			return
		}
		httpx.WriteJSON(w, 200, credential.Dispatch{Capability: credential.PolicyDispatch, Key: key, AuthorizationId: claim.AuthorizationID,
			ClaimantId: in.ClaimantID, DispatchBy: claim.DispatchBy, OutcomeDueBy: claim.OutcomeDueBy})
	case "result":
		if err := s.Service.CheckResult(ctx, i, work, in.AuthorizationID, in.ClaimantID); err != nil {
			s.operationError(w, r, err)
			return
		}
		httpx.WriteJSON(w, 200, credential.Release{Capability: credential.PolicyDispatch, Key: key, AuthorizationId: in.AuthorizationID, ClaimantId: in.ClaimantID})
	}
}
