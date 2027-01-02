package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/callinput"
	"github.com/homelab-0/open-approval/internal/credential"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Check enrollment on v1 even if this replica doesn't serve the new
// routes. Run before waiting or touching the v1 response cache.
func (s *server) permitsLegacy(w http.ResponseWriter, r *http.Request, body []byte) bool {
	ctx := r.Context()
	route := ctx.Value(routeKey{}).(matchedRoute)
	target := db.RequiresOperationsParams{Integration: integrationFrom(ctx).ID}
	switch route.route.Path {
	case "/v1/authorizations", "/v1/approval-requests":
		var req struct {
			Invocation struct {
				Runtime string `json:"runtime_id"`
			} `json:"invocation"`
		}
		if json.Unmarshal(body, &req) != nil || req.Invocation.Runtime == "" {
			return true // v1 validation handles malformed input
		}
		target.RuntimeID = req.Invocation.Runtime
	default:
		id, err := uuid.Parse(route.params["id"])
		if err != nil {
			return true
		}
		if route.route.Path == "/v1/authorizations/{id}/outcome" {
			target.AuthorizationID = &id
		} else {
			target.RequestID = &id
		}
	}
	enrolled, err := db.New(s.Pool).RequiresOperations(ctx, target)
	if err != nil {
		s.unavailable(w, r, "credential contract unavailable", err)
		return false
	}
	if enrolled {
		httpx.WriteProblem(w, http.StatusForbidden, "runtime_disabled", "This Runtime requires credential operations.", nil)
	}
	return !enrolled
}

// The operation ledger owns recovery. A v1 response cache could replay
// a successful dispatch claim or skip the final access check.
func (s *server) credentialHandler() (http.Handler, error) {
	doc, err := credential.Contract()
	if err != nil {
		return nil, err
	}
	router, err := legacy.NewRouter(doc)
	if err != nil {
		return nil, err
	}
	run := matchRoute(router, validate(credential.Handler(s)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		media, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaErr != nil || media != "application/json" || len(r.Header.Values("Authorization")) != 1 ||
			r.URL.RawQuery != "" || callinput.CheckOperation(raw) != nil {
			httpx.WriteProblem(w, 422, "invalid_request", "Expected a single unambiguous credential operation.", nil)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		run.ServeHTTP(w, r)
	}), nil
}

func (s *server) StartAttempt(w http.ResponseWriter, r *http.Request) {
	var in credential.Attempt
	if !decode(w, r, &in) {
		return
	}
	if in.Key == uuid.Nil || in.Capability != credential.PolicyDispatch {
		httpx.WriteProblem(w, 422, "invalid_request", "Invalid credential attempt.", nil)
		return
	}
	ctx := r.Context()
	generation, err := s.Service.CredentialGeneration(ctx, integrationFrom(ctx), in.RuntimeId, in.CredentialId)
	if err != nil {
		s.operationError(w, r, err)
		return
	}
	httpx.WriteJSON(w, 200, credential.Registration{Capability: credential.PolicyDispatch, Key: in.Key, Generation: generation})
}

func (s *server) operationError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, approval.ErrResultUnavailable) {
		httpx.WriteProblem(w, 409, "result_unavailable", "The call may have run. Do not repeat it.", nil)
		return
	}
	if errors.Is(err, approval.ErrOperationConflict) {
		httpx.WriteProblem(w, 409, "idempotency_conflict", "The operation key is already bound.", nil)
		return
	}
	if errors.Is(err, approval.ErrNotPermitted) {
		httpx.WriteProblem(w, 403, "runtime_disabled", "Credential operation refused.", nil)
		return
	}
	s.writeError(w, r, err)
}

func credentialOperation(in credential.Operation) approval.Operation {
	return approval.Operation{Key: in.Key.String(), Generation: in.Generation, DeclarationSource: policy.DeclarationSource(in.DeclarationSource), Invocation: toInvocation(in.Invocation, nil)}
}

func validOperation(w http.ResponseWriter, op credential.Operation) bool {
	if op.Invocation.Preview != nil {
		for _, field := range *op.Invocation.Preview {
			if strings.Contains(strings.ToLower(field.Label), "approval_token") {
				httpx.WriteProblem(w, 422, "invalid_request", "Invalid preview field.", nil)
				return false
			}
		}
	}
	if op.Key == uuid.Nil || op.Capability != credential.PolicyDispatch || op.Generation < 1 || !op.DeclarationSource.Valid() {
		httpx.WriteProblem(w, 422, "invalid_request", "Invalid credential operation.", nil)
		return false
	}
	return true
}

func (s *server) AuthorizeCredential(w http.ResponseWriter, r *http.Request) {
	var op credential.Operation
	if !decode(w, r, &op) || !validOperation(w, op) {
		return
	}
	ctx := r.Context()
	a, err := s.Service.AuthorizeOperation(ctx, integrationFrom(ctx), credentialOperation(op))
	if err != nil {
		s.operationError(w, r, err)
		return
	}
	s.writeAuthorization(w, op.Key, op.Invocation.Digest.Value, a)
}

func (s *server) writeAuthorization(w http.ResponseWriter, key uuid.UUID, digest string, a approval.OperationResult) {
	if a.Request != nil {
		s.writeReview(w, http.StatusAccepted, key, *a.Request)
		return
	}
	reply := credential.Authorization{Key: key, Capability: credential.PolicyDispatch, AuthorizationId: a.AuthorizationID,
		GrantId: a.GrantID, PolicyVersion: a.PolicyVersion, Permission: credential.AuthorizationPermission(a.Permission), Source: credential.AuthorizationSource(a.Source), Digest: digest, DispatchBy: a.DispatchBy}
	if a.Source == "policy" {
		reply.RuleIds = &a.PolicyRuleIDs
	}
	httpx.WriteJSON(w, 200, reply)
}

func (s *server) ObserveCredential(w http.ResponseWriter, r *http.Request) {
	var in credential.Observation
	if !decode(w, r, &in) || !validOperation(w, in.Operation) {
		return
	}
	ctx := r.Context()
	req, err := s.Service.WaitOperation(ctx, integrationFrom(ctx), credentialOperation(in.Operation), in.RequestId, waitFor(&in.WaitSeconds))
	if err != nil {
		s.operationError(w, r, err)
		return
	}
	s.writeReview(w, http.StatusOK, in.Operation.Key, req)
}

func (s *server) writeReview(w http.ResponseWriter, status int, key uuid.UUID, req approval.Request) {
	httpx.WriteJSON(w, status, credential.Review{Key: key, Capability: credential.PolicyDispatch, RequestId: req.ID, Url: s.requestURL(req.ID),
		State: gen.ApprovalRequestState(req.State), ExpiresAt: req.ExpiresAt})
}

func (s *server) ClaimCredential(w http.ResponseWriter, r *http.Request) {
	var in credential.Claim
	if !decode(w, r, &in) || !validOperation(w, in.Operation) {
		return
	}
	ctx := r.Context()
	claim, err := s.Service.ClaimDispatch(ctx, integrationFrom(ctx), credentialOperation(in.Operation), in.AuthorizationId, in.ClaimantId)
	if err != nil {
		s.operationError(w, r, err)
		return
	}
	httpx.WriteJSON(w, 200, credential.Dispatch{Key: in.Operation.Key, Capability: credential.PolicyDispatch, AuthorizationId: claim.AuthorizationID,
		ClaimantId: in.ClaimantId, DispatchBy: claim.DispatchBy, OutcomeDueBy: claim.OutcomeDueBy})
}

func (s *server) ReleaseCredentialResult(w http.ResponseWriter, r *http.Request) {
	var in credential.Claim
	if !decode(w, r, &in) || !validOperation(w, in.Operation) {
		return
	}
	ctx := r.Context()
	if err := s.Service.CheckResult(ctx, integrationFrom(ctx), credentialOperation(in.Operation), in.AuthorizationId, in.ClaimantId); err != nil {
		s.operationError(w, r, err)
		return
	}
	httpx.WriteJSON(w, 200, credential.Release{Key: in.Operation.Key, Capability: credential.PolicyDispatch, AuthorizationId: in.AuthorizationId, ClaimantId: in.ClaimantId})
}

func (s *server) ReportCredentialOutcome(w http.ResponseWriter, r *http.Request) {
	var in credential.Report
	if !decode(w, r, &in) {
		return
	}
	if in.Capability != credential.PolicyDispatch || in.AuthorizationId == uuid.Nil || in.ClaimantId == uuid.Nil {
		httpx.WriteProblem(w, 422, "invalid_request", "Invalid credential report.", nil)
		return
	}
	ctx := r.Context()
	if err := s.Service.ReportOperationOutcome(ctx, integrationFrom(ctx), in.AuthorizationId, in.ClaimantId, approval.Outcome(in.Outcome)); err != nil {
		s.operationError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
