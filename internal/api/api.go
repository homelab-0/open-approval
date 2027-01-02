// Package api serves the v1 Integration API and the separate, opt-in
// credential operations.
//
// Both use bearer authentication and OpenAPI validation. Only v1
// reserves Idempotency-Key headers and caches replies.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	openapi_types "github.com/oapi-codegen/runtime/types"

	oaapi "github.com/homelab-0/open-approval/api"
	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Deps are what the Integration API needs.
type Deps struct {
	Service   *approval.Service
	Policies  *policy.Live
	Pool      *pgxpool.Pool
	Clock     clock.Clock
	PublicURL *url.URL
	Log       *slog.Logger
	// CredentialOperations mounts the opt-in writer on the credential
	// listener. It cannot activate the database or enroll a Runtime.
	CredentialOperations bool
}

// NewHandler returns the Integration API's handler.
func NewHandler(d Deps) (http.Handler, error) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData(oaapi.OpenAPI)
	if err != nil {
		return nil, fmt.Errorf("load OpenAPI document: %w", err)
	}
	if err := doc.Validate(loader.Context); err != nil {
		return nil, fmt.Errorf("invalid OpenAPI document: %w", err)
	}
	router, err := legacy.NewRouter(doc)
	if err != nil {
		return nil, err
	}
	s := &server{Deps: d}
	mux := http.NewServeMux()
	gen.HandlerWithOptions(s, gen.StdHTTPServerOptions{
		BaseRouter: mux,
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_request", err.Error(), nil)
		},
	})
	var h http.Handler = mux
	h = validate(h)
	h = s.idempotent(h)
	h = matchRoute(router, h)
	if d.CredentialOperations {
		operations, err := s.credentialHandler()
		if err != nil {
			return nil, err
		}
		v1 := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/credential/v2/") {
				operations.ServeHTTP(w, r)
				return
			}
			v1.ServeHTTP(w, r)
		})
	}
	h = s.authenticate(h)
	return h, nil
}

type server struct{ Deps }

type integrationKey struct{}

func integrationFrom(ctx context.Context) *policy.Integration {
	i, _ := ctx.Value(integrationKey{}).(*policy.Integration)
	return i
}

func (s *server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r.Header.Get("Authorization"))
		integ, found := s.Policies.Current().IntegrationByToken(token)
		if !ok || !found {
			s.Log.Info("integration authentication failed", "request_id", httpx.RequestID(r.Context()), "addr", r.RemoteAddr)
			w.Header().Set("WWW-Authenticate", `Bearer realm="open-approval"`)
			httpx.WriteProblem(w, http.StatusUnauthorized, "unauthorized", "A valid Integration bearer token is required.", nil)
			return
		}
		httpx.AddLogAttrs(r.Context(), "integration", integ.ID, "tenant", integ.Tenant.Slug)
		// Check the durable floor before cached replies and again after any
		// wait. Do not hold a connection for the duration of a long poll.
		allowed := func() bool {
			ok, err := db.New(s.Pool).AllowsCredentials(r.Context(), integ.ID)
			if err != nil {
				s.unavailable(w, r, "credential floor unavailable", err)
				return false
			}
			if !ok {
				httpx.WriteProblem(w, http.StatusForbidden, "runtime_disabled", "Credential access disabled.", nil)
			}
			return ok
		}
		if !allowed() {
			return
		}
		out := &recorder{header: make(http.Header), status: http.StatusOK}
		next.ServeHTTP(out, r.WithContext(context.WithValue(r.Context(), integrationKey{}, integ)))
		if !allowed() {
			return
		}
		for name, values := range out.header {
			w.Header()[name] = values
		}
		w.WriteHeader(out.status)
		_, _ = w.Write(out.body.Bytes())
	})
}

func bearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

type routeKey struct{}

type matchedRoute struct {
	route  *routers.Route
	params map[string]string
}

// matchRoute finds the request's operation in the OpenAPI document and
// records its template for logs and metrics, before anything (such as an
// idempotent replay) can answer the request.
func matchRoute(router routers.Router, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, params, err := router.FindRoute(r)
		if err != nil {
			httpx.WriteProblem(w, http.StatusNotFound, "not_found", "No such endpoint.", nil)
			return
		}
		httpx.SetRoute(r.Context(), route.Method+" "+route.Path)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), routeKey{}, matchedRoute{route, params})))
	})
}

func validate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if problem := checkRequest(r); problem != "" {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_request", problem, nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkRequest checks the request against the API contract, leaving its
// body readable. It returns what is wrong, or "".
func checkRequest(r *http.Request) string {
	m := r.Context().Value(routeKey{}).(matchedRoute)
	err := openapi3filter.ValidateRequest(r.Context(), &openapi3filter.RequestValidationInput{
		Request: r, PathParams: m.params, Route: m.route,
		Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc},
	})
	switch {
	case err != nil:
		return validationDetail(err)
	case bodyHasNUL(r):
		return "Strings must not contain U+0000."
	}
	return ""
}

// bodyHasNUL reports whether any string in the JSON body holds U+0000, which
// Postgres cannot store, so such a request could never be recorded.
func bodyHasNUL(r *http.Request) bool {
	if r.Body == nil {
		return false
	}
	b, err := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	if err != nil || !bytes.Contains(b, []byte(`\u0000`)) {
		return false
	}
	var doc any
	return json.Unmarshal(b, &doc) == nil && hasNUL(doc)
}

func hasNUL(v any) bool {
	switch v := v.(type) {
	case string:
		return strings.ContainsRune(v, 0)
	case []any:
		for _, e := range v {
			if hasNUL(e) {
				return true
			}
		}
	case map[string]any:
		for k, e := range v {
			if strings.ContainsRune(k, 0) || hasNUL(e) {
				return true
			}
		}
	}
	return false
}

// validationDetail describes what failed without echoing request values.
func validationDetail(err error) string {
	var re *openapi3filter.RequestError
	if errors.As(err, &re) {
		var se *openapi3.SchemaError
		if errors.As(re.Err, &se) {
			field := strings.Join(se.JSONPointer(), ".")
			if field == "" {
				field = "body"
			}
			return fmt.Sprintf("%s: %s", field, se.Reason)
		}
		if re.Parameter != nil {
			return fmt.Sprintf("parameter %q is invalid", re.Parameter.Name)
		}
		return re.Reason
	}
	return "The request does not match the API contract."
}

func (s *server) Authorize(w http.ResponseWriter, r *http.Request, _ gen.AuthorizeParams) {
	var body gen.AuthorizeRequest
	if !decode(w, r, &body) {
		return
	}
	// Any wait already happened, before the Idempotency-Key was claimed (see
	// awaitBeforeClaim). This runs in the key's transaction, so the Grant's
	// consumption commits together with the stored response.
	auth, err := s.Service.Authorize(r.Context(), integrationFrom(r.Context()), toInvocation(body.Invocation, body.SuggestedShape))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, gen.Authorization{
		Id:           auth.ID,
		Grant:        grantSummary(auth.Grant),
		OutcomeDueBy: auth.OutcomeDueBy,
	})
}

func (s *server) ReportOutcome(w http.ResponseWriter, r *http.Request, id openapi_types.UUID, _ gen.ReportOutcomeParams) {
	var body gen.OutcomeReportRequest
	if !decode(w, r, &body) {
		return
	}
	err := s.Service.ReportOutcome(r.Context(), integrationFrom(r.Context()), id, approval.Outcome(body.Outcome))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, gen.OutcomeReport{Id: id, Outcome: body.Outcome})
}

// grantSummary presents a Grant to its Integration: never who decided it.
func grantSummary(g approval.Grant) gen.GrantSummary {
	return gen.GrantSummary{Id: g.ID, Shape: gen.GrantShape(g.Shape), ExpiresAt: g.ExpiresAt}
}

func (s *server) CreateApprovalRequest(w http.ResponseWriter, r *http.Request, _ gen.CreateApprovalRequestParams) {
	var body gen.CreateApprovalRequestRequest
	if !decode(w, r, &body) {
		return
	}
	req, created, err := s.Service.OpenRequest(r.Context(), integrationFrom(r.Context()), toInvocation(body.Invocation, body.SuggestedShape))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	httpx.WriteJSON(w, status, s.approvalRequest(req))
}

func (s *server) GetApprovalRequest(w http.ResponseWriter, r *http.Request, id openapi_types.UUID, params gen.GetApprovalRequestParams) {
	req, err := s.Service.Await(r.Context(), integrationFrom(r.Context()), id, waitFor(params.Wait))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.approvalRequest(req))
}

func (s *server) CancelApprovalRequest(w http.ResponseWriter, r *http.Request, id openapi_types.UUID, _ gen.CancelApprovalRequestParams) {
	req, err := s.Service.CancelAsIntegration(r.Context(), integrationFrom(r.Context()), id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, s.approvalRequest(req))
}

// waitFor is how long a long-poll may wait; the contract bounds it to 50 s.
func waitFor(seconds *int) time.Duration {
	if seconds == nil {
		return 0
	}
	return time.Duration(*seconds) * time.Second
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_request", "The body is not a valid request.", nil)
		return false
	}
	return true
}

var refusalStatus = map[approval.Code]int{
	approval.CodeTooManyPending: http.StatusTooManyRequests,
}

func (s *server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var refusal *approval.Refusal
	var settled *approval.NotPendingError
	switch {
	case errors.As(err, &refusal):
		status, ok := refusalStatus[refusal.Code]
		if !ok {
			status = http.StatusForbidden
		}
		extra := map[string]any{}
		if refusal.DeniedUntil != nil {
			extra["denied_until"] = *refusal.DeniedUntil
		}
		if refusal.Request != nil {
			extra["approval_request"] = gen.ApprovalRequestRef{
				Id:        refusal.Request.ID,
				State:     gen.ApprovalRequestState(refusal.Request.State),
				Url:       s.requestURL(refusal.Request.ID),
				ExpiresAt: refusal.Request.ExpiresAt,
			}
		}
		detail := refusal.Detail
		if refusal.SettleAt != nil {
			settleURL := s.requestURL(*refusal.SettleAt)
			detail += " Settle it at " + settleURL + "."
			extra["settle_url"] = settleURL
		}
		httpx.AddLogAttrs(r.Context(), "code", string(refusal.Code))
		httpx.WriteProblem(w, status, string(refusal.Code), detail, extra)
	case errors.Is(err, approval.ErrNotFound):
		httpx.WriteProblem(w, http.StatusNotFound, "not_found", "No such object for this Integration.", nil)
	case errors.As(err, &settled):
		httpx.WriteProblem(w, http.StatusConflict, "not_pending", "The Approval Request is no longer pending: it is "+string(settled.State)+".", nil)
	case errors.Is(err, approval.ErrOutcomeReported):
		httpx.WriteProblem(w, http.StatusConflict, "outcome_reported", "This Authorization's Outcome was already reported.", nil)
	default:
		s.unavailable(w, r, "integration API request failed", err)
	}
}

// unavailable logs err and answers 503: when the service can't decide, the
// Integration must fail closed.
func (s *server) unavailable(w http.ResponseWriter, r *http.Request, msg string, err error) {
	s.Log.Error(msg, "request_id", httpx.RequestID(r.Context()), "error", err.Error())
	httpx.WriteProblem(w, http.StatusServiceUnavailable, "unavailable", "The service could not decide.", nil)
}

func (s *server) approvalRequest(req approval.Request) gen.ApprovalRequest {
	out := gen.ApprovalRequest{
		Id:                req.ID,
		State:             gen.ApprovalRequestState(req.State),
		UnmetRequirements: req.UnmetRequirements,
		ExpiresAt:         req.ExpiresAt,
		Url:               s.requestURL(req.ID),
	}
	if req.Grant != nil {
		g := grantSummary(*req.Grant)
		out.Grant = &g
	}
	if req.Reason != "" {
		out.Reason = &req.Reason
	}
	return out
}

// requestURL is the request's page in the inbox.
func (s *server) requestURL(id uuid.UUID) string {
	return s.PublicURL.JoinPath("requests", id.String()).String() //nolint:gosec // a UUID has no path separators
}

// toInvocation reads the Invocation, and the Grant shape the Requester
// suggests for it, if any.
func toInvocation(in gen.Invocation, suggested *gen.GrantShape) approval.Invocation {
	inv := approval.Invocation{
		RuntimeID: in.RuntimeId, CredentialID: in.CredentialId,
		Digest: approval.Digest{Version: int(in.Digest.Version), Value: in.Digest.Value},
		Connection: approval.Connection{
			ID:      in.Connection.Id,
			Label:   in.Connection.Label,
			Account: approval.ProviderAccount{ID: in.Connection.Account.Id, Verified: in.Connection.Account.Verified},
		},
		Action: approval.Action{
			ID:          in.Action.Id,
			Title:       in.Action.Title,
			Description: in.Action.Description,
		},
		Resource: in.Resource,
	}
	if suggested != nil {
		sh := approval.Shape(*suggested)
		inv.SuggestedShape = &sh
	}
	if in.Action.DeclaredPermission != nil {
		p := approval.Permission(*in.Action.DeclaredPermission)
		inv.Action.DeclaredPermission = &p
	}
	if in.Action.DeclaredScopes != nil {
		inv.Action.DeclaredScopes = *in.Action.DeclaredScopes
	}
	if in.Preview != nil {
		for _, e := range *in.Preview {
			inv.Preview = append(inv.Preview, approval.PreviewEntry{Label: e.Label, Value: e.Value})
		}
	}
	return inv
}
