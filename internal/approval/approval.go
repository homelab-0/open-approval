// Package approval is open-approval's domain core: the only writer of
// Approval Requests, Decisions, Grants, Authorizations and Outcomes. Every
// operation evaluates the Integration's Tenant Policy, takes time from the
// injected Clock and runs in one database transaction, which also records
// the operation's audit events.
package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Code is a stable refusal code from the API's closed enum.
type Code string

// Refusal codes.
const (
	CodeApprovalPending    Code = "approval_pending"
	CodeApprovalDenied     Code = "approval_denied"
	CodeOutcomeUnsettled   Code = "outcome_unsettled"
	CodeNoMatchingRule     Code = "no_matching_rule"
	CodeDeniedByRule       Code = "denied_by_rule"
	CodeNoEligibleReviewer Code = "no_eligible_reviewer"
	CodeUnknownRuntime     Code = "unknown_runtime"
	CodeRuntimeDisabled    Code = "runtime_disabled"
	CodeTooManyPending     Code = "too_many_pending"
)

// Refusal is a policy or approval answer that is not an Authorization.
type Refusal struct {
	Code   Code
	Detail string
	// Request is the Approval Request the refusal refers to, if any.
	Request *Request
	// DeniedUntil is when an identical request may be asked again, for
	// approval_denied.
	DeniedUntil *time.Time
	// SettleAt is the request whose page settles the unknown Outcome, for
	// outcome_unsettled.
	SettleAt *uuid.UUID
}

func (r *Refusal) Error() string { return string(r.Code) + ": " + r.Detail }

// ErrNotFound means the object does not exist for this Integration.
var ErrNotFound = errors.New("not found")

// ErrNotPermitted means a Person who may see something may not do what they
// asked to it, such as cancel a request without being an admin.
var ErrNotPermitted = errors.New("not permitted")

// State is an Approval Request's state.
type State string

// Approval Request states.
const (
	StatePending   State = "pending"
	StateApproved  State = "approved"
	StateDenied    State = "denied"
	StateExpired   State = "expired"
	StateCancelled State = "cancelled"
)

// Permission is how much an action may change provider state.
type Permission = policy.Permission

// Permission levels, in rising order.
const (
	Read        = policy.Read
	Write       = policy.Write
	Destructive = policy.Destructive
)

// Invocation is the one concrete call an Integration is about to dispatch.
type Invocation struct {
	// Set only by the protected entry point under the registration lock.
	authority    string
	delegationID string
	session      *uuid.UUID
	RuntimeID    string
	CredentialID string
	Digest       Digest
	Connection   Connection
	Action       Action
	Resource     *string
	Preview      []PreviewEntry
	// SuggestedShape is the Grant shape the Requester suggests, if any:
	// advice to Reviewers, who may choose any shape the Policy allows.
	SuggestedShape *Shape
}

// Digest identifies the Invocation's canonical form, computed by the Integration.
type Digest struct {
	Version int
	Value   string
}

// Connection is the provider connection the Tool Gateway resolved.
type Connection struct {
	ID      string
	Label   string
	Account ProviderAccount
}

// ProviderAccount is the provider account behind a connection.
type ProviderAccount struct {
	ID       string
	Verified bool
}

// Action is the Tool Gateway action being invoked.
type Action struct {
	ID                 string
	Title              string
	Description        *string
	DeclaredPermission *Permission
	DeclaredScopes     []string
}

// PreviewEntry is one allowlisted input field, as reported by the Integration.
type PreviewEntry struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Request is an Approval Request as an Integration sees it: never who
// decided it.
type Request struct {
	ID                uuid.UUID
	State             State
	UnmetRequirements int
	ExpiresAt         time.Time
	// Grant is the Grant its approval issued, once approved.
	Grant *Grant
	// Reason says why it was cancelled, once cancelled.
	Reason string
}

// Options tune the Service.
type Options struct {
	// ProtectedOperations opts the protected listener and its readiness
	// probe into enrolled v2. It cannot activate or enroll a Runtime.
	ProtectedOperations  bool
	Sessions             *SessionAuthority
	MaxPendingPerRuntime int
	// ClaimWindow is how long an Integration has to report an authorized
	// write's Outcome.
	ClaimWindow time.Duration
}

// Service is the approval core.
type Service struct {
	pool  *pgxpool.Pool
	clock clock.Clock
	opts  Options
}

// New returns a Service.
func New(pool *pgxpool.Pool, clk clock.Clock, opts Options) *Service {
	return &Service{pool: pool, clock: clk, opts: opts}
}

// Authorization is an Invocation authorized under a Grant.
type Authorization struct {
	ID    uuid.UUID
	Grant Grant
	// OutcomeDueBy is set for a write or destructive Invocation: a claim
	// whose Outcome the Integration reports.
	OutcomeDueBy *time.Time
}

// Authorize checks, immediately before dispatch, whether a Grant covers the
// Invocation. If one does, the Invocation is authorized: a one-time Grant is
// consumed, and a write or destructive Invocation becomes a claim, all in
// one transaction. Otherwise it opens (or returns) the Approval Request and
// refuses with approval_pending. Every refusal is recorded as
// authorization.denied.
func (s *Service) Authorize(ctx context.Context, integ *policy.Integration, inv Invocation) (Authorization, error) {
	var refusal *Refusal
	var auth Authorization
	err := s.inTx(ctx, func(q *db.Queries) error {
		a, err := s.admit(ctx, q, integ, inv)
		if err != nil {
			return err
		}
		if a.refusal == nil {
			var ok bool
			if auth, ok, err = s.useGrant(ctx, q, a); err != nil || ok {
				return err
			}
			if err := s.open(ctx, q, a); err != nil {
				return err
			}
		}
		if a.refusal == nil {
			a.refusal = &Refusal{Code: CodeApprovalPending, Detail: "Approval was requested.", Request: a.req}
		}
		if a.cause != "" {
			// Why the Grant that matches no longer applies.
			a.refusal.Detail = a.cause + " " + a.refusal.Detail
		}
		refusal = a.refusal
		return a.recordRefusal(ctx, q, audit.AuthorizationDenied)
	})
	switch {
	case err != nil:
		return Authorization{}, err
	case refusal != nil:
		return Authorization{}, refusal
	}
	return auth, nil
}

// pollInterval is how often a long-poll looks for a Decision.
const pollInterval = 200 * time.Millisecond

// OpenToWait opens (or finds) the Approval Request an Authorization that
// waits for a Decision would wait on (see Await). ok is false when there is
// none: a Grant already covers the Invocation, or it would be refused. It
// authorizes nothing, and leaves any refusal to the Authorization that
// follows to record.
func (s *Service) OpenToWait(ctx context.Context, integ *policy.Integration, inv Invocation) (id uuid.UUID, ok bool, err error) {
	err = s.inTx(ctx, func(q *db.Queries) error {
		a, err := s.admit(ctx, q, integ, inv)
		if err != nil {
			return err
		}
		if a.refusal == nil {
			g, _, err := s.coveringGrants(ctx, q, a)
			if err != nil {
				return err
			}
			if len(g) == 0 {
				if err := s.open(ctx, q, a); err != nil {
					return err
				}
				if a.refusal == nil {
					id, ok = a.req.ID, true
				}
			}
		}
		return a.flush(ctx, q)
	})
	return id, ok && err == nil, err
}

// Await returns one of the Integration's Approval Requests once it is no
// longer pending, or as it stands when wait ends.
func (s *Service) Await(ctx context.Context, integ *policy.Integration, id uuid.UUID, wait time.Duration) (Request, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		req, err := s.Request(ctx, integ, id)
		if err != nil || req.State != StatePending {
			return req, err
		}
		select {
		case <-deadline.C:
			if wait > 0 && integ.Tenant.OIDCRoles {
				return s.Request(ctx, integ, id)
			}
			return req, nil
		case <-ctx.Done():
			return req, ctx.Err()
		case <-tick.C:
		}
	}
}

// recentGrants is how long after a Grant ends Authorization still names it
// as the reason none applies: a one-time Grant's longest lifetime.
const recentGrants = 24 * time.Hour

// Why a Grant that matches an Invocation no longer authorizes it. Each is
// computed at the Authorization, never stored, so undoing the cause restores
// the Grant.
const (
	causeExpired  = "The Grant has expired."
	causeConsumed = "The Grant was consumed."
	causeRevoked  = "The Grant was revoked."
	causeRemapped = "The Runtime's Represented User changed."
	causeAccount  = "The connection's provider account changed."
	causeCeiling  = "The action's effective Permission is above the Grant's ceiling."
	causeShape    = "The current Policy no longer allows the Grant's shape."
)

// coveringGrants are the Runtime's Grants on the attempt's connection that
// authorize its Invocation now, soonest to expire first, and why the last
// to expire of the others that match the Invocation no longer does.
func (s *Service) coveringGrants(ctx context.Context, q *db.Queries, a *attempt) (out []db.Grant, cause string, err error) {
	grants, err := q.RecentGrants(ctx, db.RecentGrantsParams{
		Integration: a.integ.ID, RuntimeID: a.rt.ID, ConnectionID: a.inv.Connection.ID,
		Since: a.now.Add(-recentGrants),
	})
	if err != nil {
		return nil, "", err
	}
	for _, g := range grants {
		if !matches(g, a.inv) {
			continue
		}
		if a.inv.authority != "" {
			ok, err := q.MatchesAuthority(ctx, db.MatchesAuthorityParams{RequestID: g.ApprovalRequestID, Authority: a.inv.authority})
			if err != nil {
				return nil, "", err
			}
			if !ok {
				continue
			}
		}
		if c := a.invalidation(g); c != "" {
			cause = c
		} else {
			out = append(out, g)
		}
	}
	return out, cause, nil
}

// useGrant authorizes the attempt's Invocation under the first active Grant
// that covers it, consuming the Grant if it is one-time. ok is false when no
// Grant covers it.
func (s *Service) useGrant(ctx context.Context, q *db.Queries, a *attempt) (auth Authorization, ok bool, err error) {
	grants, cause, err := s.coveringGrants(ctx, q, a)
	a.cause = cause
	if err != nil {
		return auth, false, err
	}
	for _, g := range grants {
		if err := a.currentReview(ctx, q, g); err != nil {
			return auth, false, err
		}
		perm := a.perm
		if g.Digest != nil {
			// An exact Grant authorizes the very Invocation approved, at the
			// Permission it was approved at, however it is declared now.
			perm = Permission(g.Ceiling)
		}
		if g.OneTime {
			_, err := q.ConsumeGrant(ctx, db.ConsumeGrantParams{ID: g.ID, Now: a.now})
			if errors.Is(err, pgx.ErrNoRows) {
				continue // used up by a concurrent Invocation
			}
			if err != nil {
				return auth, false, err
			}
			g.State = string(GrantConsumed)
		}
		row := db.InsertAuthorizationParams{
			ID: uuid.Must(uuid.NewV7()), Tenant: a.integ.Tenant.Slug, Integration: a.integ.ID,
			RuntimeID: a.rt.ID, GrantID: &g.ID, ActionID: a.inv.Action.ID, Permission: string(perm),
			DigestVersion: int32(a.inv.Digest.Version), Digest: a.inv.Digest.Value, //nolint:gosec // the contract allows only version 1
			AuthorizedAt: a.now, Source: "grant",
		}
		a.snapshot(&row)
		if perm != Read {
			due := a.now.Add(s.opts.ClaimWindow)
			row.OutcomeDueBy = &due
		}
		if err := q.InsertAuthorization(ctx, row); err != nil {
			return auth, false, err
		}
		types := []audit.EventType{audit.AuthorizationAllowed}
		if g.OneTime {
			types = []audit.EventType{audit.GrantConsumed, audit.AuthorizationAllowed}
		}
		for _, typ := range types {
			ev := a.event(typ)
			ev.ApprovalRequestID, ev.GrantID, ev.AuthorizationID = &g.ApprovalRequestID, &g.ID, &row.ID
			ev.Scope.Permission = row.Permission
			if len(row.MatchedRuleIds) > 0 {
				if ev.Data == nil {
					ev.Data = map[string]string{}
				}
				ev.Data["source"], ev.Data["rule_ids"] = row.Source, strings.Join(row.MatchedRuleIds, ",")
			}
			if err := a.append(ctx, q, ev); err != nil {
				return auth, false, err
			}
		}
		return Authorization{ID: row.ID, Grant: *toGrant(g, a.now), OutcomeDueBy: row.OutcomeDueBy}, true, nil
	}
	return auth, false, nil
}

// snapshot records the authority observed under the registration lock.
// Neither released contract carries a separate declaration source. Keep
// the actual Permission without inferring provenance from the transport.
func (a *attempt) snapshot(row *db.InsertAuthorizationParams) {
	row.PolicyVersion = a.integ.Tenant.Version().Number
	row.RuntimeRevision = a.integ.Tenant.RuntimeRevision
	row.MatchedRuleIds = append([]string{}, a.ruleIDs...)
	row.RepresentedUser = a.rt.Person
	row.ConnectionID, row.ConnectionLabel = a.inv.Connection.ID, a.inv.Connection.Label
	row.AccountID, row.AccountVerified = a.inv.Connection.Account.ID, a.inv.Connection.Account.Verified
	row.Resource = a.inv.Resource
	row.DeclaredPermission = (*string)(a.inv.Action.DeclaredPermission)
	row.PermissionSource = "legacy"
	if b := a.rt.Workload; b != nil {
		row.Origin, row.GateID = b.Origin, a.integ.GateID
		row.BindingID, row.AssignmentRevision = b.ID, &b.Revision
		row.Gateway, row.GatewayRoute = b.Gateway, b.GatewayRoute
		row.DelegationID, row.OriginatingSession = a.inv.delegationID, a.inv.session
		row.AuthorityHash = &a.inv.authority
	} else {
		row.CredentialID = a.inv.CredentialID
	}
}

// matches reports whether a Grant's patterns match the Invocation: its
// action, its resource and, for an Exact-Action Grant, its digest. The
// Grant's Runtime and connection already match.
func matches(g db.Grant, inv Invocation) bool {
	switch {
	case !actionMatches(g.ActionPattern, inv.Action.ID), deref(g.Resource) != deref(inv.Resource):
		return false
	case g.Digest != nil:
		return int(*g.DigestVersion) == inv.Digest.Version && *g.Digest == inv.Digest.Value
	}
	return true
}

// invalidation is why a Grant that matches the attempt's Invocation can't
// authorize it now, or "" when it can.
func (a *attempt) invalidation(g db.Grant) string {
	switch {
	case g.State == string(GrantConsumed):
		return causeConsumed
	case g.State == string(GrantRevoked):
		return causeRevoked
	case g.State == string(GrantExpired), !a.now.Before(g.ExpiresAt):
		return causeExpired
	case deref(g.RepresentedUser) != a.rt.Person:
		return causeRemapped
	case accountOf(g.AccountVerified, g.AccountID, g.ConnectionLabel) != a.inv.Connection.account():
		return causeAccount
	case a.perm.Rank() > Permission(g.Ceiling).Rank():
		return causeCeiling
	case !a.bound.AllowsGrant(Shape(g.Shape), !g.OneTime, Permission(g.Ceiling)):
		return causeShape
	}
	return ""
}

// accountOf tells a connection's provider account apart: by its account id
// when the provider verified it, otherwise by the connection's label. A
// change of either kind, or of whether it is verified, is a change of
// account.
func accountOf(verified bool, id, label string) string {
	if verified {
		return "verified:" + id
	}
	return "label:" + label
}

// account is the connection's provider account, told apart as accountOf does.
func (c Connection) account() string { return accountOf(c.Account.Verified, c.Account.ID, c.Label) }

// actionMatches reports whether an action id matches a Grant's action
// pattern: an exact id, or "<service>.*".
func actionMatches(pattern, action string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(action, prefix)
	}
	return pattern == action
}

// OpenRequest opens an Approval Request for the Invocation, or returns the
// pending one for the same Runtime and digest. created reports which. A
// refusal is recorded as approval_request.refused and returned as a *Refusal.
func (s *Service) OpenRequest(ctx context.Context, integ *policy.Integration, inv Invocation) (req Request, created bool, err error) {
	var a *attempt
	err = s.inTx(ctx, func(q *db.Queries) error {
		var err error
		if a, err = s.admit(ctx, q, integ, inv); err != nil {
			return err
		}
		if a.refusal == nil {
			if err := s.open(ctx, q, a); err != nil {
				return err
			}
		}
		if a.refusal != nil {
			return a.recordRefusal(ctx, q, audit.ApprovalRequestRefused)
		}
		return a.flush(ctx, q)
	})
	switch {
	case err != nil:
		return Request{}, false, err
	case a.refusal != nil:
		return Request{}, false, a.refusal
	}
	return *a.req, a.created, nil
}

// attempt is one Invocation's way through open: what it asked, and what
// came of it.
type attempt struct {
	declaration *string
	integ       *policy.Integration
	inv         Invocation
	// perm is the Invocation's effective Permission under the Tenant's Policy.
	perm Permission
	// rt is nil when the Runtime is not registered to the Integration.
	rt  *policy.Runtime
	now time.Time
	// requirements counts the Review Requirements the Policy sets.
	requirements int
	ruleIDs      []string
	// bound is the widest Grant the Policy allows for the Invocation.
	bound policy.Bound
	// cause is why no Grant authorizes the Invocation, when one matches it.
	cause string
	// deferred are audit events held back until the attempt has locked
	// everything it changes (see append).
	deferred []audit.Event
	req      *Request
	created  bool
	refusal  *Refusal
}

// admit resolves the Invocation's Runtime, takes its lock and evaluates the
// Policy in q's transaction. A refusal is returned in the attempt, not as an
// error, so the caller can record it in the same transaction and commit.
func (s *Service) admit(ctx context.Context, q *db.Queries, integ *policy.Integration, inv Invocation) (*attempt, error) {
	tenant := integ.Tenant
	a := &attempt{integ: integ, inv: inv,
		perm: tenant.EffectivePermission(integ.ID, inv.Action.ID, inv.Action.DeclaredPermission)}
	refuse := func(code Code, detail string) (*attempt, error) {
		a.refusal = &Refusal{Code: code, Detail: detail, Request: a.req}
		return a, nil
	}
	rt, ok := tenant.Runtime(integ.ID, inv.RuntimeID)
	if !ok {
		a.now = s.clock.Now()
		return refuse(CodeUnknownRuntime, "This Runtime is not registered to the Integration.")
	}
	a.rt = rt
	current, err := tenant.CurrentRegistration(ctx, q)
	if err != nil {
		return nil, err
	}
	if current {
		current, err = tenant.RuntimeAvailable(ctx, q, integ.ID, rt.ID)
		if err != nil {
			return nil, err
		}
	}
	if !current {
		a.now = s.clock.Now()
		return refuse(CodeRuntimeDisabled, "The registration changed.")
	}
	if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: integ.ID, RuntimeID: rt.ID}); err != nil {
		return nil, err
	}
	// Read the time only once the lock is held: waiting for it can take a while.
	a.now = s.clock.Now()
	if inv.authority == "" {
		if rt.Workload != nil || integ.GateID != "" {
			return refuse(CodeRuntimeDisabled, "A verified workload is required.")
		}
		active, err := q.CredentialActive(ctx, db.CredentialActiveParams{Integration: integ.ID, RuntimeID: rt.ID, CredentialID: inv.CredentialID, Now: a.now})
		if err != nil {
			return nil, err
		}
		if !active {
			return refuse(CodeRuntimeDisabled, "The credential is not active for this Runtime.")
		}
		// A disabled credential Runtime still reports its provider account.
		if err := s.settleStale(ctx, q, a); err != nil {
			return nil, err
		}
	}
	if !rt.Enabled {
		return refuse(CodeRuntimeDisabled, reasonDisabled)
	}
	ev := tenant.EvaluateRules(policy.Invocation{
		Integration: integ.ID, Runtime: rt.ID, RepresentedUser: rt.Person,
		Connection: inv.Connection.ID, Action: inv.Action.ID, Permission: a.perm,
	})
	switch ev.Admission {
	case policy.Allowed:
		// Only the reviewed path is active.
	case policy.DeniedByRule:
		return refuse(CodeDeniedByRule, "A Policy rule denies this action.")
	case policy.NoEligibleReviewer:
		return refuse(CodeNoEligibleReviewer, "No eligible Reviewers can meet every Review Requirement.")
	default:
		return refuse(CodeNoMatchingRule, "No Policy rule allows this action.")
	}
	// An identical call may already have run: a person must settle that
	// first.
	settleAt, err := q.UnsettledClaim(ctx, db.UnsettledClaimParams{
		Integration: integ.ID, RuntimeID: rt.ID,
		DigestVersion: int32(inv.Digest.Version), Digest: inv.Digest.Value, //nolint:gosec // the contract allows only version 1
		Now: a.now,
	})
	switch {
	case err == nil:
		a.refusal = &Refusal{Code: CodeOutcomeUnsettled, SettleAt: &settleAt,
			Detail: "An earlier identical call may already have run. Ask your user to check and settle it; don't retry."}
		return a, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	a.requirements, a.bound, a.ruleIDs = len(ev.Requirements), ev.Bound, ev.RuleIDs
	return a, nil
}

// open opens, or finds, the Approval Request for an admitted attempt,
// recording approval_request.created when it opens one. A refusal is left in
// the attempt.
func (s *Service) open(ctx context.Context, q *db.Queries, a *attempt) error {
	integ, inv, rt := a.integ, a.inv, a.rt
	refuse := func(code Code, detail string) error {
		a.refusal = &Refusal{Code: code, Detail: detail, Request: a.req}
		return nil
	}
	existing, err := q.FindPending(ctx, db.FindPendingParams{
		Integration: integ.ID, RuntimeID: rt.ID, OriginatingSession: inv.session,
		DigestVersion: int32(inv.Digest.Version), Digest: inv.Digest.Value, //nolint:gosec // the contract allows only version 1
	})
	switch {
	case err == nil:
		req, err := present(ctx, q, integ.Tenant, existing, a.now)
		a.req = &req
		return err
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	denied, err := q.FindDenied(ctx, db.FindDeniedParams{
		Integration: integ.ID, RuntimeID: rt.ID, OriginatingSession: inv.session,
		DigestVersion: int32(inv.Digest.Version), Digest: inv.Digest.Value, //nolint:gosec // the contract allows only version 1
		Now: a.now,
	})
	switch {
	case err == nil:
		req := toRequest(denied, a.now)
		a.req = &req
		a.refusal = &Refusal{Code: CodeApprovalDenied, Detail: "A Reviewer denied this request.", Request: a.req, DeniedUntil: &denied.ExpiresAt}
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	pending, err := q.CountPending(ctx, db.CountPendingParams{Integration: integ.ID, RuntimeID: rt.ID})
	if err != nil {
		return err
	}
	if pending >= int64(s.opts.MaxPendingPerRuntime) {
		return refuse(CodeTooManyPending, fmt.Sprintf("This Runtime already has %d pending Approval Requests.", pending))
	}
	row, err := q.InsertApprovalRequest(ctx, insertParams(a))
	if err != nil {
		return err
	}
	req := toRequest(row, a.now)
	a.req, a.created = &req, true
	return a.append(ctx, q, a.event(audit.ApprovalRequestCreated))
}

// recordRefusal appends the attempt's refusal as an event of type typ.
func (a *attempt) recordRefusal(ctx context.Context, q *db.Queries, typ audit.EventType) error {
	ev := a.event(typ)
	ev.Code, ev.Reason = string(a.refusal.Code), a.refusal.Detail
	return a.append(ctx, q, ev)
}

// append appends an event of the attempt, after those it held back. The
// first append takes the Tenant's audit lock, which a Decision, a
// revocation or the sweep may wait on while holding a row the attempt is
// about to lock; so every event comes after the attempt's last lock.
func (a *attempt) append(ctx context.Context, q *db.Queries, ev audit.Event) error {
	if err := a.flush(ctx, q); err != nil {
		return err
	}
	return audit.Append(ctx, q, ev)
}

// flush appends the events the attempt held back. Each caller flushes
// before it commits.
func (a *attempt) flush(ctx context.Context, q *db.Queries) error {
	for len(a.deferred) > 0 {
		ev := a.deferred[0]
		a.deferred = a.deferred[1:]
		if err := audit.Append(ctx, q, ev); err != nil {
			return err
		}
	}
	return nil
}

// event is the audit event of type typ about the attempt. Its scope and
// digest identify the Invocation without its input or preview.
func (a *attempt) event(typ audit.EventType) audit.Event {
	ev := audit.Event{
		Tenant:      a.integ.Tenant.Slug,
		Type:        typ,
		OccurredAt:  a.now,
		Actor:       audit.Actor{Kind: audit.ActorIntegration, ID: a.integ.ID},
		Requester:   a.inv.RuntimeID,
		Integration: a.integ.ID,
		Scope: &audit.Scope{
			Connection: a.inv.Connection.ID,
			Account:    a.inv.Connection.Account.ID,
			Action:     a.inv.Action.ID,
			Permission: string(a.perm),
		},
		Digest: &audit.Digest{Version: a.inv.Digest.Version, Value: a.inv.Digest.Value},
	}
	if a.inv.Resource != nil {
		ev.Scope.Resource = *a.inv.Resource
	}
	if a.rt != nil {
		ev.Actor = audit.Actor{Kind: audit.ActorRuntime, ID: a.rt.ID}
		ev.RepresentedUser = a.rt.Person
	}
	if a.inv.authority != "" {
		b := a.rt.Workload
		ev.Data = map[string]string{
			"binding_id": b.ID, "assignment_revision": fmt.Sprint(b.Revision),
			"trust": "workload", "origin": b.Origin, "gate": a.integ.GateID,
			"mode": "automation", "account_verification": "configured",
		}
		if a.inv.delegationID != "" {
			ev.Data["delegation_id"] = a.inv.delegationID
			ev.Data["mode"] = "standing"
			if a.inv.session != nil {
				ev.Data["mode"] = "interactive"
				ev.Data["session_ref"] = protected.Hash(*a.inv.session)
				if b.Gateway != "" {
					ev.Data["gateway"] = b.Gateway
					ev.Data["gateway_route"] = b.GatewayRoute
				}
			}
		}
	}
	if a.req != nil {
		ev.ApprovalRequestID = &a.req.ID
	}
	ev.PolicyVersion = policyVersion(a.integ.Tenant)
	return ev
}

// policyVersion is the Tenant's Policy version in force, to record with
// what is created under it; nil for a Tenant no longer loaded.
func policyVersion(t *policy.Tenant) *int64 {
	if t == nil {
		return nil
	}
	v := t.Version().Number
	return &v
}

// Request returns one of the Integration's Approval Requests.
func (s *Service) Request(ctx context.Context, integ *policy.Integration, id uuid.UUID) (req Request, err error) {
	// One snapshot, so the request, its Decisions and its Grant agree.
	err = s.inSnapshot(ctx, func(q *db.Queries) error {
		row, err := q.GetApprovalRequest(ctx, db.GetApprovalRequestParams{ID: id, Integration: integ.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now := s.clock.Now()
		if req, err = present(ctx, q, integ.Tenant, row, now); err != nil {
			return err
		}
		req.Grant, err = requestGrant(ctx, q, id, now)
		return err
	})
	return req, err
}

// present presents a stored request, counting a pending one's unmet Review
// Requirements under the current Policy.
func present(ctx context.Context, q *db.Queries, tenant *policy.Tenant, row db.ApprovalRequest, now time.Time) (Request, error) {
	req := toRequest(row, now)
	if req.State != StatePending {
		return req, nil
	}
	decisions, err := q.ListDecisions(ctx, row.ID)
	if err != nil {
		return Request{}, err
	}
	tenant, err = tenant.ResolveRoles(ctx, q)
	if err != nil {
		return Request{}, err
	}
	if r, ok := review(tenant, row, approvedBy(decisions), now); ok {
		req.UnmetRequirements = r.Unmet()
	}
	return req, nil
}

// inTx runs fn in a transaction, or in a savepoint of the request's
// transaction when the caller supplied one (see store.WithTx).
func (s *Service) inTx(ctx context.Context, fn func(*db.Queries) error) error {
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// requestEvent is an event of type typ about a stored request, under the
// Tenant's Policy in force: its scope and digest identify the Invocation
// without its input or preview.
func requestEvent(row db.ApprovalRequest, typ audit.EventType, now time.Time, actor audit.Actor, tenant *policy.Tenant) audit.Event {
	ev := audit.Event{
		Tenant:            row.Tenant,
		Type:              typ,
		OccurredAt:        now,
		Actor:             actor,
		Requester:         row.RuntimeID,
		Integration:       row.Integration,
		ApprovalRequestID: &row.ID,
		Scope: &audit.Scope{
			Connection: row.ConnectionID,
			Account:    row.AccountID,
			Action:     row.ActionID,
			Permission: row.EffectivePermission,
		},
		Digest:        &audit.Digest{Version: int(row.DigestVersion), Value: row.Digest},
		PolicyVersion: policyVersion(tenant),
	}
	if row.RepresentedUser != nil {
		ev.RepresentedUser = *row.RepresentedUser
	}
	if row.Resource != nil {
		ev.Scope.Resource = *row.Resource
	}
	return ev
}

// grantEvent is the audit event of type typ about a Grant, under the
// Tenant's Policy in force (nil when no longer loaded). Its scope is what
// the Grant covers.
func grantEvent(g db.Grant, typ audit.EventType, now time.Time, actor audit.Actor, tenant *policy.Tenant) audit.Event {
	ev := audit.Event{
		Tenant: g.Tenant, Type: typ, OccurredAt: now, Actor: actor,
		Requester: g.RuntimeID, RepresentedUser: deref(g.RepresentedUser), Integration: g.Integration,
		ApprovalRequestID: &g.ApprovalRequestID, GrantID: &g.ID,
		Scope: &audit.Scope{
			Connection: g.ConnectionID, Account: g.AccountID, Resource: deref(g.Resource),
			Action: g.ActionPattern, Permission: g.Ceiling,
		},
		PolicyVersion: policyVersion(tenant),
	}
	if g.Digest != nil {
		ev.Digest = &audit.Digest{Version: int(*g.DigestVersion), Value: *g.Digest}
	}
	return ev
}

func insertParams(a *attempt) db.InsertApprovalRequestParams {
	integ, rt, inv := a.integ, a.rt, a.inv
	var person *string
	if rt.Person != "" {
		person = &rt.Person
	}
	var declared *string
	if inv.Action.DeclaredPermission != nil {
		d := string(*inv.Action.DeclaredPermission)
		declared = &d
	}
	preview := inv.Preview
	if preview == nil {
		preview = []PreviewEntry{}
	}
	previewJSON, _ := json.Marshal(preview)
	scopes := inv.Action.DeclaredScopes
	if scopes == nil {
		scopes = []string{}
	}
	return db.InsertApprovalRequestParams{
		PermissionSource:    a.declaration,
		OriginatingSession:  inv.session,
		ID:                  uuid.Must(uuid.NewV7()),
		Tenant:              integ.Tenant.Slug,
		Integration:         integ.ID,
		RuntimeID:           rt.ID,
		RepresentedUser:     person,
		ConnectionID:        inv.Connection.ID,
		ConnectionLabel:     inv.Connection.Label,
		AccountID:           inv.Connection.Account.ID,
		AccountVerified:     inv.Connection.Account.Verified,
		ActionID:            inv.Action.ID,
		ActionTitle:         inv.Action.Title,
		ActionDescription:   inv.Action.Description,
		DeclaredPermission:  declared,
		DeclaredScopes:      scopes,
		SuggestedShape:      (*string)(inv.SuggestedShape),
		EffectivePermission: string(a.perm),
		Resource:            inv.Resource,
		DigestVersion:       int32(inv.Digest.Version), //nolint:gosec // the contract allows only version 1
		Digest:              inv.Digest.Value,
		Preview:             previewJSON,
		RequirementCount:    int32(a.requirements), //nolint:gosec // bounded by the Policy document
		CreatedAt:           a.now,
		ExpiresAt:           a.now.Add(a.bound.PendingLifetime),
		PolicyVersion:       policyVersion(integ.Tenant),
	}
}

// toRequest presents a stored request. A pending request past its expiry is
// reported as expired even before anything has marked it so.
func toRequest(row db.ApprovalRequest, now time.Time) Request {
	state := State(row.State)
	unmet := 0
	if state == StatePending {
		if !now.Before(row.ExpiresAt) {
			state = StateExpired
		} else {
			unmet = int(row.RequirementCount)
		}
	}
	return Request{ID: row.ID, State: state, UnmetRequirements: unmet, ExpiresAt: row.ExpiresAt, Reason: deref(row.CancelReason)}
}

// policyInvocation is what the Policy evaluates a stored request's
// Invocation by, at the effective Permission it was raised at.
func policyInvocation(row db.ApprovalRequest) policy.Invocation {
	return policy.Invocation{
		Source:      policy.DeclarationSource(deref(row.PermissionSource)),
		Integration: row.Integration, Runtime: row.RuntimeID, RepresentedUser: deref(row.RepresentedUser),
		Connection: row.ConnectionID, Action: row.ActionID, Permission: Permission(row.EffectivePermission),
	}
}

// review meets a pending request's Review Requirements with the approvals of
// the Reviewers who approved, under the current Policy, so an approval counts
// only while its Reviewer is still eligible. ok is false for a request no
// longer pending, or one the Policy no longer allows.
func review(tenant *policy.Tenant, row db.ApprovalRequest, approved []string, now time.Time) (policy.Review, bool) {
	if toRequest(row, now).State != StatePending {
		return policy.Review{}, false
	}
	return tenant.Review(policyInvocation(row), approved)
}

// deref is *p, or "" when p is nil.
func deref[T ~string](p *T) T {
	if p == nil {
		return ""
	}
	return *p
}
