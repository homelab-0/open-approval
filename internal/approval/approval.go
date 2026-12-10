// Package approval is open-approval's domain core: the only writer of
// Approval Requests (and, later, Decisions, Grants and Outcomes). Every
// operation evaluates the Integration's Tenant Policy, takes time from the
// injected Clock and runs in one database transaction, which also records
// the operation's audit events.
package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Code is a stable refusal code from the API's closed enum.
type Code string

// Refusal codes.
const (
	CodeApprovalPending Code = "approval_pending"
	CodeNoMatchingRule  Code = "no_matching_rule"
	CodeUnknownRuntime  Code = "unknown_runtime"
	CodeRuntimeDisabled Code = "runtime_disabled"
	CodeTooManyPending  Code = "too_many_pending"
)

// Refusal is a policy or approval answer that is not an Authorization.
type Refusal struct {
	Code   Code
	Detail string
	// Request is the Approval Request the refusal refers to, if any.
	Request *Request
}

func (r *Refusal) Error() string { return string(r.Code) + ": " + r.Detail }

// ErrNotFound means the object does not exist for this Integration.
var ErrNotFound = errors.New("not found")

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
type Permission string

// Permission levels, in rising order.
const (
	Read        Permission = "read"
	Write       Permission = "write"
	Destructive Permission = "destructive"
)

// Invocation is the one concrete call an Integration is about to dispatch.
type Invocation struct {
	RuntimeID  string
	Digest     Digest
	Connection Connection
	Action     Action
	Resource   *string
	Preview    []PreviewEntry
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

// Request is an Approval Request as an Integration sees it.
type Request struct {
	ID                uuid.UUID
	State             State
	UnmetRequirements int
	ExpiresAt         time.Time
}

// Options tune the Service.
type Options struct {
	MaxPendingPerRuntime int
}

// DefaultPendingLifetime is how long an Approval Request waits for Decisions.
const DefaultPendingLifetime = time.Hour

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

// Authorize checks, immediately before dispatch, whether a Grant covers the
// Invocation. No Grant exists yet, so it always opens (or returns) the
// Approval Request and refuses with approval_pending. Every refusal is
// recorded as authorization.denied.
func (s *Service) Authorize(ctx context.Context, integ *policy.Integration, inv Invocation) error {
	var refusal *Refusal
	err := s.inTx(ctx, func(q *db.Queries) error {
		a, err := s.open(ctx, q, integ, inv)
		if err != nil {
			return err
		}
		if a.refusal == nil {
			a.refusal = &Refusal{Code: CodeApprovalPending, Detail: "Approval was requested.", Request: a.req}
		}
		refusal = a.refusal
		return a.recordRefusal(ctx, q, audit.AuthorizationDenied)
	})
	if err != nil {
		return err
	}
	return refusal
}

// OpenRequest opens an Approval Request for the Invocation, or returns the
// pending one for the same Runtime and digest. created reports which. A
// refusal is recorded as approval_request.refused and returned as a *Refusal.
func (s *Service) OpenRequest(ctx context.Context, integ *policy.Integration, inv Invocation) (req Request, created bool, err error) {
	var a *attempt
	err = s.inTx(ctx, func(q *db.Queries) error {
		var err error
		if a, err = s.open(ctx, q, integ, inv); err != nil || a.refusal == nil {
			return err
		}
		return a.recordRefusal(ctx, q, audit.ApprovalRequestRefused)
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
	integ *policy.Integration
	inv   Invocation
	// rt is nil when the Runtime is not registered to the Integration.
	rt      *policy.Runtime
	now     time.Time
	req     *Request
	created bool
	refusal *Refusal
}

// open evaluates the Policy and opens, or finds, the Approval Request in q's
// transaction, recording approval_request.created when it opens one. A
// refusal is returned in the attempt, not as an error, so the caller can
// record it in the same transaction and commit.
func (s *Service) open(ctx context.Context, q *db.Queries, integ *policy.Integration, inv Invocation) (*attempt, error) {
	tenant := integ.Tenant
	a := &attempt{integ: integ, inv: inv}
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
	if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: integ.ID, RuntimeID: rt.ID}); err != nil {
		return nil, err
	}
	// Read the time only once the lock is held: waiting for it can take a while.
	a.now = s.clock.Now()
	if !rt.Enabled {
		return refuse(CodeRuntimeDisabled, "This Runtime is disabled.")
	}
	ev, matched := tenant.Evaluate(inv.Action.ID)
	if !matched {
		return refuse(CodeNoMatchingRule, "No Policy rule allows this action.")
	}
	expired, err := q.ExpireDuePending(ctx, db.ExpireDuePendingParams{Integration: integ.ID, RuntimeID: rt.ID, Now: a.now})
	if err != nil {
		return nil, err
	}
	for _, row := range expired {
		if err := audit.Append(ctx, q, expiredEvent(row, a.now)); err != nil {
			return nil, err
		}
	}
	existing, err := q.FindPending(ctx, db.FindPendingParams{
		Integration: integ.ID, RuntimeID: rt.ID,
		DigestVersion: int32(inv.Digest.Version), Digest: inv.Digest.Value, //nolint:gosec // the contract allows only version 1
	})
	switch {
	case err == nil:
		req := toRequest(existing, a.now)
		a.req = &req
		return a, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	pending, err := q.CountPending(ctx, db.CountPendingParams{Integration: integ.ID, RuntimeID: rt.ID})
	if err != nil {
		return nil, err
	}
	if pending >= int64(s.opts.MaxPendingPerRuntime) {
		return refuse(CodeTooManyPending, fmt.Sprintf("This Runtime already has %d pending Approval Requests.", pending))
	}
	row, err := q.InsertApprovalRequest(ctx, insertParams(tenant.Slug, integ.ID, rt, inv, len(ev.Requirements), a.now))
	if err != nil {
		return nil, err
	}
	req := toRequest(row, a.now)
	a.req, a.created = &req, true
	return a, audit.Append(ctx, q, a.event(audit.ApprovalRequestCreated))
}

// recordRefusal appends the attempt's refusal as an event of type typ.
func (a *attempt) recordRefusal(ctx context.Context, q *db.Queries, typ audit.EventType) error {
	ev := a.event(typ)
	ev.Code, ev.Reason = string(a.refusal.Code), a.refusal.Detail
	return audit.Append(ctx, q, ev)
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
			Permission: string(EffectivePermission(a.inv.Action.DeclaredPermission)),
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
	if a.req != nil {
		ev.ApprovalRequestID = &a.req.ID
	}
	return ev
}

// Request returns one of the Integration's Approval Requests.
func (s *Service) Request(ctx context.Context, integ *policy.Integration, id uuid.UUID) (Request, error) {
	row, err := db.New(s.pool).GetApprovalRequest(ctx, db.GetApprovalRequestParams{ID: id, Integration: integ.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, err
	}
	return toRequest(row, s.clock.Now()), nil
}

// inTx runs fn in a transaction, or in a savepoint of the request's
// transaction when the caller supplied one (see store.WithTx).
func (s *Service) inTx(ctx context.Context, fn func(*db.Queries) error) error {
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// expiredEvent records that open-approval expired a pending request.
func expiredEvent(row db.ApprovalRequest, now time.Time) audit.Event {
	ev := audit.Event{
		Tenant:            row.Tenant,
		Type:              audit.ApprovalRequestExpired,
		OccurredAt:        now,
		Actor:             audit.Actor{Kind: audit.ActorSystem, ID: "expiry"},
		Requester:         row.RuntimeID,
		Integration:       row.Integration,
		ApprovalRequestID: &row.ID,
		Scope: &audit.Scope{
			Connection: row.ConnectionID,
			Account:    row.AccountID,
			Action:     row.ActionID,
			Permission: row.EffectivePermission,
		},
		Digest: &audit.Digest{Version: int(row.DigestVersion), Value: row.Digest},
	}
	if row.RepresentedUser != nil {
		ev.RepresentedUser = *row.RepresentedUser
	}
	if row.Resource != nil {
		ev.Scope.Resource = *row.Resource
	}
	return ev
}

// EffectivePermission is the declared level, or destructive when the
// Integration declared none. Floors arrive with Policy floors.
func EffectivePermission(declared *Permission) Permission {
	if declared == nil {
		return Destructive
	}
	return *declared
}

func insertParams(tenant, integration string, rt *policy.Runtime, inv Invocation, requirements int, now time.Time) db.InsertApprovalRequestParams {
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
		ID:                  uuid.Must(uuid.NewV7()),
		Tenant:              tenant,
		Integration:         integration,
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
		EffectivePermission: string(EffectivePermission(inv.Action.DeclaredPermission)),
		Resource:            inv.Resource,
		DigestVersion:       int32(inv.Digest.Version), //nolint:gosec // the contract allows only version 1
		Digest:              inv.Digest.Value,
		Preview:             previewJSON,
		RequirementCount:    int32(requirements), //nolint:gosec // bounded by the Policy document
		CreatedAt:           now,
		ExpiresAt:           now.Add(DefaultPendingLifetime),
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
	return Request{ID: row.ID, State: state, UnmetRequirements: unmet, ExpiresAt: row.ExpiresAt}
}
