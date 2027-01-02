package approval

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// UnknownOutcome is an authorized write Invocation that may or may not have
// run, until someone settles it.
type UnknownOutcome struct {
	AuthorizationID uuid.UUID
	// RequestID is zero for a Policy-backed Authorization.
	RequestID       uuid.UUID
	Source          string
	Integration     string
	Title           string
	RuntimeID       string
	RepresentedUser string
	ActionID        string
	Permission      Permission
	ConnectionLabel string
	// Digest tells apart Invocations of the same action with other input.
	Digest       Digest
	AuthorizedAt time.Time
}

// Only older claims need to reconstruct identity from a linked request.
func toUnknownOutcome(a db.Authorization, r db.ApprovalRequest) UnknownOutcome {
	if a.OperationKeyHash != nil {
		r.RepresentedUser, r.ConnectionLabel = a.RepresentedUser, deref(a.ConnectionLabel)
		if r.ID == uuid.Nil {
			r.ActionTitle = a.ActionID
		}
	}
	return UnknownOutcome{
		Source: a.Source, Integration: a.Integration,
		AuthorizationID: a.ID, RequestID: r.ID, Title: r.ActionTitle,
		RuntimeID: a.RuntimeID, RepresentedUser: deref(r.RepresentedUser), ActionID: a.ActionID,
		Permission: Permission(a.Permission), ConnectionLabel: r.ConnectionLabel,
		Digest: Digest{Version: int(a.DigestVersion), Value: a.Digest}, AuthorizedAt: a.AuthorizedAt,
	}
}

// OutcomePage is one Invocation whose Outcome is or was unknown, as its own
// page shows it to someone who may settle it.
type OutcomePage struct {
	UnknownOutcome
	// Evidence from authorization time. Do not infer a current binding,
	// account, or rule when an older record lacks one.
	PolicyVersion                       *int64
	Rules                               []string
	ConnectionID, Account, Resource     string
	AccountVerified                     bool
	Origin, Gate, Gateway, GatewayRoute string
	ConsentID, DelegationID             *uuid.UUID
	Credential                          bool
	// Unsettled is whether it still awaits settling.
	Unsettled bool
	// Outcome is what happened, once known.
	Outcome Outcome
	// SettledBy and SettledAt say who settled it, and when.
	SettledBy *audit.Actor
	SettledAt *time.Time
	// CanSeeRequest is whether the viewer may see the request whose Grant
	// authorized it: they may settle an Invocation they couldn't approve.
	CanSeeRequest bool
}

// Outcome shows the Person one of the Tenant's claims whose Outcome is or
// was unknown. One they may not settle, or that was never unknown, is
// ErrNotFound.
func (s *Service) Outcome(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID) (OutcomePage, error) {
	return s.OutcomeIn(ctx, db.New(s.pool), tenant, handle, id)
}

// OutcomeIn is Outcome read through q, so that a caller in a transaction
// needs no second connection.
func (s *Service) OutcomeIn(ctx context.Context, q *db.Queries, tenant *policy.Tenant, handle string, id uuid.UUID) (OutcomePage, error) {
	a, err := q.GetTenantClaim(ctx, db.GetTenantClaimParams{ID: id, Tenant: tenant.Slug})
	if errors.Is(err, pgx.ErrNoRows) {
		return OutcomePage{}, ErrNotFound
	}
	if err != nil {
		return OutcomePage{}, err
	}
	if active, err := tenant.CurrentViewer(ctx, q, handle); err != nil {
		return OutcomePage{}, err
	} else if !active {
		return OutcomePage{}, ErrNotFound
	}
	g, err := historicalGrant(ctx, q, a)
	if err != nil {
		return OutcomePage{}, err
	}
	tenant, err = tenant.ResolveRoles(ctx, q)
	if err != nil {
		return OutcomePage{}, err
	}
	if !maySettle(tenant, a, deref(g.RepresentedUser), g.ConnectionID, handle) {
		return OutcomePage{}, ErrNotFound
	}
	var request db.ApprovalRequest
	if a.GrantID != nil {
		request, err = q.GetApprovalRequest(ctx, db.GetApprovalRequestParams{ID: g.ApprovalRequestID, Integration: a.Integration})
		if err != nil {
			return OutcomePage{}, err
		}
	}
	p := OutcomePage{
		UnknownOutcome: toUnknownOutcome(a, request),
		CanSeeRequest:  a.GrantID != nil && mayRevoke(tenant, request, handle),
		PolicyVersion:  a.PolicyVersion, Rules: a.MatchedRuleIds,
		ConnectionID: deref(a.ConnectionID), Account: deref(a.AccountID), Resource: deref(a.Resource),
		AccountVerified: a.AccountVerified != nil && *a.AccountVerified,
		Origin:          deref(a.Origin), Gate: deref(a.GateID), Gateway: deref(a.Gateway), GatewayRoute: deref(a.GatewayRoute),
		ConsentID: a.DirectConsentID, DelegationID: a.DelegationID, Credential: a.CredentialID != nil,
	}
	switch {
	case a.SettledAt != nil:
		p.Outcome, p.SettledAt = Outcome(*a.SettledOutcome), a.SettledAt
		p.SettledBy = &audit.Actor{Kind: audit.ActorKind(*a.SettledByKind), ID: *a.SettledBy}
	case unsettled(a), a.Outcome == nil && !s.clock.Now().Before(*a.OutcomeDueBy):
		p.Unsettled = true
	default:
		return OutcomePage{}, ErrNotFound // in flight, or reported without doubt
	}
	return p, nil
}

// unknownOutcomes are the Tenant's unsettled claims the Person may settle,
// only the request's when requestID is set.
func unknownOutcomes(ctx context.Context, q *db.Queries, tenant *policy.Tenant, handle string, requestID *uuid.UUID, now time.Time) ([]UnknownOutcome, error) {
	rows, err := q.ListTenantUnsettled(ctx, db.ListTenantUnsettledParams{Tenant: tenant.Slug, Now: now, RequestID: requestID})
	if err != nil {
		return nil, err
	}
	var out []UnknownOutcome
	if len(rows) == 0 {
		return nil, nil
	}
	if active, err := tenant.CurrentViewer(ctx, q, handle); err != nil || !active {
		return nil, err
	}
	tenant, err = tenant.ResolveRoles(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		a := row.Authorization
		if !maySettle(tenant, a, row.Person, row.Connection, handle) {
			continue
		}
		out = append(out, toUnknownOutcome(a, db.ApprovalRequest{ID: row.RequestID, RepresentedUser: &row.Person, ActionTitle: row.Title, ConnectionLabel: row.Label}))
	}
	return out, nil
}

// maySettle reports whether the Person may settle the claim's unknown
// Outcome: as the Represented User, a Reviewer eligible for the Invocation
// it authorized under the current Policy, or a Tenant admin. That
// Invocation may not be the one the Grant was approved for.
func maySettle(tenant *policy.Tenant, claim db.Authorization, person, connection, handle string) bool {
	if claim.OperationKeyHash != nil {
		person, connection = deref(claim.RepresentedUser), deref(claim.ConnectionID)
	}
	return tenant.CanSee(policy.Invocation{
		Source:      policy.DeclarationSource(deref(claim.PermissionSource)),
		Integration: claim.Integration, Runtime: claim.RuntimeID, RepresentedUser: person,
		Connection: connection, Action: claim.ActionID, Permission: Permission(claim.Permission),
	}, handle)
}

// Settle records, for the Person, what happened in an Invocation whose
// Outcome is unknown: Executed or NotExecuted. One not unknown, or already
// settled, is ErrOutcomeReported; a claim the Person may not settle is
// ErrNotFound. Settling never restores the Grant.
func (s *Service) Settle(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID, outcome Outcome) error {
	if outcome != Executed && outcome != NotExecuted {
		return errors.New("an Outcome is settled as executed or not executed")
	}
	return s.inTx(ctx, func(q *db.Queries) error {
		if current, err := tenant.CurrentRegistration(ctx, q); err != nil {
			return err
		} else if !current {
			return ErrNotFound
		}
		if _, active, err := tenant.CurrentPerson(ctx, q, handle); err != nil {
			return err
		} else if !active {
			return ErrNotFound
		}
		row, err := q.LockTenantClaim(ctx, db.LockTenantClaimParams{ID: id, Tenant: tenant.Slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		tenant, err = tenant.LockRoles(ctx, q)
		if err != nil {
			return err
		}
		g, err := historicalGrant(ctx, q, row)
		if err != nil {
			return err
		}
		if !maySettle(tenant, row, deref(g.RepresentedUser), g.ConnectionID, handle) {
			return ErrNotFound
		}
		now := s.clock.Now()
		claim, err := timeOutIfDue(ctx, q, row, now, tenant)
		if err != nil {
			return err
		}
		if !unsettled(claim) {
			return ErrOutcomeReported
		}
		return settle(ctx, q, claim, g, now, audit.Actor{Kind: audit.ActorPerson, ID: handle}, tenant, outcome)
	})
}
