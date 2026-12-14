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
	// RequestID and Title are the request whose Grant authorized it.
	RequestID       uuid.UUID
	Title           string
	RuntimeID       string
	RepresentedUser string
	ActionID        string
	AuthorizedAt    time.Time
}

// unknownOutcomes are the Tenant's unsettled claims the Person may settle,
// only the request's when requestID is set.
func unknownOutcomes(ctx context.Context, q *db.Queries, tenant *policy.Tenant, handle string, requestID *uuid.UUID, now time.Time) ([]UnknownOutcome, error) {
	rows, err := q.ListTenantUnsettled(ctx, db.ListTenantUnsettledParams{Tenant: tenant.Slug, Now: now, RequestID: requestID})
	if err != nil {
		return nil, err
	}
	var out []UnknownOutcome
	for _, row := range rows {
		a, r := row.Authorization, row.ApprovalRequest
		if !maySettle(tenant, a, row.Grant, handle) {
			continue
		}
		out = append(out, UnknownOutcome{
			AuthorizationID: a.ID, RequestID: r.ID, Title: r.ActionTitle,
			RuntimeID: a.RuntimeID, RepresentedUser: deref(r.RepresentedUser), ActionID: a.ActionID,
			AuthorizedAt: a.AuthorizedAt,
		})
	}
	return out, nil
}

// maySettle reports whether the Person may settle the claim's unknown
// Outcome: as the Represented User, a Reviewer eligible for the Invocation
// it authorized under the current Policy, or a Tenant admin. That
// Invocation may not be the one the Grant was approved for.
func maySettle(tenant *policy.Tenant, claim db.Authorization, g db.Grant, handle string) bool {
	return tenant.CanSee(policy.Invocation{
		Integration: claim.Integration, Runtime: claim.RuntimeID, RepresentedUser: deref(g.RepresentedUser),
		Connection: g.ConnectionID, Action: claim.ActionID, Permission: Permission(claim.Permission),
	}, handle)
}

// Settle records, for the Person, what happened in an Invocation whose
// Outcome is unknown: Executed or NotExecuted. It returns the request whose
// Grant authorized it, also with ErrOutcomeReported for one not unknown or
// already settled. A claim the Person may not settle is ErrNotFound.
// Settling never restores the Grant.
func (s *Service) Settle(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID, outcome Outcome) (request uuid.UUID, err error) {
	if outcome != Executed && outcome != NotExecuted {
		return request, errors.New("an Outcome is settled as executed or not executed")
	}
	err = s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockTenantClaim(ctx, db.LockTenantClaimParams{ID: id, Tenant: tenant.Slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !maySettle(tenant, row.Authorization, row.Grant, handle) {
			return ErrNotFound
		}
		request = row.ApprovalRequest.ID
		now := s.clock.Now()
		claim, err := timeOutIfDue(ctx, q, row.Authorization, now, tenant)
		if err != nil {
			return err
		}
		if !unsettled(claim) {
			return ErrOutcomeReported
		}
		return settle(ctx, q, claim, row.Grant, now, audit.Actor{Kind: audit.ActorPerson, ID: handle}, tenant, outcome)
	})
	return request, err
}
