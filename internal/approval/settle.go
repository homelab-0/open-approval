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

// UnknownOutcome is an authorized write that may or may not have run, until
// someone settles it.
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
		if !answersFor(tenant, r, handle) {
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

// Settle records, for the Person, what happened in a call whose Outcome is
// unknown: Executed or NotExecuted. It returns the request whose Grant
// authorized the call, also with ErrOutcomeReported for one not unknown or
// already settled. A claim the Person doesn't answer for is ErrNotFound.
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
		if !answersFor(tenant, row.ApprovalRequest, handle) {
			return ErrNotFound
		}
		request = row.ApprovalRequest.ID
		claim, now := row.Authorization, s.clock.Now()
		if claim.Outcome == nil && !now.Before(*claim.OutcomeDueBy) {
			timedOut, ok, err := timeOut(ctx, q, id, now, tenant)
			if err != nil {
				return err
			}
			if ok {
				claim = timedOut
			}
		}
		if !unsettled(claim) {
			return ErrOutcomeReported
		}
		return settle(ctx, q, claim, row.Grant, now, audit.Actor{Kind: audit.ActorPerson, ID: handle}, tenant, outcome)
	})
	return request, err
}
