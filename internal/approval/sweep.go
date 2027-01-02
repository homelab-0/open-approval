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

// expirer is the actor of what open-approval does when something expires.
var expirer = audit.Actor{Kind: audit.ActorSystem, ID: "expiry"}

// Sweep marks every pending request and active Grant past its expiry as
// expired, and makes unknown the Outcome of every claim whose window ended
// unreported, each in its own transaction with its audit event. Expiry
// counts as a denial; reads already treat all of them so before the sweep
// runs.
func (s *Service) Sweep(ctx context.Context, policies *policy.Set) error {
	now := s.clock.Now()
	if err := policies.ExpireDelegations(ctx, s.pool, now); err != nil {
		return err
	}
	// Observations use transport time, independently of the Policy clock.
	if _, err := s.pool.Exec(ctx, "DELETE FROM protected_attempts WHERE expires_at <= $1", time.Now().Add(-5*time.Minute)); err != nil {
		return err
	}
	q := db.New(s.pool)
	requests, err := q.DueRequests(ctx, now)
	if err != nil {
		return err
	}
	grants, err := q.DueGrants(ctx, now)
	if err != nil {
		return err
	}
	claims, err := q.DueClaims(ctx, now)
	if err != nil {
		return err
	}
	var errs []error
	due, err := q.ExpiredDispatches(ctx, now)
	if err != nil {
		return err
	}
	for _, d := range due {
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error {
			rows, err := q.CloseUnclaimed(ctx, db.CloseUnclaimedParams{ID: &d.ID, Now: now})
			if err != nil || len(rows) == 0 {
				return err
			}
			ev, err := unclaimedEvent(ctx, q, rows[0], now)
			if err != nil {
				return err
			}
			return audit.Append(ctx, q, ev)
		}))
	}
	for _, id := range requests {
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error { return expireRequest(ctx, q, policies, id, now) }))
	}
	for _, id := range grants {
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error { return expireGrant(ctx, q, policies, id, now) }))
	}
	for _, c := range claims {
		tenant, _ := policies.Tenant(c.Tenant)
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error {
			_, _, err := timeOut(ctx, q, c.ID, now, tenant)
			return err
		}))
	}
	errs = append(errs, s.sweepSessions(ctx, policies, now))
	return errors.Join(errs...)
}

func unclaimedEvent(ctx context.Context, q *db.Queries, a db.Authorization, now time.Time) (audit.Event, error) {
	g, err := historicalGrant(ctx, q, a)
	if err != nil {
		return audit.Event{}, err
	}
	ev := outcomeEvent(a, g, audit.DispatchExpired, now, expirer, nil, NotExecuted)
	if a.Permission == "read" {
		delete(ev.Data, "outcome")
	}
	return ev, nil
}

// expireRequest expires a pending request past its expiry, unless it was
// settled meanwhile.
func expireRequest(ctx context.Context, q *db.Queries, policies *policy.Set, id uuid.UUID, now time.Time) error {
	row, err := q.ExpireRequest(ctx, db.ExpireRequestParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // settled meanwhile
	}
	if err != nil {
		return err
	}
	tenant, _ := policies.Tenant(row.Tenant)
	return audit.Append(ctx, q, requestEvent(row, audit.ApprovalRequestExpired, now, expirer, tenant))
}

// expireGrant expires an active Grant past its expiry, unless it was
// consumed or revoked meanwhile.
func expireGrant(ctx context.Context, q *db.Queries, policies *policy.Set, id uuid.UUID, now time.Time) error {
	g, err := q.ExpireGrant(ctx, db.ExpireGrantParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // consumed or revoked meanwhile
	}
	if err != nil {
		return err
	}
	tenant, _ := policies.Tenant(g.Tenant)
	return audit.Append(ctx, q, grantEvent(g, audit.GrantExpired, now, expirer, tenant))
}
