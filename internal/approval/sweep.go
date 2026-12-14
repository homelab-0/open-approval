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

// expiry is the actor of what open-approval does when something expires.
var expiry = audit.Actor{Kind: audit.ActorSystem, ID: "expiry"}

// Sweep marks every pending request and active Grant past its expiry as
// expired, each in its own transaction with its audit event. Expiry counts
// as a denial; reads already treat both as expired before the sweep runs.
func (s *Service) Sweep(ctx context.Context, policies *policy.Set) error {
	now := s.clock.Now()
	q := db.New(s.pool)
	requests, err := q.DueRequests(ctx, now)
	if err != nil {
		return err
	}
	grants, err := q.DueGrants(ctx, now)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range requests {
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error { return expireRequest(ctx, q, policies, id, now) }))
	}
	for _, id := range grants {
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error { return expireGrant(ctx, q, policies, id, now) }))
	}
	return errors.Join(errs...)
}

func expireRequest(ctx context.Context, q *db.Queries, policies *policy.Set, id uuid.UUID, now time.Time) error {
	row, err := q.ExpireRequest(ctx, db.ExpireRequestParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // settled meanwhile
	}
	if err != nil {
		return err
	}
	tenant, _ := policies.Tenant(row.Tenant)
	return audit.Append(ctx, q, requestEvent(row, audit.ApprovalRequestExpired, now, expiry, tenant))
}

func expireGrant(ctx context.Context, q *db.Queries, policies *policy.Set, id uuid.UUID, now time.Time) error {
	g, err := q.ExpireGrant(ctx, db.ExpireGrantParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // consumed or revoked meanwhile
	}
	if err != nil {
		return err
	}
	tenant, _ := policies.Tenant(g.Tenant)
	return audit.Append(ctx, q, grantEvent(g, audit.GrantExpired, now, expiry, tenant))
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
