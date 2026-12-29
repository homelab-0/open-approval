package approval

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Announcement is what a Channel's message about an Approval Request says:
// its metadata, never its preview, and who may act on it now.
type Announcement struct {
	Summary
	// Waiting names, in words, the Review Requirements still unmet while it
	// is pending.
	Waiting []string
	// Reviewers are the Persons eligible to review it under the current
	// Policy, while it is pending.
	Reviewers []string
	// ChannelDecisions is whether the current Policy lets it be decided in
	// a Channel.
	ChannelDecisions bool
	// Digest and PolicyVersion are what a Decision in a Channel is made
	// against: the Invocation asked for, under the Policy now in force.
	Digest        Digest
	PolicyVersion int64
}

// MayDecide reports whether the Person may decide the request now: it is
// pending, they are eligible, and they haven't decided it.
func (a Announcement) MayDecide(handle string) bool {
	return a.State == StatePending && a.Reviews(handle) && !decidedBy(a.Decisions, handle)
}

// Announcement returns what a Channel's messages about one of the Tenant's
// Approval Requests say, or ErrNotFound. It reads through q, so that a
// caller in a transaction needs no second connection.
func (s *Service) Announcement(ctx context.Context, q *db.Queries, tenant *policy.Tenant, id uuid.UUID) (Announcement, error) {
	row, err := q.GetTenantRequest(ctx, db.GetTenantRequestParams{ID: id, Tenant: tenant.Slug})
	if errors.Is(err, pgx.ErrNoRows) {
		return Announcement{}, ErrNotFound
	}
	if err != nil {
		return Announcement{}, err
	}
	decisions, err := q.ListDecisions(ctx, id)
	if err != nil {
		return Announcement{}, err
	}
	now := s.clock.Now()
	a := Announcement{
		Summary:       summarize(tenant, row, decisions, nil, now),
		Digest:        Digest{Version: int(row.DigestVersion), Value: row.Digest},
		PolicyVersion: tenant.Version().Number,
	}
	r, ok := review(tenant, row, approvedBy(decisions), now)
	if !ok {
		return a, nil
	}
	for i, by := range r.MetBy {
		if by == "" {
			a.Waiting = append(a.Waiting, r.Requirements[i].Words(a.RepresentedUser))
		}
	}
	inv := policyInvocation(row)
	a.ChannelDecisions = tenant.Evaluate(inv).Bound.ChannelDecisions
	for _, h := range tenant.People() {
		if tenant.Eligible(inv, h) {
			a.Reviewers = append(a.Reviewers, h)
		}
	}
	return a, nil
}

// Reviews reports whether the Person is an eligible Reviewer of the request
// now. It is false once the request is no longer pending.
func (a Announcement) Reviews(handle string) bool {
	return slices.Contains(a.Reviewers, handle)
}
