package oatest

import (
	"context"

	"github.com/homelab-0/open-approval/internal/testsupport/pgtest"
)

// ReviewCounts describes a fresh fixture's committed review history. Count
// issuance and consumption separately because a lease can authorize many calls.
type ReviewCounts struct {
	Requests, Decisions, Grants, Consumed, Authorizations int
}

// CheckReviews compares the expected effects with both sides of the audit
// contract in one snapshot. Use the test database owner to see every route,
// including an unexpected effect outside the caller's visibility. The provider
// must count calls separately, since Authorization cannot prove execution.
func (i *Instance) CheckReviews(want ReviewCounts) {
	i.t.Helper()
	conn := i.connect(pgtest.OwnerURL(i.t, i.DatabaseURL))
	defer conn.Close(context.Background()) //nolint:errcheck // test observation only
	var rows, events ReviewCounts
	err := conn.QueryRow(i.t.Context(), `
		SELECT (SELECT count(*) FROM approval_requests),
		       (SELECT count(*) FROM decisions),
		       (SELECT count(*) FROM grants),
		       (SELECT count(*) FROM grants WHERE consumed_at IS NOT NULL),
		       (SELECT count(*) FROM authorizations),
		       count(*) FILTER (WHERE event->>'type' = 'approval_request.created'),
		       count(*) FILTER (WHERE event->>'type' = 'decision.recorded'),
		       count(*) FILTER (WHERE event->>'type' = 'grant.issued'),
		       count(*) FILTER (WHERE event->>'type' = 'grant.consumed'),
		       count(*) FILTER (WHERE event->>'type' = 'authorization.allowed')
		FROM audit_events`).Scan(
		&rows.Requests, &rows.Decisions, &rows.Grants, &rows.Consumed, &rows.Authorizations,
		&events.Requests, &events.Decisions, &events.Grants, &events.Consumed, &events.Authorizations,
	)
	if err != nil {
		i.t.Fatal(err)
	}
	if rows != want || events != want {
		i.t.Fatalf("review history differs\nrows  %+v\naudit %+v\nwant  %+v", rows, events, want)
	}
}
