package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// EventTypes is every event type, for choosing among them.
var EventTypes = []EventType{
	RuntimeActivated,
	ApprovalRequestCreated, ApprovalRequestRefused, ApprovalRequestExpired, ApprovalRequestApproved,
	OriginatingSessionEnded, ApprovalRequestDenied, ApprovalRequestCancelled, AuthorizationDenied, AuthorizationAllowed,
	DispatchClaimed, DispatchCancelled, DispatchExpired, DecisionRecorded, DecisionRefused, GrantIssued, GrantConsumed, GrantExpired, GrantRevoked,
	AssignmentAuthorized, AssignmentReviewed, DelegationAccepted, DelegationDeclined,
	DelegationNarrowed, DelegationRevoked, DelegationExpired,
	DirectConsentAccepted, DirectConsentWithdrawn,
	IdentityAdopted, IdentitySuspended, IdentityRecovered, RuntimeKillSwitch, RuntimeChanged, OutcomeReported, OutcomeTimedOut, OutcomeSettled, SessionLogin,
	SessionLoginRefused, SessionLogout, PolicyLoaded, PolicyRejected, RetentionPruned,
	LinkedAccountLinked, LinkedAccountUnlinked, LinkedAccountRefused,
}

// Filter narrows a Tenant's events. A zero field narrows nothing.
type Filter struct {
	// Since and Until bound when the events occurred; Until is exclusive.
	Since, Until time.Time
	Type         EventType
	// Runtime is the Requester's id.
	Runtime string
	// Person is a handle: the events naming them as the Represented User,
	// the Reviewer or the actor.
	Person string
	// Before is a position in the chain; only older events match.
	Before int64
}

// Entry is one stored event.
type Entry struct {
	Seq int64
	Event
}

// Activity returns up to max of the Tenant's events matching f, newest
// first.
func Activity(ctx context.Context, q *db.Queries, tenant string, f Filter, max int32) ([]Entry, error) {
	rows, err := q.ActivityEvents(ctx, db.ActivityEventsParams{
		Tenant: tenant, BeforeSeq: nonZero(f.Before), Since: nonZeroTime(f.Since), Until: nonZeroTime(f.Until),
		Type: nonZero(string(f.Type)), Runtime: nonZero(f.Runtime), Person: nonZero(f.Person), Max: max,
	})
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(rows))
	for i, row := range rows {
		entries[i].Seq = row.Seq
		if err := json.Unmarshal(row.Event, &entries[i].Event); err != nil {
			return nil, fmt.Errorf("audit: event %d: %w", row.Seq, err)
		}
	}
	return entries, nil
}

func nonZero[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

func nonZeroTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
