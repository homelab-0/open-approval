package approval

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// rechecker is the actor of what open-approval does when a request becomes
// invalid.
var rechecker = audit.Actor{Kind: audit.ActorSystem, ID: "recheck"}

// settleStale settles the pending requests an attempt finds stale: those
// of its Runtime past their expiry, and those on its connection that were
// asked for another provider account than the Invocation shows, since
// nothing else tells the service the account changed. Every request it
// changes is locked before any audit event: their events are held back
// (see attempt.append).
func (s *Service) settleStale(ctx context.Context, q *db.Queries, a *attempt) error {
	expired, err := q.ExpireDuePending(ctx, db.ExpireDuePendingParams{Integration: a.integ.ID, RuntimeID: a.rt.ID, Now: a.now})
	if err != nil {
		return err
	}
	moved, err := s.cancelOnOtherAccount(ctx, q, a)
	if err != nil {
		return err
	}
	for _, row := range expired {
		a.deferred = append(a.deferred, requestEvent(row, audit.ApprovalRequestExpired, a.now, expirer, a.integ.Tenant))
	}
	for _, row := range moved {
		ev := requestEvent(row, audit.ApprovalRequestCancelled, a.now, rechecker, a.integ.Tenant)
		ev.Reason = causeAccount
		a.deferred = append(a.deferred, ev)
	}
	return nil
}

// cancelOnOtherAccount cancels, without recording it, the Integration's
// pending requests on the attempt's connection that were asked for another
// provider account than the Invocation shows, and returns them.
func (s *Service) cancelOnOtherAccount(ctx context.Context, q *db.Queries, a *attempt) ([]db.ApprovalRequest, error) {
	rows, err := q.PendingOnConnection(ctx, db.PendingOnConnectionParams{
		Integration: a.integ.ID, ConnectionID: a.inv.Connection.ID, Now: a.now,
	})
	if err != nil {
		return nil, err
	}
	var other []uuid.UUID
	for _, row := range rows {
		if accountOf(row.AccountVerified, row.AccountID, row.ConnectionLabel) != a.inv.Connection.account() {
			other = append(other, row.ID)
		}
	}
	if len(other) == 0 {
		return nil, nil
	}
	// Only these are locked, so Authorizations on the connection don't queue.
	if rows, err = q.LockPendingRequests(ctx, other); err != nil {
		return nil, err
	}
	for _, row := range rows {
		if _, err := q.CancelRequest(ctx, db.CancelRequestParams{ID: row.ID, Reason: causeAccount, DecidedAt: a.now}); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// Why a pending request became invalid. A request is never revived: asking
// again opens a new one.
const (
	reasonUnregistered = "The Runtime is no longer registered to the Integration."
	reasonDisabled     = "The Runtime is disabled."
	reasonNoRule       = "No Policy rule allows this action any more."
	reasonDenied       = "A Policy rule now denies this action."
	reasonNoReviewer   = "No eligible Reviewers can meet every Review Requirement any more."
	reasonChoice       = "The Policy no longer allows the Grant the last Reviewer to approve chose."
)

// invalidity says why a pending request is no longer valid under the
// Tenant's Policy, or is "" while it is. Whether the connection still reaches
// the same provider account is checked as Invocations arrive instead
// (cancelOnOtherAccount).
func invalidity(tenant *policy.Tenant, row db.ApprovalRequest) string {
	rt, ok := tenant.Runtime(row.Integration, row.RuntimeID)
	switch {
	case !ok:
		return reasonUnregistered
	case !rt.Enabled:
		return reasonDisabled
	case rt.Person != deref(row.RepresentedUser):
		return causeRemapped
	}
	var declared *Permission
	if row.DeclaredPermission != nil {
		d := Permission(*row.DeclaredPermission)
		declared = &d
	}
	if perm := tenant.EffectivePermission(row.Integration, row.ActionID, declared); perm.Rank() > Permission(row.EffectivePermission).Rank() {
		return "The action's effective Permission rose to " + string(perm) + "."
	} else if row.PermissionSource != nil && string(perm) != row.EffectivePermission {
		return "The effective Permission changed. Submit a fresh operation."
	}
	switch tenant.Evaluate(policyInvocation(row)).Admission {
	case policy.Direct:
		return "Policy no longer requires review. Submit a fresh operation."
	case policy.Allowed:
		return ""
	case policy.DeniedByRule:
		return reasonDenied
	case policy.NoEligibleReviewer:
		return reasonNoReviewer
	default:
		return reasonNoRule
	}
}

// cancel cancels a pending request for the reason, unless it was settled
// meanwhile.
func cancel(ctx context.Context, q *db.Queries, row db.ApprovalRequest, reason string, now time.Time, event func(audit.EventType) audit.Event) error {
	n, err := q.CancelRequest(ctx, db.CancelRequestParams{ID: row.ID, Reason: reason, DecidedAt: now})
	if err != nil || n == 0 {
		return err
	}
	ev := event(audit.ApprovalRequestCancelled)
	ev.Reason = reason
	return audit.Append(ctx, q, ev)
}

// Recheck re-checks each of the Tenant's pending requests once its Policy is
// put in force. One the Policy makes invalid is cancelled with the reason.
// One whose approvals, counted under the Policy, now meet every Review
// Requirement is approved, and issues the Grant the last of those Reviewers
// to approve chose, its lifetime starting now; if the Policy no longer allows
// that Grant, the request is cancelled instead.
func (s *Service) Recheck(ctx context.Context, tenant *policy.Tenant) error {
	pending, err := db.New(s.pool).ListTenantPending(ctx, db.ListTenantPendingParams{Tenant: tenant.Slug, Now: s.clock.Now()})
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range pending {
		err := s.inTx(ctx, func(q *db.Queries) error { return s.recheck(ctx, q, tenant, p.ID) })
		errs = append(errs, s.finishSessionCheck(ctx, err, nil))
	}
	return errors.Join(errs...)
}

// recheck re-checks one pending request in q's transaction, as Recheck
// describes.
func (s *Service) recheck(ctx context.Context, q *db.Queries, tenant *policy.Tenant, id uuid.UUID) error {
	current, err := tenant.CurrentRegistration(ctx, q)
	if err != nil {
		return err
	}
	if !current {
		return errors.New("stale Runtime registration")
	}
	row, err := lockForDecision(ctx, q, tenant.Slug, id)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	if toRequest(row, now).State != StatePending {
		return nil
	}
	event := func(typ audit.EventType) audit.Event { return requestEvent(row, typ, now, rechecker, tenant) }
	if reason := invalidity(tenant, row); reason != "" {
		return cancel(ctx, q, row, reason, now, event)
	}
	if active, err := tenant.RuntimeAvailable(ctx, q, row.Integration, row.RuntimeID); err != nil || !active {
		return err
	}
	if valid, err := s.currentConsent(ctx, q, tenant, row, now); err != nil || !valid {
		return err
	}
	decisions, err := q.ListDecisions(ctx, id)
	if err != nil {
		return err
	}
	tenant, err = tenant.LockRoles(ctx, q)
	if err != nil {
		return err
	}
	r, ok := review(tenant, row, approvedBy(decisions), now)
	if !ok || r.Unmet() > 0 {
		return nil
	}
	last, reviewer, ok := lastChoice(decisions, r.MetBy)
	if !ok {
		return cancel(ctx, q, row, reasonChoice, now, event)
	}
	chosen, err := choose(offersFor(tenant, row), last, Permission(row.EffectivePermission))
	if err != nil {
		return cancel(ctx, q, row, reasonChoice, now, event)
	}
	// The Grant is the Reviewer's choice, issued on their behalf.
	return approve(ctx, q, tenant, row, chosen, now, func(typ audit.EventType) audit.Event {
		ev := event(typ)
		ev.Reviewer = reviewer
		return ev
	})
}

// lastChoice is the Grant chosen by the last of the Reviewers who meet the
// requirements to approve, and who they are. ok is false when that Decision
// predates recording the whole choice.
func lastChoice(decisions []db.Decision, metBy []string) (c Choice, reviewer string, ok bool) {
	for _, d := range slices.Backward(decisions) {
		if d.Verdict != string(Approve) || !slices.Contains(metBy, d.Reviewer) {
			continue
		}
		if d.Shape == nil || d.OneTime == nil || d.Ceiling == nil || d.LifetimeSeconds == nil {
			return Choice{}, "", false
		}
		card := cardOf(Shape(*d.Shape), !*d.OneTime)
		if card == "" {
			return Choice{}, "", false
		}
		c := Choice{Card: card, Lifetime: time.Duration(*d.LifetimeSeconds) * time.Second, Ceiling: Permission(*d.Ceiling)}
		return c, d.Reviewer, true
	}
	return Choice{}, "", false
}
