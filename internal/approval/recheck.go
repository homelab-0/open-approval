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

// cancelOnOtherAccount cancels the Integration's pending requests on the
// attempt's connection that were asked for another provider account than
// the Invocation shows: nothing else tells the service the account changed.
func (s *Service) cancelOnOtherAccount(ctx context.Context, q *db.Queries, a *attempt) error {
	c := a.inv.Connection
	rows, err := q.CancelPendingOnOtherAccount(ctx, db.CancelPendingOnOtherAccountParams{
		Reason: causeAccount, Now: a.now, Integration: a.integ.ID, ConnectionID: c.ID,
		AccountVerified: c.Account.Verified, AccountID: c.Account.ID, ConnectionLabel: c.Label,
	})
	if err != nil {
		return err
	}
	for _, row := range rows {
		ev := requestEvent(row, audit.ApprovalRequestCancelled, a.now, rechecker, a.integ.Tenant)
		ev.Reason = causeAccount
		if err := audit.Append(ctx, q, ev); err != nil {
			return err
		}
	}
	return nil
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
	}
	switch tenant.Evaluate(policyInvocation(row)).Admission {
	case policy.NoMatchingRule:
		return reasonNoRule
	case policy.DeniedByRule:
		return reasonDenied
	case policy.NoEligibleReviewer:
		return reasonNoReviewer
	}
	return ""
}

// cancel cancels a locked pending request for the reason.
func cancel(ctx context.Context, q *db.Queries, row db.ApprovalRequest, reason string, now time.Time, event func(audit.EventType) audit.Event) error {
	if err := q.CancelRequest(ctx, db.CancelRequestParams{ID: row.ID, Reason: reason, DecidedAt: now}); err != nil {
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
		errs = append(errs, s.inTx(ctx, func(q *db.Queries) error { return s.recheck(ctx, q, tenant, p.ID) }))
	}
	return errors.Join(errs...)
}

func (s *Service) recheck(ctx context.Context, q *db.Queries, tenant *policy.Tenant, id uuid.UUID) error {
	row, err := q.LockTenantRequest(ctx, db.LockTenantRequestParams{ID: id, Tenant: tenant.Slug})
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
	decisions, err := q.ListDecisions(ctx, id)
	if err != nil {
		return err
	}
	r, ok := review(tenant, row, approvedBy(decisions), now)
	if !ok || r.Unmet() > 0 {
		return nil
	}
	last, ok := lastChoice(decisions, r.MetBy)
	if !ok {
		return cancel(ctx, q, row, reasonChoice, now, event)
	}
	chosen, err := choose(offersFor(tenant, row), last, Permission(row.EffectivePermission))
	if err != nil {
		return cancel(ctx, q, row, reasonChoice, now, event)
	}
	return approve(ctx, q, tenant, row, chosen, now, event)
}

// lastChoice is the Grant chosen by the last of the Reviewers who meet the
// requirements to approve. ok is false when that Decision predates recording
// the whole choice.
func lastChoice(decisions []db.Decision, metBy []string) (Choice, bool) {
	for _, d := range slices.Backward(decisions) {
		if d.Verdict != string(Approve) || !slices.Contains(metBy, d.Reviewer) {
			continue
		}
		if d.Shape == nil || d.OneTime == nil || d.Ceiling == nil || d.LifetimeSeconds == nil {
			return Choice{}, false
		}
		c := Choice{Lifetime: time.Duration(*d.LifetimeSeconds) * time.Second, Ceiling: Permission(*d.Ceiling)}
		switch Shape(*d.Shape) {
		case ShapeExact:
			c.Card = CardExact
		case ShapeNamed:
			c.Card = CardNamedReusable
			if *d.OneTime {
				c.Card = CardNamedOnce
			}
		case ShapeLease:
			c.Card = CardLease
		}
		return c, true
	}
	return Choice{}, false
}
