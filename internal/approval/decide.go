package approval

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Verdict is what a Reviewer decided.
type Verdict string

// Verdicts.
const (
	Approve Verdict = "approve"
	Deny    Verdict = "deny"
)

// Shape is a Grant shape: the preset an approving Decision chose.
type Shape = policy.Shape

// Grant shapes.
const (
	ShapeExact = policy.ShapeExact
	ShapeNamed = policy.ShapeNamed
	ShapeLease = policy.ShapeLease
)

// Decide errors. A request the Person may not see is ErrNotFound.
var (
	// ErrNotEligible means the Person may see the request but not decide it
	// under the current Policy. The refusal is recorded; the request stays
	// pending.
	ErrNotEligible = errors.New("not an eligible Reviewer")
	// ErrNotPending means the request was already settled, or has expired.
	// The refusal is recorded, as a *NotPendingError saying which.
	ErrNotPending = errors.New("no longer pending")
	// ErrAlreadyDecided means this Reviewer has already decided the request.
	ErrAlreadyDecided = errors.New("already decided")
	// ErrChanged means a Channel's button was shown under another Policy
	// version, or for another Invocation, than the request has now. The
	// refusal is recorded.
	ErrChanged = errors.New("changed since the button was shown")
	// ErrNotLinked means a Channel's button was pressed from an account
	// other than the Linked Account it was sent to, or from one since
	// unlinked. The refusal is recorded.
	ErrNotLinked = errors.New("not the linked account the button was sent to")
)

// NotPendingError refuses a Decision on a request that is no longer pending.
// It is ErrNotPending.
type NotPendingError struct {
	State State
	// Reason says why it was cancelled, if it was.
	Reason string
}

func (e *NotPendingError) Error() string        { return "no longer pending: " + string(e.State) }
func (e *NotPendingError) Is(target error) bool { return target == ErrNotPending }

// Decision is one Reviewer's recorded verdict.
type Decision struct {
	Reviewer  string
	Verdict   Verdict
	Shape     Shape
	Via       string
	DecidedAt time.Time
	// PolicyVersion is the version in force when it was recorded.
	PolicyVersion *int64
}

// GrantState is where a Grant stands.
type GrantState string

// Grant states.
const (
	GrantActive   GrantState = "active"
	GrantConsumed GrantState = "consumed"
	GrantExpired  GrantState = "expired"
	GrantRevoked  GrantState = "revoked"
)

// Grant is a Grant as the Person who can see its request sees it.
type Grant struct {
	ID        uuid.UUID
	Shape     Shape
	State     GrantState
	ExpiresAt time.Time
	// PolicyVersion is the version in force when it was issued.
	PolicyVersion *int64
}

// viaInbox is the provenance of a Decision made in the inbox.
const viaInbox = "inbox"

// Decide records the Person's Decision on one of the Tenant's Approval
// Requests, re-checking their eligibility under the current Policy. Once
// every Review Requirement is met by an eligible Reviewer's approval, the
// request is approved and the Grant the last Reviewer to approve chose is
// issued, its lifetime starting now; a denial denies it at once. A denial's
// choice is ignored.
//
// A Decision by a Person who may no longer see the request (ErrNotFound), on
// a request no longer pending (*NotPendingError), by a Person no longer
// eligible (ErrNotEligible), or approving a Grant wider than the Policy
// allows or that wouldn't cover the Invocation (ErrNotAllowed), is refused:
// the refusal is recorded as decision.refused. A Person's second Decision on
// the same request is ErrAlreadyDecided, and changes nothing.
func (s *Service) Decide(ctx context.Context, tenant *policy.Tenant, reviewer string, id uuid.UUID, verdict Verdict, choice Choice) error {
	return s.decide(ctx, tenant, reviewer, id, verdict, choice, origin{provenance: audit.Provenance{Via: viaInbox}})
}

// ChannelDecision is a Decision from a button pressed in a Channel.
type ChannelDecision struct {
	Reviewer  string
	RequestID uuid.UUID
	Verdict   Verdict
	// Digest and PolicyVersion are what the button was shown under.
	Digest        Digest
	PolicyVersion int64
	// LinkedAccountID is the account the button was sent to, which pressed
	// it.
	LinkedAccountID uuid.UUID
	// Provenance says where the press came from; its Via is the Channel.
	Provenance audit.Provenance
}

// DecideInChannel records a Decision from a Channel as Decide does, after
// checking that the press came from the Reviewer's Linked Account the
// button was sent to, still linked (ErrNotLinked otherwise), that what the
// button was shown under still holds (ErrChanged), and that every matching
// rule still allows channel_decisions (ErrNotAllowed). An approval issues
// "Just this call" with the Policy's lifetime.
//
// Like Decide, it judges the press under tenant, the Policy in force when
// the press is handled: a Policy that loads while the Decision waits for
// its locks applies to the presses after it.
func (s *Service) DecideInChannel(ctx context.Context, tenant *policy.Tenant, d ChannelDecision) error {
	d.Provenance.LinkedAccountID = d.LinkedAccountID.String()
	return s.decide(ctx, tenant, d.Reviewer, d.RequestID, d.Verdict, Choice{Card: CardExact}, origin{provenance: d.Provenance, channel: &d})
}

// origin is where a Decision came from.
type origin struct {
	provenance audit.Provenance
	// channel is the press, for a Decision from a Channel.
	channel *ChannelDecision
}

// linkedAccount is the account a Decision came from, if any.
func (o origin) linkedAccount() *uuid.UUID {
	if o.channel == nil {
		return nil
	}
	return &o.channel.LinkedAccountID
}

// Serialize a new denial with dispatch before taking the request row lock.
func lockForDecision(ctx context.Context, q *db.Queries, tenant string, id uuid.UUID) (db.ApprovalRequest, error) {
	row, err := q.GetTenantRequest(ctx, db.GetTenantRequestParams{ID: id, Tenant: tenant})
	if err != nil {
		return row, err
	}
	// Requests can predate their Runtime's enrollment and have no recorded
	// declaration source. Serialize their Decisions with new dispatches too.
	enrolled, err := q.RequiresOperations(ctx, db.RequiresOperationsParams{Integration: row.Integration, RuntimeID: row.RuntimeID})
	if err != nil {
		return row, err
	}
	if enrolled {
		if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: row.Integration, RuntimeID: row.RuntimeID}); err != nil {
			return row, err
		}
	}
	return q.LockTenantRequest(ctx, db.LockTenantRequestParams{ID: id, Tenant: tenant})
}

func (s *Service) decide(ctx context.Context, tenant *policy.Tenant, reviewer string, id uuid.UUID, verdict Verdict, choice Choice, from origin) error {
	var refusal error
	err := s.inTx(ctx, func(q *db.Queries) error {
		current, err := tenant.CurrentRegistration(ctx, q)
		if err != nil {
			return err
		}
		if !current {
			return errors.New("stale Runtime registration")
		}
		if _, active, err := tenant.CurrentPerson(ctx, q, reviewer); err != nil {
			return err
		} else if !active {
			return ErrNotEligible
		}
		// A Channel's Linked Account first, before the request, as
		// unlinking takes it before the Runtimes it revokes Grants under.
		linked := true
		if c := from.channel; c != nil {
			la, err := q.ShareLinkedAccount(ctx, db.ShareLinkedAccountParams{ID: c.LinkedAccountID, Tenant: tenant.Slug})
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				linked = false
			case err != nil:
				return err
			default:
				linked = la.RevokedAt == nil && la.Person == reviewer &&
					la.Channel == c.Provenance.Via && la.PlatformUserID == c.Provenance.PlatformUserID
			}
		}
		row, err := lockForDecision(ctx, q, tenant.Slug, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if active, err := tenant.RuntimeAvailable(ctx, q, row.Integration, row.RuntimeID); err != nil {
			return err
		} else if !active && row.State == "pending" {
			return ErrNotEligible
		}
		decisions, err := q.ListDecisions(ctx, id)
		if err != nil {
			return err
		}
		tenant, err = tenant.LockRoles(ctx, q)
		if err != nil {
			return err
		}
		now := s.clock.Now()
		person := audit.Actor{Kind: audit.ActorPerson, ID: reviewer}
		event := func(typ audit.EventType) audit.Event {
			ev := requestEvent(row, typ, now, person, tenant)
			ev.Reviewer = reviewer
			return ev
		}
		// A refusal is recorded and committed; Decide then returns it.
		refuse := func(err error, code, reason string) error {
			refusal = err
			ev := event(audit.DecisionRefused)
			ev.Code, ev.Reason, ev.Provenance = code, reason, &from.provenance
			if errors.Is(err, ErrNotLinked) {
				// Whoever pressed it, it wasn't the Person through their account.
				ev.Actor = audit.Actor{Kind: audit.ActorLinkedAccount, ID: from.provenance.LinkedAccountID}
			}
			return audit.Append(ctx, q, ev)
		}
		if !linked {
			return refuse(ErrNotLinked, "not_linked", "The button was pressed from an account other than the Linked Account it was sent to, or from one since unlinked.")
		}
		if !tenant.CanSee(policyInvocation(row), reviewer) {
			// Someone who may not see the request learns nothing of it, but
			// a Reviewer who has just lost eligibility is on the record.
			return refuse(ErrNotFound, "not_eligible", "The Person may not see the request under the current Policy.")
		}
		if slices.ContainsFunc(decisions, func(d db.Decision) bool { return d.Reviewer == reviewer }) {
			return ErrAlreadyDecided // a repeated submission, not a refusal
		}
		if state := toRequest(row, now).State; state != StatePending {
			return refuse(&NotPendingError{State: state, Reason: deref(row.CancelReason)}, "not_pending", "The request is no longer pending: it is "+string(state)+".")
		}
		if valid, err := s.currentConsent(ctx, q, tenant, row, now); err != nil {
			return err
		} else if !valid {
			return refuse(ErrNotEligible, "delegation_ended", "The Delegation or Originating Session could not be verified.")
		}
		if !tenant.Eligible(policyInvocation(row), reviewer) {
			return refuse(ErrNotEligible, "not_eligible", "The Person is not an eligible Reviewer under the current Policy.")
		}
		// A Policy load cancels a request it makes invalid; one loaded while
		// this Decision was on its way may not have yet.
		if reason := invalidity(tenant, row); reason != "" {
			system := func(typ audit.EventType) audit.Event { return requestEvent(row, typ, now, rechecker, tenant) }
			if err := cancel(ctx, q, row, reason, now, system); err != nil {
				return err
			}
			return refuse(&NotPendingError{State: StateCancelled, Reason: reason}, "not_pending", "The request is no longer valid: "+reason)
		}
		if c := from.channel; c != nil {
			if c.PolicyVersion != *policyVersion(tenant) || c.Digest != (Digest{Version: int(row.DigestVersion), Value: row.Digest}) {
				return refuse(ErrChanged, "changed", "The button was shown under another Policy version or Invocation.")
			}
			if !tenant.Evaluate(policyInvocation(row)).Bound.ChannelDecisions {
				return refuse(ErrNotAllowed, "not_allowed", "The Policy doesn't allow deciding the request in a Channel.")
			}
		}
		approved := approvedBy(decisions)
		insert := db.InsertDecisionParams{
			ID: uuid.Must(uuid.NewV7()), ApprovalRequestID: id, Tenant: tenant.Slug,
			Reviewer: reviewer, Verdict: string(verdict), Via: from.provenance.Via, LinkedAccountID: from.linkedAccount(),
			DecidedAt: now, PolicyVersion: policyVersion(tenant),
		}
		var chosen chosenGrant
		if verdict == Approve {
			if chosen, err = choose(offersFor(tenant, row), choice, Permission(row.EffectivePermission)); err != nil {
				return refuse(err, "not_allowed", "The chosen Grant is wider than the Policy allows, or doesn't cover the Invocation.")
			}
			sh, oneTime, ceiling, seconds := string(chosen.Shape), !chosen.Reusable, string(chosen.Ceiling), int64(chosen.Lifetime/time.Second)
			insert.Shape, insert.OneTime, insert.Ceiling, insert.LifetimeSeconds = &sh, &oneTime, &ceiling, &seconds
			approved = append(approved, reviewer)
		}
		if _, err := q.InsertDecision(ctx, insert); err != nil {
			return err
		}
		recorded := event(audit.DecisionRecorded)
		recorded.Provenance = &from.provenance
		recorded.Data = map[string]string{"verdict": string(verdict)}
		if verdict == Approve {
			maps.Copy(recorded.Data, chosen.data())
		}
		if err := audit.Append(ctx, q, recorded); err != nil {
			return err
		}
		switch {
		case verdict == Deny:
			if err := q.SettleRequest(ctx, db.SettleRequestParams{ID: id, State: string(StateDenied), DecidedAt: &now}); err != nil {
				return err
			}
			return audit.Append(ctx, q, event(audit.ApprovalRequestDenied))
		case !met(tenant, row, approved):
			return nil
		}
		return approve(ctx, q, tenant, row, chosen, now, event)
	})
	if err == nil {
		return refusal
	}
	return s.finishSessionCheck(ctx, err, ErrNotEligible)
}

// approve approves a locked pending request and issues the chosen Grant, its
// lifetime starting now.
func approve(ctx context.Context, q *db.Queries, tenant *policy.Tenant, row db.ApprovalRequest, chosen chosenGrant, now time.Time, event func(audit.EventType) audit.Event) error {
	if err := q.SettleRequest(ctx, db.SettleRequestParams{ID: row.ID, State: string(StateApproved), DecidedAt: &now}); err != nil {
		return err
	}
	if err := audit.Append(ctx, q, event(audit.ApprovalRequestApproved)); err != nil {
		return err
	}
	params := grantFor(row, chosen, now, policyVersion(tenant))
	params.RuntimeRevision = tenant.RuntimeRevision
	g, err := q.InsertGrant(ctx, params)
	if err != nil {
		return err
	}
	issued := event(audit.GrantIssued)
	issued.GrantID = &g.ID
	issued.Data = map[string]string{
		"shape": g.Shape, "action": g.ActionPattern, "ceiling": g.Ceiling,
		"one_time": strconv.FormatBool(g.OneTime), "expires_at": g.ExpiresAt.UTC().Format(time.RFC3339),
	}
	return audit.Append(ctx, q, issued)
}

// met reports whether the approvals meet every Review Requirement of the
// request under the current Policy.
func met(tenant *policy.Tenant, row db.ApprovalRequest, approved []string) bool {
	r, ok := tenant.Review(policyInvocation(row), approved)
	return ok && r.Unmet() == 0
}

// approvedBy lists the Reviewers whose Decisions approve.
func approvedBy(decisions []db.Decision) []string {
	approved := []string{}
	for _, d := range decisions {
		if d.Verdict == string(Approve) {
			approved = append(approved, d.Reviewer)
		}
	}
	return approved
}

// toGrant presents a stored Grant. An active Grant past its expiry is
// reported as expired.
func toGrant(g db.Grant, now time.Time) *Grant {
	state := GrantState(g.State)
	if state == GrantActive && !now.Before(g.ExpiresAt) {
		state = GrantExpired
	}
	return &Grant{ID: g.ID, Shape: Shape(g.Shape), State: state, ExpiresAt: g.ExpiresAt, PolicyVersion: g.PolicyVersion}
}

// requestGrant is the Grant the request issued, if any.
func requestGrant(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time) (*Grant, error) {
	g, err := q.GetRequestGrant(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return toGrant(g, now), nil
}
