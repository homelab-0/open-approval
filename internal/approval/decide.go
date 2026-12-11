package approval

import (
	"context"
	"errors"
	"slices"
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
type Shape string

// ShapeExact authorizes one exact Invocation, once: an Exact-Action Grant.
const ShapeExact Shape = "exact"

// DefaultOneTimeLifetime is how long a one-time Grant lasts from its Decision.
const DefaultOneTimeLifetime = 15 * time.Minute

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
)

// NotPendingError refuses a Decision on a request that is no longer pending.
// It is ErrNotPending.
type NotPendingError struct{ State State }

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
// request is approved and the chosen Grant issued, its lifetime starting
// now; a denial denies it at once.
//
// A Decision on a request no longer pending (*NotPendingError), or by a
// Person no longer eligible (ErrNotEligible), is refused: the refusal is
// recorded as decision.refused. A Person's second Decision on the same
// request is ErrAlreadyDecided, and changes nothing.
func (s *Service) Decide(ctx context.Context, tenant *policy.Tenant, reviewer string, id uuid.UUID, verdict Verdict, shape Shape) error {
	var refusal error
	err := s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockTenantRequest(ctx, db.LockTenantRequestParams{ID: id, Tenant: tenant.Slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rep := deref(row.RepresentedUser)
		if !tenant.CanSee(row.ActionID, rep, reviewer) {
			return ErrNotFound
		}
		decisions, err := q.ListDecisions(ctx, id)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(decisions, func(d db.Decision) bool { return d.Reviewer == reviewer }) {
			return ErrAlreadyDecided // a repeated submission, not a refusal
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
			ev.Code, ev.Reason = code, reason
			return audit.Append(ctx, q, ev)
		}
		if state := toRequest(row, now).State; state != StatePending {
			return refuse(&NotPendingError{State: state}, "not_pending", "The request is no longer pending: it is "+string(state)+".")
		}
		if !tenant.Eligible(row.ActionID, rep, reviewer) {
			return refuse(ErrNotEligible, "not_eligible", "The Person is not an eligible Reviewer under the current Policy.")
		}
		approved := approvedBy(decisions)
		var shapeCol *string
		if verdict == Approve {
			sh := string(shape)
			shapeCol = &sh
			approved = append(approved, reviewer)
		}
		if _, err := q.InsertDecision(ctx, db.InsertDecisionParams{
			ID: uuid.Must(uuid.NewV7()), ApprovalRequestID: id, Tenant: tenant.Slug,
			Reviewer: reviewer, Verdict: string(verdict), Shape: shapeCol, Via: viaInbox, DecidedAt: now,
			PolicyVersion: policyVersion(tenant),
		}); err != nil {
			return err
		}
		recorded := event(audit.DecisionRecorded)
		recorded.Provenance = &audit.Provenance{Via: viaInbox}
		recorded.Data = map[string]string{"verdict": string(verdict)}
		if shapeCol != nil {
			recorded.Data["shape"] = *shapeCol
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
		case tenant.Unmet(row.ActionID, rep, approved) != 0:
			return nil
		}
		if err := q.SettleRequest(ctx, db.SettleRequestParams{ID: id, State: string(StateApproved), DecidedAt: &now}); err != nil {
			return err
		}
		if err := audit.Append(ctx, q, event(audit.ApprovalRequestApproved)); err != nil {
			return err
		}
		g, err := q.InsertGrant(ctx, exactGrant(row, now, policyVersion(tenant)))
		if err != nil {
			return err
		}
		issued := event(audit.GrantIssued)
		issued.GrantID = &g.ID
		issued.Data = map[string]string{"shape": g.Shape, "expires_at": g.ExpiresAt.UTC().Format(time.RFC3339)}
		return audit.Append(ctx, q, issued)
	})
	if err == nil {
		return refusal
	}
	return err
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

// exactGrant is the Exact-Action Grant for the request's one Invocation,
// issued now under the given Policy version.
func exactGrant(row db.ApprovalRequest, now time.Time, policyVersion *int64) db.InsertGrantParams {
	version := row.DigestVersion
	return db.InsertGrantParams{
		ID: uuid.Must(uuid.NewV7()), Tenant: row.Tenant, Integration: row.Integration,
		RuntimeID: row.RuntimeID, RepresentedUser: row.RepresentedUser, ApprovalRequestID: row.ID,
		Shape: string(ShapeExact), ConnectionID: row.ConnectionID, AccountID: row.AccountID,
		ActionPattern: row.ActionID, Resource: row.Resource, Ceiling: row.EffectivePermission,
		DigestVersion: &version, Digest: &row.Digest, OneTime: true,
		IssuedAt: now, ExpiresAt: now.Add(DefaultOneTimeLifetime), PolicyVersion: policyVersion,
	}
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
