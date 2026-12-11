package approval

import (
	"context"
	"encoding/json"
	"errors"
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

// ShapeExact authorizes one exact call, once: an Exact-Action Grant.
const ShapeExact Shape = "exact"

// DefaultOneTimeLifetime is how long a one-time Grant lasts from its Decision.
const DefaultOneTimeLifetime = 15 * time.Minute

// Decide errors. A request the Person may not see is ErrNotFound.
var (
	// ErrNotEligible means the Person may see the request but not decide it
	// under the current Policy. The refusal is recorded; the request stays
	// pending.
	ErrNotEligible = errors.New("not an eligible Reviewer")
	// ErrNotPending means the request was already settled, or has expired:
	// nothing was decided.
	ErrNotPending = errors.New("no longer pending")
	// ErrAlreadyDecided means this Reviewer has already decided the request.
	ErrAlreadyDecided = errors.New("already decided")
)

// Decision is one Reviewer's recorded verdict.
type Decision struct {
	Reviewer  string
	Verdict   Verdict
	Shape     Shape
	Via       string
	DecidedAt time.Time
}

// Grant is a Grant as the Person who can see its request sees it.
type Grant struct {
	ID        uuid.UUID
	Shape     Shape
	State     string
	ExpiresAt time.Time
}

// Detail is everything the request page shows about an Approval Request.
type Detail struct {
	Summary
	Digest             Digest
	AccountID          string
	AccountVerified    bool
	ActionDescription  string
	DeclaredPermission string
	Resource           string
	Preview            []PreviewEntry
	CreatedAt          time.Time
	Grant              *Grant
	// CanDecide is whether the viewer may decide it now.
	CanDecide bool
}

// Detail returns one of the Tenant's Approval Requests for the Person, or
// ErrNotFound if they may not see it.
func (s *Service) Detail(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID) (Detail, error) {
	q := db.New(s.pool)
	row, err := q.GetTenantRequest(ctx, db.GetTenantRequestParams{ID: id, Tenant: tenant.Slug})
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, err
	}
	rep := deref(row.RepresentedUser)
	if !tenant.CanSee(row.ActionID, rep, handle) {
		return Detail{}, ErrNotFound
	}
	decisions, err := q.ListDecisions(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	now := s.clock.Now()
	d := Detail{
		Summary:            summarize(tenant, row, decisions, now),
		Digest:             Digest{Version: int(row.DigestVersion), Value: row.Digest},
		AccountID:          row.AccountID,
		AccountVerified:    row.AccountVerified,
		ActionDescription:  deref(row.ActionDescription),
		DeclaredPermission: deref(row.DeclaredPermission),
		Resource:           deref(row.Resource),
		CreatedAt:          row.CreatedAt,
	}
	_ = json.Unmarshal(row.Preview, &d.Preview)
	d.CanDecide = d.State == StatePending && !decidedBy(d.Decisions, handle) && tenant.Eligible(row.ActionID, rep, handle)
	g, err := q.GetRequestGrant(ctx, id)
	switch {
	case err == nil:
		d.Grant = toGrant(g, now)
	case !errors.Is(err, pgx.ErrNoRows):
		return Detail{}, err
	}
	return d, nil
}

// Decide records the Person's Decision on one of the Tenant's Approval
// Requests, re-checking their eligibility under the current Policy. Once
// every Review Requirement is met by an eligible Reviewer's approval, the
// request is approved and the chosen Grant issued, its lifetime starting
// now; a denial denies it at once.
func (s *Service) Decide(ctx context.Context, tenant *policy.Tenant, reviewer string, id uuid.UUID, verdict Verdict, shape Shape) error {
	refused := false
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
		now := s.clock.Now()
		if toRequest(row, now).State != StatePending {
			return ErrNotPending
		}
		person := audit.Actor{Kind: audit.ActorPerson, ID: reviewer}
		event := func(typ audit.EventType) audit.Event {
			ev := requestEvent(row, typ, now, person)
			ev.Reviewer = reviewer
			return ev
		}
		if !tenant.Eligible(row.ActionID, rep, reviewer) {
			refused = true
			ev := event(audit.DecisionRefused)
			ev.Code, ev.Reason = "not_eligible", "The Person is not an eligible Reviewer under the current Policy."
			return audit.Append(ctx, q, ev)
		}
		decisions, err := q.ListDecisions(ctx, id)
		if err != nil {
			return err
		}
		approvers := []string{}
		for _, d := range decisions {
			if d.Reviewer == reviewer {
				return ErrAlreadyDecided
			}
			if d.Verdict == string(Approve) {
				approvers = append(approvers, d.Reviewer)
			}
		}
		var shapeCol *string
		if verdict == Approve {
			sh := string(shape)
			shapeCol = &sh
			approvers = append(approvers, reviewer)
		}
		if _, err := q.InsertDecision(ctx, db.InsertDecisionParams{
			ID: uuid.Must(uuid.NewV7()), ApprovalRequestID: id, Tenant: tenant.Slug,
			Reviewer: reviewer, Verdict: string(verdict), Shape: shapeCol, Via: "inbox", DecidedAt: now,
		}); err != nil {
			return err
		}
		recorded := event(audit.DecisionRecorded)
		recorded.Provenance = &audit.Provenance{Via: "inbox"}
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
		case tenant.Unmet(row.ActionID, rep, approvers) != 0:
			return nil
		}
		if err := q.SettleRequest(ctx, db.SettleRequestParams{ID: id, State: string(StateApproved), DecidedAt: &now}); err != nil {
			return err
		}
		if err := audit.Append(ctx, q, event(audit.ApprovalRequestApproved)); err != nil {
			return err
		}
		g, err := q.InsertGrant(ctx, exactGrant(row, now))
		if err != nil {
			return err
		}
		issued := event(audit.GrantIssued)
		issued.GrantID = &g.ID
		issued.Data = map[string]string{"shape": g.Shape, "expires_at": g.ExpiresAt.UTC().Format(time.RFC3339)}
		return audit.Append(ctx, q, issued)
	})
	if err == nil && refused {
		return ErrNotEligible
	}
	return err
}

// exactGrant is the Exact-Action Grant for the request's one Invocation.
func exactGrant(row db.ApprovalRequest, now time.Time) db.InsertGrantParams {
	version := row.DigestVersion
	return db.InsertGrantParams{
		ID: uuid.Must(uuid.NewV7()), Tenant: row.Tenant, Integration: row.Integration,
		RuntimeID: row.RuntimeID, RepresentedUser: row.RepresentedUser, ApprovalRequestID: row.ID,
		Shape: string(ShapeExact), ConnectionID: row.ConnectionID, AccountID: row.AccountID,
		ActionPattern: row.ActionID, Resource: row.Resource, Ceiling: row.EffectivePermission,
		DigestVersion: &version, Digest: &row.Digest, OneTime: true,
		IssuedAt: now, ExpiresAt: now.Add(DefaultOneTimeLifetime),
	}
}

func toDecision(d db.Decision) Decision {
	return Decision{Reviewer: d.Reviewer, Verdict: Verdict(d.Verdict), Shape: Shape(deref(d.Shape)), Via: d.Via, DecidedAt: d.DecidedAt}
}

// toGrant presents a stored Grant. An active Grant past its expiry is
// reported as expired.
func toGrant(g db.Grant, now time.Time) *Grant {
	state := g.State
	if state == "active" && !now.Before(g.ExpiresAt) {
		state = "expired"
	}
	return &Grant{ID: g.ID, Shape: Shape(g.Shape), State: state, ExpiresAt: g.ExpiresAt}
}

func deref[T ~string](p *T) T {
	if p == nil {
		return ""
	}
	return *p
}
