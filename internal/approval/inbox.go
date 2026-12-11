package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const (
	// recentWindow is how far back "Recently decided" looks.
	recentWindow = 7 * 24 * time.Hour
	// recentLimit is how many recently decided requests the inbox shows.
	recentLimit = 20
)

// Inbox is what one Person sees of their Tenant's Approval Requests.
type Inbox struct {
	// NeedsYou are pending requests the Person is eligible to review and has
	// not decided yet.
	NeedsYou []Summary
	// Waiting are pending requests the Person may see but not review now.
	Waiting []Summary
	// Recent are requests decided in the last week, newest first.
	Recent []Summary
}

// Summary is one Approval Request as an inbox row shows it: never its
// preview.
type Summary struct {
	ID              uuid.UUID
	Title           string
	RuntimeID       string
	RepresentedUser string // empty when the Runtime acts for no one
	ActionID        string
	ConnectionLabel string
	Permission      Permission
	Requirements    int
	// Approvals counts the Review Requirements met by the approvals of
	// Reviewers still eligible under the current Policy.
	Approvals int
	State     State
	ExpiresAt time.Time
	DecidedAt *time.Time
	// Decisions say how the request was decided.
	Decisions []Decision
}

// Inbox returns the Approval Requests the Person with handle may see in
// their Tenant: as Represented User, as an eligible Reviewer under the
// current Policy, or as a Tenant admin.
func (s *Service) Inbox(ctx context.Context, tenant *policy.Tenant, handle string) (in Inbox, err error) {
	err = s.inSnapshot(ctx, func(q *db.Queries) error {
		in, err = s.inbox(ctx, q, tenant, handle)
		return err
	})
	return in, err
}

func (s *Service) inbox(ctx context.Context, q *db.Queries, tenant *policy.Tenant, handle string) (Inbox, error) {
	now := s.clock.Now()
	pending, err := q.ListTenantPending(ctx, db.ListTenantPendingParams{Tenant: tenant.Slug, Now: now})
	if err != nil {
		return Inbox{}, err
	}
	decided, err := q.ListTenantDecided(ctx, db.ListTenantDecidedParams{Tenant: tenant.Slug, Since: now.Add(-recentWindow)})
	if err != nil {
		return Inbox{}, err
	}
	visible := func(rows []db.ApprovalRequest) []db.ApprovalRequest {
		var out []db.ApprovalRequest
		for _, row := range rows {
			if tenant.CanSee(row.ActionID, deref(row.RepresentedUser), handle) {
				out = append(out, row)
			}
		}
		return out
	}
	pending, decided = visible(pending), visible(decided)
	if len(decided) > recentLimit {
		decided = decided[:recentLimit]
	}
	ids := make([]uuid.UUID, 0, len(pending)+len(decided))
	for _, row := range append(append([]db.ApprovalRequest{}, pending...), decided...) {
		ids = append(ids, row.ID)
	}
	all, err := q.ListDecisionsFor(ctx, ids)
	if err != nil {
		return Inbox{}, err
	}
	byRequest := map[uuid.UUID][]db.Decision{}
	for _, d := range all {
		byRequest[d.ApprovalRequestID] = append(byRequest[d.ApprovalRequestID], d)
	}

	var in Inbox
	for _, row := range pending {
		sum := summarize(tenant, row, byRequest[row.ID], now)
		rep := deref(row.RepresentedUser)
		if tenant.Eligible(row.ActionID, rep, handle) && !decidedBy(sum.Decisions, handle) {
			in.NeedsYou = append(in.NeedsYou, sum)
		} else {
			in.Waiting = append(in.Waiting, sum)
		}
	}
	for _, row := range decided {
		in.Recent = append(in.Recent, summarize(tenant, row, byRequest[row.ID], now))
	}
	return in, nil
}

// inSnapshot runs fn's reads in one read-only snapshot, so that what they
// show agrees: a request decided meanwhile is not both pending and decided.
func (s *Service) inSnapshot(ctx context.Context, fn func(*db.Queries) error) error {
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	return pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// summarize presents a stored request and its Decisions.
func summarize(tenant *policy.Tenant, row db.ApprovalRequest, decisions []db.Decision, now time.Time) Summary {
	sum := Summary{
		ID: row.ID, Title: row.ActionTitle, RuntimeID: row.RuntimeID, RepresentedUser: deref(row.RepresentedUser),
		ActionID: row.ActionID, ConnectionLabel: row.ConnectionLabel,
		Permission:   Permission(row.EffectivePermission),
		Requirements: int(row.RequirementCount), State: toRequest(row, now).State,
		ExpiresAt: row.ExpiresAt, DecidedAt: row.DecidedAt,
	}
	for _, d := range decisions {
		sum.Decisions = append(sum.Decisions, toDecision(d))
	}
	if unmet := tenant.Unmet(row.ActionID, sum.RepresentedUser, approvedBy(decisions)); unmet >= 0 {
		sum.Approvals = max(sum.Requirements-unmet, 0)
	}
	return sum
}

func decidedBy(decisions []Decision, handle string) bool {
	for _, d := range decisions {
		if d.Reviewer == handle {
			return true
		}
	}
	return false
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
	// PolicyVersion is the version in force when the request was opened.
	PolicyVersion *int64
	Grant         *Grant
	// CanDecide is whether the viewer may decide it now.
	CanDecide bool
	// Offers are the Grants the viewer may choose from, when they can decide.
	Offers []Offer
}

// Detail returns one of the Tenant's Approval Requests for the Person, or
// ErrNotFound if they may not see it.
func (s *Service) Detail(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID) (d Detail, err error) {
	err = s.inSnapshot(ctx, func(q *db.Queries) error {
		d, err = s.detail(ctx, q, tenant, handle, id)
		return err
	})
	return d, err
}

func (s *Service) detail(ctx context.Context, q *db.Queries, tenant *policy.Tenant, handle string, id uuid.UUID) (Detail, error) {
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
		PolicyVersion:      row.PolicyVersion,
	}
	if err := json.Unmarshal(row.Preview, &d.Preview); err != nil {
		return Detail{}, fmt.Errorf("preview of request %s: %w", id, err)
	}
	d.CanDecide = d.State == StatePending && !decidedBy(d.Decisions, handle) && tenant.Eligible(row.ActionID, rep, handle)
	if d.CanDecide {
		ev, _ := tenant.Evaluate(row.ActionID) // it matches: the viewer is eligible
		d.Offers = offers(ev.Bound, Permission(row.EffectivePermission), Shape(deref(row.SuggestedShape)))
	}
	if d.Grant, err = requestGrant(ctx, q, id, now); err != nil {
		return Detail{}, err
	}
	return d, nil
}

// toDecision presents a stored Decision.
func toDecision(d db.Decision) Decision {
	return Decision{
		Reviewer: d.Reviewer, Verdict: Verdict(d.Verdict), Shape: Shape(deref(d.Shape)), Via: d.Via,
		DecidedAt: d.DecidedAt, PolicyVersion: d.PolicyVersion,
	}
}
