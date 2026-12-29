package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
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
	// Unknown are the Invocations whose Outcome no one knows that the Person
	// may settle, oldest first.
	Unknown []UnknownOutcome
	// NeedsYou are pending requests the Person is eligible to review and has
	// not decided yet.
	NeedsYou []Summary
	// Waiting are pending requests the Person may see but not review now.
	Waiting []Summary
	// Recent are requests decided or cancelled in the last week, newest
	// first.
	Recent []Summary
}

// RequestIdentity holds only the displayable evidence of admission. SessionRef
// is a short prefix of the audit correlation hash, never the session ID.
type RequestIdentity struct {
	db.ListRequestIdentitiesRow
	SessionRef string
}

// Summary is one Approval Request as an inbox row shows it: never its
// preview.
type Summary struct {
	Identity        *RequestIdentity // nil for the credential path
	ID              uuid.UUID
	Title           string
	Integration     string
	RuntimeID       string
	RuntimeName     string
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
	// Reason says why it was cancelled, once cancelled.
	Reason string
	// Decisions say how the request was decided.
	Decisions []Decision
}

// Inbox returns the Approval Requests the Person with handle may see in
// their Tenant: as Represented User, as an eligible Reviewer under the
// current Policy, or as a Tenant admin.
func (s *Service) Inbox(ctx context.Context, tenant *policy.Tenant, handle string) (in Inbox, err error) {
	if err = tenant.ExpireDelegations(ctx, s.pool, s.clock.Now()); err != nil {
		return in, err
	}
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
			if tenant.CanSee(policyInvocation(row), handle) {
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

	identities, err := requestIdentities(ctx, q, tenant.Slug, ids)
	if err != nil {
		return Inbox{}, err
	}
	var in Inbox
	if in.Unknown, err = unknownOutcomes(ctx, q, tenant, handle, nil, now); err != nil {
		return Inbox{}, err
	}
	for _, row := range pending {
		sum := summarize(tenant, row, byRequest[row.ID], identities[row.ID], now)
		if !decidedBy(sum.Decisions, handle) && wouldCount(tenant, row, approvedBy(byRequest[row.ID]), handle, now) {
			in.NeedsYou = append(in.NeedsYou, sum)
		} else {
			in.Waiting = append(in.Waiting, sum)
		}
	}
	for _, row := range decided {
		in.Recent = append(in.Recent, summarize(tenant, row, byRequest[row.ID], identities[row.ID], now))
	}
	return in, nil
}

// inSnapshot runs fn's reads in one read-only snapshot, so that what they
// show agrees: a request decided meanwhile is not both pending and decided.
func (s *Service) inSnapshot(ctx context.Context, fn func(*db.Queries) error) error {
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	return pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

func requestIdentities(ctx context.Context, q *db.Queries, tenant string, ids []uuid.UUID) (map[uuid.UUID]*RequestIdentity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.ListRequestIdentities(ctx, db.ListRequestIdentitiesParams{Tenant: tenant, Ids: ids})
	if err != nil {
		return nil, err
	}
	byID := make(map[uuid.UUID]*RequestIdentity, len(rows))
	for i := range rows {
		byID[rows[i].RequestID] = &RequestIdentity{ListRequestIdentitiesRow: rows[i]}
	}
	return byID, nil
}

// summarize presents a stored request and its Decisions.
func summarize(tenant *policy.Tenant, row db.ApprovalRequest, decisions []db.Decision, identity *RequestIdentity, now time.Time) Summary {
	sum := Summary{
		Identity: identity,
		ID:       row.ID, Title: row.ActionTitle, Integration: row.Integration, RuntimeID: row.RuntimeID, RepresentedUser: deref(row.RepresentedUser),
		ActionID: row.ActionID, ConnectionLabel: row.ConnectionLabel,
		Permission:   Permission(row.EffectivePermission),
		Requirements: int(row.RequirementCount), State: toRequest(row, now).State,
		ExpiresAt: row.ExpiresAt, DecidedAt: row.DecidedAt, Reason: deref(row.CancelReason),
	}
	if identity != nil {
		sum.RuntimeName = deref(identity.RuntimeName)
		if row.OriginatingSession != nil {
			identity.SessionRef = protected.Hash(*row.OriginatingSession)[:12]
		}
	} else if rt, ok := tenant.Runtime(row.Integration, row.RuntimeID); ok && sum.State == StatePending {
		sum.RuntimeName = rt.Name
	}
	for _, d := range decisions {
		sum.Decisions = append(sum.Decisions, toDecision(d))
	}
	approved := approvedBy(decisions)
	// A pending request is counted under the current Policy, and one it no
	// longer allows counts no approvals; a settled one as it was decided.
	switch r, ok := review(tenant, row, approved, now); {
	case ok:
		sum.Requirements, sum.Approvals = len(r.Requirements), len(r.Requirements)-r.Unmet()
	case sum.State != StatePending:
		sum.Approvals = min(len(approved), sum.Requirements)
	}
	return sum
}

// wouldCount reports whether the Person's approval would meet a Review
// Requirement of the pending request that is not yet met.
func wouldCount(tenant *policy.Tenant, row db.ApprovalRequest, approved []string, handle string, now time.Time) bool {
	before, ok := review(tenant, row, approved, now)
	after, _ := review(tenant, row, append(slices.Clone(approved), handle), now)
	return ok && after.Unmet() < before.Unmet()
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
	ConnectionID       string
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
	// CanCancel is whether the viewer, as a Tenant admin, may cancel it.
	CanCancel            bool
	CanInspectAssignment bool
	CanRevokeConsent     bool
	// Unknown are the Invocations its Grant authorized whose Outcome no one
	// knows, that the viewer may settle.
	Unknown []UnknownOutcome
	// ReviewRequirements are those of a pending request under the current
	// Policy, in order.
	ReviewRequirements []ReviewRequirement
	// ApprovalsNeeded is how many approvals the request needs when the
	// viewer's wouldn't be the last, so their choice of Grant wouldn't be
	// the one issued; zero otherwise.
	ApprovalsNeeded int
	// Offers are the Grants the viewer may choose from, when they can decide.
	Offers []Offer
}

// Detail returns one of the Tenant's Approval Requests for the Person, or
// ErrNotFound if they may not see it.
func (s *Service) Detail(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID) (d Detail, err error) {
	if err = tenant.ExpireDelegations(ctx, s.pool, s.clock.Now()); err != nil {
		return d, err
	}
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
	inv := policyInvocation(row)
	if !tenant.CanSee(inv, handle) {
		return Detail{}, ErrNotFound
	}
	decisions, err := q.ListDecisions(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	now := s.clock.Now()
	identities, err := requestIdentities(ctx, q, tenant.Slug, []uuid.UUID{id})
	if err != nil {
		return Detail{}, err
	}
	d := Detail{
		Summary:            summarize(tenant, row, decisions, identities[id], now),
		Digest:             Digest{Version: int(row.DigestVersion), Value: row.Digest},
		ConnectionID:       row.ConnectionID,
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
	d.CanDecide = d.State == StatePending && !decidedBy(d.Decisions, handle) && tenant.Eligible(inv, handle)
	d.CanCancel = d.State == StatePending && tenant.IsAdmin(handle)
	if i := d.Identity; i != nil && i.AssignmentRevision != nil && i.Generation != nil {
		rt, ok := tenant.Runtime(row.Integration, row.RuntimeID)
		d.CanInspectAssignment = ok && rt.Workload != nil && rt.Workload.Revision == *i.AssignmentRevision &&
			rt.Workload.Origin == deref(i.Origin) && rt.Workload.ID == deref(i.BindingID) &&
			(rt.Person == handle || tenant.IsAdmin(handle))
		d.CanRevokeConsent = d.CanInspectAssignment && deref(i.ConsentState) == "active"
	}
	approved := approvedBy(decisions)
	if r, ok := review(tenant, row, approved, now); ok {
		d.ReviewRequirements = reviewRequirements(r, d.Decisions)
	}
	if d.CanDecide {
		d.Offers = offersFor(tenant, row)
		if !met(tenant, row, append(approved, handle)) {
			d.ApprovalsNeeded = d.Requirements
		}
	}
	if d.Grant, err = requestGrant(ctx, q, id, now); err != nil {
		return Detail{}, err
	}
	if d.Unknown, err = unknownOutcomes(ctx, q, tenant, handle, &id, now); err != nil {
		return Detail{}, err
	}
	return d, nil
}

// ReviewRequirement is one Review Requirement as the request page shows it.
type ReviewRequirement struct {
	Requirement policy.Requirement
	// By is the approving Decision that meets it, or nil while it waits.
	By *Decision
}

// reviewRequirements lists the requirements of a review, each with the
// Decision meeting it.
func reviewRequirements(r policy.Review, decisions []Decision) []ReviewRequirement {
	out := make([]ReviewRequirement, len(r.Requirements))
	for i, req := range r.Requirements {
		out[i].Requirement = req
		if j := slices.IndexFunc(decisions, func(d Decision) bool { return d.Reviewer == r.MetBy[i] }); r.MetBy[i] != "" && j >= 0 {
			out[i].By = &decisions[j]
		}
	}
	return out
}

// toDecision presents a stored Decision.
func toDecision(d db.Decision) Decision {
	return Decision{
		Reviewer: d.Reviewer, Verdict: Verdict(d.Verdict), Shape: Shape(deref(d.Shape)), Via: d.Via,
		DecidedAt: d.DecidedAt, PolicyVersion: d.PolicyVersion,
	}
}
