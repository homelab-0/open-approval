package approval

import (
	"context"
	"time"

	"github.com/google/uuid"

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
func (s *Service) Inbox(ctx context.Context, tenant *policy.Tenant, handle string) (Inbox, error) {
	q := db.New(s.pool)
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

// summarize presents a stored request and its Decisions.
func summarize(tenant *policy.Tenant, row db.ApprovalRequest, decisions []db.Decision, now time.Time) Summary {
	sum := Summary{
		ID: row.ID, Title: row.ActionTitle, RuntimeID: row.RuntimeID, RepresentedUser: deref(row.RepresentedUser),
		ActionID: row.ActionID, ConnectionLabel: row.ConnectionLabel,
		Permission:   Permission(row.EffectivePermission),
		Requirements: int(row.RequirementCount), State: toRequest(row, now).State,
		ExpiresAt: row.ExpiresAt, DecidedAt: row.DecidedAt,
	}
	var approvers []string
	for _, d := range decisions {
		sum.Decisions = append(sum.Decisions, toDecision(d))
		if d.Verdict == string(Approve) {
			approvers = append(approvers, d.Reviewer)
		}
	}
	if unmet := tenant.Unmet(row.ActionID, sum.RepresentedUser, approvers); unmet >= 0 {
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
