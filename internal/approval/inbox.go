package approval

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Inbox is what one Person sees of their Tenant's pending Approval Requests.
// Recently decided requests join it with Decisions.
type Inbox struct {
	// NeedsYou are pending requests the Person is eligible to review.
	NeedsYou []Summary
	// Waiting are pending requests the Person may see but not review.
	Waiting []Summary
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
	// Approvals counts the requirements met so far. No Decisions exist
	// yet, so it is 0 until Decisions arrive.
	Approvals int
	ExpiresAt time.Time
}

// Inbox returns the Approval Requests the Person with handle may see in
// their Tenant: as Represented User, as an eligible Reviewer under the
// current Policy, or as a Tenant admin.
func (s *Service) Inbox(ctx context.Context, tenant *policy.Tenant, handle string) (Inbox, error) {
	rows, err := db.New(s.pool).ListTenantPending(ctx, db.ListTenantPendingParams{Tenant: tenant.Slug, Now: s.clock.Now()})
	if err != nil {
		return Inbox{}, err
	}
	var in Inbox
	for _, row := range rows {
		rep := ""
		if row.RepresentedUser != nil {
			rep = *row.RepresentedUser
		}
		if !tenant.CanSee(row.ActionID, rep, handle) {
			continue
		}
		sum := Summary{
			ID: row.ID, Title: row.ActionTitle, RuntimeID: row.RuntimeID, RepresentedUser: rep,
			ActionID: row.ActionID, ConnectionLabel: row.ConnectionLabel,
			Permission:   Permission(row.EffectivePermission),
			Requirements: int(row.RequirementCount), ExpiresAt: row.ExpiresAt,
		}
		switch {
		case tenant.Eligible(row.ActionID, rep, handle):
			in.NeedsYou = append(in.NeedsYou, sum)
		default:
			in.Waiting = append(in.Waiting, sum)
		}
	}
	return in, nil
}
