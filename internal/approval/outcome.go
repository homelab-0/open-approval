package approval

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Outcome is whether an authorized write ran.
type Outcome string

// Outcomes an Integration reports.
const (
	Executed    Outcome = "executed"
	NotExecuted Outcome = "not-executed"
)

// ErrOutcomeReported means the claim's Outcome is already recorded.
var ErrOutcomeReported = errors.New("outcome already reported")

// ReportOutcome records the Outcome of one of the Integration's claims. A
// read has no claim, so it is ErrNotFound. Reporting never restores the Grant
// the Invocation used.
func (s *Service) ReportOutcome(ctx context.Context, integ *policy.Integration, id uuid.UUID, outcome Outcome) error {
	return s.inTx(ctx, func(q *db.Queries) error {
		claim, err := q.LockClaim(ctx, db.LockClaimParams{ID: id, Integration: integ.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if claim.Outcome != nil {
			return ErrOutcomeReported
		}
		g, err := q.GetGrant(ctx, claim.GrantID)
		if err != nil {
			return err
		}
		now := s.clock.Now()
		if err := q.RecordOutcome(ctx, db.RecordOutcomeParams{ID: id, Outcome: (*string)(&outcome), Now: now}); err != nil {
			return err
		}
		return audit.Append(ctx, q, audit.Event{
			Tenant: claim.Tenant, Type: audit.OutcomeReported, OccurredAt: now,
			Actor:     audit.Actor{Kind: audit.ActorIntegration, ID: integ.ID},
			Requester: claim.RuntimeID, RepresentedUser: deref(g.RepresentedUser), Integration: claim.Integration,
			ApprovalRequestID: &g.ApprovalRequestID, GrantID: &claim.GrantID, AuthorizationID: &claim.ID,
			Scope: &audit.Scope{
				Connection: g.ConnectionID, Account: g.AccountID, Resource: deref(g.Resource),
				Action: claim.ActionID, Permission: claim.Permission,
			},
			Digest:        &audit.Digest{Version: int(claim.DigestVersion), Value: claim.Digest},
			PolicyVersion: policyVersion(integ.Tenant),
			Data:          map[string]string{"outcome": string(outcome)},
		})
	})
}
