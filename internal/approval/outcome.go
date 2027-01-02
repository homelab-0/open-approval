package approval

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/protected"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Outcome is whether an authorized write ran.
type Outcome string

// Outcomes an Integration reports.
const (
	Executed    Outcome = "executed"
	NotExecuted Outcome = "not-executed"
	// Unknown means no one knows whether it ran.
	Unknown Outcome = "unknown"
)

// ErrOutcomeReported means the claim's Outcome is already recorded, or its
// unknown Outcome already settled.
var ErrOutcomeReported = errors.New("outcome already reported")

// claimWindow is the actor of an Outcome that became unknown because none
// was reported in time.
var claimWindow = audit.Actor{Kind: audit.ActorSystem, ID: "claim-window"}

// ReportOutcome records the Outcome of one of the Integration's claims. A
// read has no claim, so it is ErrNotFound. A claim whose window ended
// unreported is unknown; a definitive report then settles it, and another
// unknown changes nothing. Once an Outcome is definitive, reported or
// settled, it is ErrOutcomeReported. Reporting never restores the Grant the
// Invocation used.
func (s *Service) ReportOutcome(ctx context.Context, integ *policy.Integration, id uuid.UUID, outcome Outcome) error {
	return s.report(ctx, integ, id, uuid.Nil, outcome)
}

// ReportOperationOutcome accepts provider evidence from the authenticated
// Integration and original claimant even after the Runtime loses access.
func (s *Service) ReportOperationOutcome(ctx context.Context, integ *policy.Integration, id, claimant uuid.UUID, outcome Outcome) error {
	if claimant == uuid.Nil {
		return ErrNotPermitted
	}
	return s.report(ctx, integ, id, claimant, outcome)
}

func (s *Service) report(ctx context.Context, integ *policy.Integration, id, claimant uuid.UUID, outcome Outcome) error {
	if outcome != Executed && outcome != NotExecuted && outcome != Unknown {
		return ErrNotPermitted
	}
	return s.inTx(ctx, func(q *db.Queries) error {
		if integ.GateID == "" {
			if _, err := q.ShareRuntimeSet(ctx, integ.Tenant.Slug); err != nil {
				return err
			}
			allowed, err := q.AllowsCredentials(ctx, integ.ID)
			if err != nil {
				return err
			}
			if !allowed {
				return ErrNotPermitted
			}
		}
		claim, err := q.LockClaim(ctx, db.LockClaimParams{ID: id, Integration: integ.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if claim.Tenant != integ.Tenant.Slug || (claim.OperationKeyHash != nil) != (claimant != uuid.Nil) ||
			claimant != uuid.Nil && (deref(claim.GateID) != integ.GateID || deref(claim.ClaimantHash) != protected.Hash(claimant)) {
			return ErrNotPermitted
		}
		g, err := historicalGrant(ctx, q, claim)
		if err != nil {
			return err
		}
		now := s.clock.Now()
		if claim, err = timeOutIfDue(ctx, q, claim, now, integ.Tenant); err != nil {
			return err
		}
		actor := audit.Actor{Kind: audit.ActorIntegration, ID: integ.ID}
		switch {
		case claim.Outcome == nil:
			if err := q.RecordOutcome(ctx, db.RecordOutcomeParams{ID: id, Outcome: (*string)(&outcome), Now: now}); err != nil {
				return err
			}
			return audit.Append(ctx, q, outcomeEvent(claim, g, audit.OutcomeReported, now, actor, integ.Tenant, outcome))
		case unsettled(claim) && outcome == Unknown:
			return nil // still unknown: nothing new
		case unsettled(claim):
			return settle(ctx, q, claim, g, now, actor, integ.Tenant, outcome)
		}
		return ErrOutcomeReported
	})
}

// unsettled reports whether the claim's recorded Outcome is unknown and no
// one has said what happened. A claim past its window but not yet timed out
// counts only once timeOutIfDue has run.
func unsettled(claim db.Authorization) bool {
	return claim.Outcome != nil && Outcome(*claim.Outcome) == Unknown && claim.SettledAt == nil
}

// timeOutIfDue times out the locked claim if its window has ended
// unreported, and returns it as it now stands.
func timeOutIfDue(ctx context.Context, q *db.Queries, claim db.Authorization, now time.Time, tenant *policy.Tenant) (db.Authorization, error) {
	if claim.Outcome != nil || now.Before(*claim.OutcomeDueBy) {
		return claim, nil
	}
	timedOut, ok, err := timeOut(ctx, q, claim.ID, now, tenant)
	if !ok {
		return claim, err
	}
	return timedOut, err
}

// timeOut makes a claim's Outcome unknown once its window has ended
// unreported, and returns it so. ok is false for a claim reported meanwhile.
func timeOut(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time, tenant *policy.Tenant) (claim db.Authorization, ok bool, err error) {
	claim, err = q.TimeOutClaim(ctx, db.TimeOutClaimParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return claim, false, nil
	}
	if err != nil {
		return claim, false, err
	}
	g, err := historicalGrant(ctx, q, claim)
	if err != nil {
		return claim, false, err
	}
	return claim, true, audit.Append(ctx, q, outcomeEvent(claim, g, audit.OutcomeTimedOut, now, claimWindow, tenant, Unknown))
}

func historicalGrant(ctx context.Context, q *db.Queries, a db.Authorization) (db.Grant, error) {
	if a.GrantID == nil {
		return db.Grant{}, nil
	}
	return q.GetGrant(ctx, *a.GrantID)
}

// settle records what happened in the locked claim whose Outcome is
// unknown, and who said so. It never restores the Grant.
func settle(ctx context.Context, q *db.Queries, claim db.Authorization, g db.Grant, now time.Time, by audit.Actor, tenant *policy.Tenant, outcome Outcome) error {
	if err := q.SettleClaim(ctx, db.SettleClaimParams{
		ID: claim.ID, Outcome: string(outcome), Now: now, ByKind: string(by.Kind), By: by.ID,
	}); err != nil {
		return err
	}
	return audit.Append(ctx, q, outcomeEvent(claim, g, audit.OutcomeSettled, now, by, tenant, outcome))
}

// outcomeEvent is an event of type typ about a claim's Outcome.
func outcomeEvent(claim db.Authorization, g db.Grant, typ audit.EventType, now time.Time, actor audit.Actor, tenant *policy.Tenant, outcome Outcome) audit.Event {
	ev := audit.Event{
		Tenant: claim.Tenant, Type: typ, OccurredAt: now, Actor: actor,
		Requester: claim.RuntimeID, RepresentedUser: deref(g.RepresentedUser), Integration: claim.Integration,
		ApprovalRequestID: &g.ApprovalRequestID, GrantID: claim.GrantID, AuthorizationID: &claim.ID,
		Scope: &audit.Scope{
			Connection: g.ConnectionID, Account: g.AccountID, Resource: deref(g.Resource),
			Action: claim.ActionID, Permission: claim.Permission,
		},
		Digest:        &audit.Digest{Version: int(claim.DigestVersion), Value: claim.Digest},
		PolicyVersion: policyVersion(tenant),
		Data:          map[string]string{"outcome": string(outcome)},
	}
	if claim.GrantID == nil {
		ev.ApprovalRequestID = nil
	}
	// Both contracts snapshot the call on current writers. A lease's
	// original request and today's Policy may describe different work.
	if claim.PolicyVersion != nil {
		ev.RepresentedUser = deref(claim.RepresentedUser)
		ev.Scope.Connection, ev.Scope.Account, ev.Scope.Resource = deref(claim.ConnectionID), deref(claim.AccountID), deref(claim.Resource)
		ev.PolicyVersion = claim.PolicyVersion
	}
	if claim.OperationKeyHash != nil || len(claim.MatchedRuleIds) > 0 {
		ev.Data["source"] = claim.Source
	}
	return ev
}
