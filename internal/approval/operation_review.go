package approval

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// WaitOperation observes only the original review key. Each observation
// reacquires current authority. No transaction is held while sleeping.
func (s *Service) WaitOperation(ctx context.Context, i *policy.Integration, op Operation, id uuid.UUID, wait time.Duration) (Request, error) {
	if id == uuid.Nil {
		return Request{}, ErrNotPermitted
	}
	end := time.Now().Add(wait)
	for {
		r, err := s.perform(ctx, i, op, stage{name: stageStatus, id: id})
		if err != nil {
			return Request{}, err
		}
		if r.result.Request == nil {
			return Request{}, ErrNotPermitted
		}
		req := *r.result.Request
		if req.State != StatePending || !time.Now().Before(end) {
			return req, nil
		}
		select {
		case <-ctx.Done():
			return Request{}, ctx.Err()
		case <-time.After(min(pollInterval, time.Until(end))):
		}
	}
}

func (x *execution) previousRequest(ctx context.Context, step stage) (*Request, error) {
	var signature string
	var id uuid.UUID
	err := x.tx.QueryRow(ctx, `SELECT signature,request_id FROM review_operations
 WHERE integration=$1 AND operation_key_hash=$2`, x.integ.ID, x.key).Scan(&signature, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if signature != x.signature || step.name != stageAuthorize && (step.name != stageStatus || step.id != id) {
		return nil, ErrOperationConflict
	}
	row, err := x.q.LockTenantRequest(ctx, db.LockTenantRequestParams{Tenant: x.integ.Tenant.Slug, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrOperationConflict
	}
	if err != nil {
		return nil, err
	}
	if row.Integration != x.integ.ID || row.RuntimeID != x.rt.ID {
		return nil, ErrOperationConflict
	}
	// A wait can arrive before the reload rechecker. It may retire an
	// obsolete review, but it can never issue or spend a Grant.
	if toRequest(row, x.now).State == StatePending {
		if reason := invalidity(x.integ.Tenant, row); reason != "" {
			err := cancel(ctx, x.q, row, reason, x.now, func(kind audit.EventType) audit.Event {
				return requestEvent(row, kind, x.now, rechecker, x.integ.Tenant)
			})
			if err != nil {
				return nil, err
			}
			row.State, row.CancelReason = string(StateCancelled), &reason
		}
	}
	r, err := present(ctx, x.q, x.integ.Tenant, row, x.now)
	return &r, err
}

func (x *execution) denyIfReviewed(ctx context.Context) error {
	row, err := x.q.FindDenied(ctx, db.FindDeniedParams{Integration: x.integ.ID, RuntimeID: x.rt.ID, DigestVersion: 1,
		Digest: x.inv.Digest.Value, OriginatingSession: x.inv.session, Now: x.now})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	req := toRequest(row, x.now)
	return &Refusal{Code: CodeApprovalDenied, Detail: "A Reviewer denied this request.", DeniedUntil: &row.ExpiresAt, Request: &req}
}

// A lease is useful only if the original Decisions still satisfy this
// action's current requirements and the present scope still fits.
func (x *execution) reviewed(ctx context.Context, g db.Grant, recovery bool) (bool, error) {
	if recovery && g.OneTime && g.State == string(GrantConsumed) {
		g.State = string(GrantActive)
	}
	if !matches(g, x.inv) || x.invalidation(g) != "" || g.AccountID != x.inv.Connection.Account.ID ||
		g.Digest != nil && g.Ceiling != string(x.perm) {
		return false, nil
	}
	if x.inv.authority != "" {
		matches, err := x.q.MatchesAuthority(ctx, db.MatchesAuthorityParams{RequestID: g.ApprovalRequestID, Authority: x.inv.authority})
		if err != nil || !matches {
			return false, err
		}
	}
	decisions, err := x.q.ListDecisions(ctx, g.ApprovalRequestID)
	if err != nil {
		return false, err
	}
	t, err := x.integ.Tenant.LockRoles(ctx, x.q)
	if err != nil {
		return false, err
	}
	r, ok := t.Review(policy.Invocation{Source: x.op.DeclarationSource, Integration: x.integ.ID, Runtime: x.rt.ID,
		RepresentedUser: x.rt.Person, Connection: x.inv.Connection.ID, Action: x.inv.Action.ID, Permission: x.perm}, approvedBy(decisions))
	if !ok || r.Unmet() != 0 {
		return false, nil
	}
	lifetime := x.bound.ReusableLifetime
	if g.OneTime {
		lifetime = x.bound.OneTimeLifetime
	}
	if !x.now.Before(g.IssuedAt.Add(lifetime)) {
		return false, nil
	}
	x.limit(g.IssuedAt.Add(lifetime))
	x.limit(g.ExpiresAt)
	return true, nil
}

func (s *Service) reviewOrIssue(ctx context.Context, x *execution) (OperationResult, error) {
	grants, _, err := s.coveringGrants(ctx, x.q, x.attempt)
	if err != nil {
		return OperationResult{}, err
	}
	for _, g := range grants {
		ok, err := x.reviewed(ctx, g, false)
		if err != nil {
			return OperationResult{}, err
		}
		if !ok {
			continue
		}
		if g.OneTime {
			if _, err := x.q.ConsumeGrant(ctx, db.ConsumeGrantParams{ID: g.ID, Now: x.now}); err != nil {
				return OperationResult{}, err
			}
		}
		x.grant = &g
		return x.issue(ctx)
	}
	if err := s.open(ctx, x.q, x.attempt); err != nil {
		return OperationResult{}, err
	}
	if x.refusal != nil {
		return OperationResult{}, x.refusal
	}
	if x.proof != nil {
		if err := x.proof.saveRequest(ctx); err != nil {
			return OperationResult{}, err
		}
	}
	if !x.created {
		r, err := x.q.GetApprovalRequest(ctx, db.GetApprovalRequestParams{ID: x.req.ID, Integration: x.integ.ID})
		if err != nil {
			return OperationResult{}, err
		}
		// A pre-enrollment request has no declaration source. Allow this
		// delivery to observe that exact review without changing the row
		// or turning its key into permission to dispatch.
		if r.ConnectionID != x.inv.Connection.ID || r.AccountID != x.inv.Connection.Account.ID || r.ActionID != x.inv.Action.ID ||
			r.PermissionSource != nil && *r.PermissionSource != string(x.op.DeclarationSource) ||
			deref(r.DeclaredPermission) != string(deref(x.inv.Action.DeclaredPermission)) ||
			r.EffectivePermission != string(x.perm) || deref(r.Resource) != deref(x.inv.Resource) {
			return OperationResult{}, ErrOperationConflict
		}
		if x.proof != nil {
			if _, err := x.proof.status(ctx, r.ID); err != nil {
				return OperationResult{}, err
			}
		}
	}
	_, err = x.tx.Exec(ctx, `INSERT INTO review_operations(integration,operation_key_hash,signature,request_id)
 VALUES($1,$2,$3,$4)`, x.integ.ID, x.key, x.signature, x.req.ID)
	return OperationResult{Request: x.req}, err
}
