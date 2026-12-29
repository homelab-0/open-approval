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

// Why a request was cancelled on purpose.
const (
	reasonCancelledByAdmin       = "Cancelled by an admin."
	reasonCancelledByIntegration = "Cancelled by the Integration."
)

// CancelAsIntegration cancels one of the Integration's pending requests and
// returns it. Cancelling a cancelled request changes nothing; one approved,
// denied or expired is a *NotPendingError.
func (s *Service) CancelAsIntegration(ctx context.Context, integ *policy.Integration, id uuid.UUID) (req Request, err error) {
	// Read back in this transaction: an Integration API call's idempotency
	// transaction commits only once its answer is stored.
	err = s.inTx(ctx, func(q *db.Queries) error {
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
		params := db.LockIntegrationRequestParams{ID: id, Integration: integ.ID}
		row, err := q.LockIntegrationRequest(ctx, params)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := s.cancelOnPurpose(ctx, q, row, integ.Tenant, audit.Actor{Kind: audit.ActorIntegration, ID: integ.ID}, reasonCancelledByIntegration); err != nil {
			return err
		}
		if row, err = q.LockIntegrationRequest(ctx, params); err != nil {
			return err
		}
		req = toRequest(row, s.clock.Now())
		return nil
	})
	return req, err
}

// CancelAsAdmin cancels one of the Tenant's pending requests for a Tenant
// admin. A request the Person may not see is ErrNotFound; one they may see
// but aren't an admin for is ErrNotPermitted. Otherwise it is as
// CancelAsIntegration.
func (s *Service) CancelAsAdmin(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID) error {
	return s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockTenantRequest(ctx, db.LockTenantRequestParams{ID: id, Tenant: tenant.Slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		tenant, err = tenant.LockRoles(ctx, q)
		if err != nil {
			return err
		}
		switch {
		case !tenant.CanSee(policyInvocation(row), handle):
			return ErrNotFound
		case !tenant.IsAdmin(handle):
			return ErrNotPermitted
		}
		return s.cancelOnPurpose(ctx, q, row, tenant, audit.Actor{Kind: audit.ActorPerson, ID: handle}, reasonCancelledByAdmin)
	})
}

// cancelOnPurpose cancels the locked request for the actor, recording it.
func (s *Service) cancelOnPurpose(ctx context.Context, q *db.Queries, row db.ApprovalRequest, tenant *policy.Tenant, actor audit.Actor, reason string) error {
	now := s.clock.Now()
	switch state := toRequest(row, now).State; state {
	case StateCancelled:
		return nil // a repeated cancel
	case StatePending:
	default:
		return &NotPendingError{State: state, Reason: deref(row.CancelReason)}
	}
	return cancel(ctx, q, row, reason, now, func(typ audit.EventType) audit.Event {
		return requestEvent(row, typ, now, actor, tenant)
	})
}
