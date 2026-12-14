package approval

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Revocation errors. A Grant the Person may not revoke is ErrNotFound.
var (
	// ErrGrantNotActive means the Grant was already consumed, expired or
	// revoked.
	ErrGrantNotActive = errors.New("grant no longer active")
	// ErrNotPermitted means the Person may not use the Runtime's kill switch.
	ErrNotPermitted = errors.New("not permitted")
)

// RuntimeGrants are one Runtime's active Grants that a Person may revoke.
type RuntimeGrants struct {
	Integration string
	RuntimeID   string
	// RepresentedUser is who the Runtime acts for; empty for no one.
	RepresentedUser string
	// CanKill is whether the Person may use the Runtime's kill switch.
	CanKill bool
	Grants  []GrantRow
}

// GrantRow is one active Grant as the Grants page shows it.
type GrantRow struct {
	ID            uuid.UUID
	Card          Card
	ActionPattern string
	Ceiling       Permission
	ExpiresAt     time.Time
	// RequestID and Title are the request that issued it.
	RequestID uuid.UUID
	Title     string
}

// Grants returns the Tenant's active Grants the Person may revoke, by
// Runtime: as the Grant's Represented User, as a Reviewer eligible for its
// request under the current Policy, or as a Tenant admin.
func (s *Service) Grants(ctx context.Context, tenant *policy.Tenant, handle string) ([]RuntimeGrants, error) {
	rows, err := db.New(s.pool).ListTenantActiveGrants(ctx, db.ListTenantActiveGrantsParams{Tenant: tenant.Slug, Now: s.clock.Now()})
	if err != nil {
		return nil, err
	}
	var out []RuntimeGrants
	for _, row := range rows {
		g, r := row.Grant, row.ApprovalRequest
		if !mayRevoke(tenant, g, r, handle) {
			continue
		}
		if n := len(out); n == 0 || out[n-1].Integration != g.Integration || out[n-1].RuntimeID != g.RuntimeID {
			rg := RuntimeGrants{Integration: g.Integration, RuntimeID: g.RuntimeID, CanKill: mayKill(tenant, g.Integration, g.RuntimeID, handle)}
			if rt, ok := tenant.Runtime(g.Integration, g.RuntimeID); ok {
				rg.RepresentedUser = rt.Person
			}
			out = append(out, rg)
		}
		last := &out[len(out)-1]
		last.Grants = append(last.Grants, GrantRow{
			ID: g.ID, Card: cardOf(Shape(g.Shape), !g.OneTime), ActionPattern: g.ActionPattern,
			Ceiling: Permission(g.Ceiling), ExpiresAt: g.ExpiresAt, RequestID: r.ID, Title: r.ActionTitle,
		})
	}
	return out, nil
}

// mayRevoke reports whether the Person may revoke the Grant the request
// issued.
func mayRevoke(tenant *policy.Tenant, g db.Grant, r db.ApprovalRequest, handle string) bool {
	return deref(g.RepresentedUser) == handle ||
		tenant.Eligible(policyInvocation(r), handle) || tenant.IsAdmin(handle)
}

// mayKill reports whether the Person may use a Runtime's kill switch: their
// own Runtime, or any as an admin.
func mayKill(tenant *policy.Tenant, integration, runtime, handle string) bool {
	if tenant.IsAdmin(handle) {
		return true
	}
	rt, ok := tenant.Runtime(integration, runtime)
	return ok && rt.Person == handle
}

// Revoke revokes one of the Tenant's Grants for the Person. It takes effect
// at the Grant's next Authorization; a claim already made under it still
// records its Outcome. A Grant the Person may not revoke is ErrNotFound; one
// no longer active is ErrGrantNotActive.
func (s *Service) Revoke(ctx context.Context, tenant *policy.Tenant, handle string, id uuid.UUID) error {
	return s.inTx(ctx, func(q *db.Queries) error {
		row, err := q.LockTenantGrant(ctx, db.LockTenantGrantParams{ID: id, Tenant: tenant.Slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		g := row.Grant
		if !mayRevoke(tenant, g, row.ApprovalRequest, handle) {
			return ErrNotFound
		}
		now := s.clock.Now()
		if toGrant(g, now).State != GrantActive {
			return ErrGrantNotActive
		}
		if err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: id, Now: now}); err != nil {
			return err
		}
		return audit.Append(ctx, q, revokedEvent(g, now, handle, tenant, false))
	})
}

// KillSwitch revokes every active Grant of one of the Tenant's Runtimes for
// the Person, who must be its Represented User or an admin
// (ErrNotPermitted). A Runtime the Policy doesn't register is ErrNotFound.
func (s *Service) KillSwitch(ctx context.Context, tenant *policy.Tenant, handle, integration, runtime string) error {
	rt, ok := tenant.Runtime(integration, runtime)
	switch {
	case !ok:
		return ErrNotFound
	case !mayKill(tenant, integration, runtime, handle):
		return ErrNotPermitted
	}
	return s.inTx(ctx, func(q *db.Queries) error {
		// One Authorization of the Runtime at a time: the next one sees
		// every Grant revoked.
		if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: integration, RuntimeID: runtime}); err != nil {
			return err
		}
		now := s.clock.Now()
		revoked, err := q.RevokeRuntimeGrants(ctx, db.RevokeRuntimeGrantsParams{Integration: integration, RuntimeID: runtime, Now: now})
		if err != nil {
			return err
		}
		if err := audit.Append(ctx, q, audit.Event{
			Tenant: tenant.Slug, Type: audit.RuntimeKillSwitch, OccurredAt: now,
			Actor:     audit.Actor{Kind: audit.ActorPerson, ID: handle},
			Requester: runtime, RepresentedUser: rt.Person, Integration: integration,
			PolicyVersion: policyVersion(tenant),
			Data:          map[string]string{"revoked": strconv.Itoa(len(revoked))},
		}); err != nil {
			return err
		}
		for _, g := range revoked {
			if err := audit.Append(ctx, q, revokedEvent(g, now, handle, tenant, true)); err != nil {
				return err
			}
		}
		return nil
	})
}

// revokedEvent is grant.revoked for a Grant the Person revoked, alone or
// with its Runtime's kill switch.
func revokedEvent(g db.Grant, now time.Time, handle string, tenant *policy.Tenant, killSwitch bool) audit.Event {
	ev := grantEvent(g, audit.GrantRevoked, now, audit.Actor{Kind: audit.ActorPerson, ID: handle}, tenant)
	ev.Data = map[string]string{"kill_switch": strconv.FormatBool(killSwitch)}
	return ev
}
