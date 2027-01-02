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
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// ErrGrantNotActive means the Grant was already consumed, expired or
// revoked. A Grant the Person may not revoke is ErrNotFound.
var ErrGrantNotActive = errors.New("grant no longer active")

// RuntimeGrants are one Runtime's active Grants that a Person may revoke.
type RuntimeGrants struct {
	Integration string
	RuntimeID   string
	RuntimeName string
	// RepresentedUser is who the Runtime acts for; empty for no one.
	RepresentedUser string
	// CanKill is whether the Person may use the Runtime's Kill Switch.
	CanKill  bool
	Enrolled bool
	Grants   []ActiveGrant
}

// ActiveGrant is one active Grant as the Grants page shows it.
type ActiveGrant struct {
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
// request under the current Policy, or as a Tenant admin. A Runtime whose
// Kill Switch the Person may use is listed even when none of its Grants
// are theirs to revoke alone, as after it is remapped to them.
func (s *Service) Grants(ctx context.Context, tenant *policy.Tenant, handle string) ([]RuntimeGrants, error) {
	if err := tenant.ExpireDelegations(ctx, s.pool, s.clock.Now()); err != nil {
		return nil, err
	}
	rows, err := db.New(s.pool).ListTenantActiveGrants(ctx, db.ListTenantActiveGrantsParams{Tenant: tenant.Slug, Now: s.clock.Now()})
	if err != nil {
		return nil, err
	}
	var out []RuntimeGrants
	for _, row := range rows {
		g, r := row.Grant, row.ApprovalRequest
		revocable := mayRevoke(tenant, r, handle)
		if !revocable && !mayKill(tenant, g.Integration, g.RuntimeID, handle) {
			continue
		}
		if n := len(out); n == 0 || out[n-1].Integration != g.Integration || out[n-1].RuntimeID != g.RuntimeID {
			rg := RuntimeGrants{Integration: g.Integration, RuntimeID: g.RuntimeID, CanKill: mayKill(tenant, g.Integration, g.RuntimeID, handle), Enrolled: row.Enrolled}
			if rt, ok := tenant.Runtime(g.Integration, g.RuntimeID); ok {
				rg.RepresentedUser = rt.Person
				rg.RuntimeName = rt.Name
			}
			out = append(out, rg)
		}
		if !revocable {
			continue
		}
		last := &out[len(out)-1]
		last.Grants = append(last.Grants, ActiveGrant{
			ID: g.ID, Card: cardOf(Shape(g.Shape), !g.OneTime), ActionPattern: g.ActionPattern,
			Ceiling: Permission(g.Ceiling), ExpiresAt: g.ExpiresAt, RequestID: r.ID, Title: r.ActionTitle,
		})
	}
	return out, nil
}

// mayRevoke reports whether the Person may revoke the Grant the request
// issued: as its Represented User, a Reviewer eligible for the request under
// the current Policy, or a Tenant admin, the people who may see the request.
func mayRevoke(tenant *policy.Tenant, r db.ApprovalRequest, handle string) bool {
	return tenant.CanSee(policyInvocation(r), handle)
}

// mayKill reports whether the Person may use a Runtime's Kill Switch: their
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
	if err := tenant.ExpireDelegations(ctx, s.pool, s.clock.Now()); err != nil {
		return err
	}
	return s.inTx(ctx, func(q *db.Queries) error {
		current, err := tenant.CurrentRegistration(ctx, q)
		if err != nil {
			return err
		}
		if _, active, err := tenant.CurrentPerson(ctx, q, handle); err != nil {
			return err
		} else if !active {
			return ErrNotPermitted
		}
		if !current {
			return ErrNotPermitted
		}
		// The Runtime's lock first, as Authorization takes it: one already
		// running finishes with the Grant, and the next sees it revoked.
		rt, err := q.TenantGrantRuntime(ctx, db.TenantGrantRuntimeParams{ID: id, Tenant: tenant.Slug})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := q.LockRuntime(ctx, db.LockRuntimeParams(rt)); err != nil {
			return err
		}
		row, err := q.LockTenantGrant(ctx, db.LockTenantGrantParams{ID: id, Tenant: tenant.Slug})
		if err != nil {
			return err
		}
		g := row.Grant
		tenant, err = tenant.LockRoles(ctx, q)
		if err != nil {
			return err
		}
		if !mayRevoke(tenant, row.ApprovalRequest, handle) {
			return ErrNotFound
		}
		now := s.clock.Now()
		if toGrant(g, now).State != GrantActive {
			return ErrGrantNotActive
		}
		ev := revokedEvent(g, now, handle, tenant, false)
		closed, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: id, Now: now})
		if err != nil {
			return err
		}
		for _, cancelled := range audit.CancelledDispatches(closed, ev) {
			if err := audit.Append(ctx, q, cancelled); err != nil {
				return err
			}
		}
		return audit.Append(ctx, q, ev)
	})
}

// RevokeDecidedFrom revokes, in q's transaction and for the Person, every
// active Grant of the Tenant issued by a request approved from the Linked
// Account: what unlinking a compromised account may also do. Who may is the
// caller's to check.
func (s *Service) RevokeDecidedFrom(ctx context.Context, q *db.Queries, tenant *policy.Tenant, handle string, linkedAccountID uuid.UUID) error {
	now := s.clock.Now()
	grants, err := q.ListActiveGrantsDecidedFrom(ctx, db.ListActiveGrantsDecidedFromParams{Tenant: tenant.Slug, Now: now, LinkedAccountID: &linkedAccountID})
	if err != nil {
		return err
	}
	// The Runtimes' locks first, in order, as Authorization takes them, then
	// the Grants', all before the first event.
	var last db.LockRuntimeParams
	for _, g := range grants {
		if rt := (db.LockRuntimeParams{Integration: g.Integration, RuntimeID: g.RuntimeID}); rt != last {
			if err := q.LockRuntime(ctx, rt); err != nil {
				return err
			}
			last = rt
		}
	}
	var events []audit.Event
	for _, g := range grants {
		row, err := q.LockTenantGrant(ctx, db.LockTenantGrantParams{ID: g.ID, Tenant: tenant.Slug})
		if err != nil {
			return err
		}
		if toGrant(row.Grant, now).State != GrantActive {
			continue
		}
		closed, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: g.ID, Now: now})
		if err != nil {
			return err
		}
		ev := revokedEvent(row.Grant, now, handle, tenant, false)
		ev.Data["linked_account_id"] = linkedAccountID.String()
		events = append(events, audit.CancelledDispatches(closed, ev)...)
		events = append(events, ev)
	}
	for _, ev := range events {
		if err := audit.Append(ctx, q, ev); err != nil {
			return err
		}
	}
	return nil
}

// KillSwitch pauses enrolled Runtimes and revokes every active Grant.
// Unchanged registrations keep the existing Grant revocation behavior.
// Only the Represented User or an admin may use it. A Runtime the Policy
// doesn't register is ErrNotPermitted too, so the answer reveals none, but
// ErrNotFound for an admin.
func (s *Service) KillSwitch(ctx context.Context, tenant *policy.Tenant, handle, integration, runtime string) error {
	if !mayKill(tenant, integration, runtime, handle) {
		return ErrNotPermitted
	}
	rt, ok := tenant.Runtime(integration, runtime)
	if !ok {
		return ErrNotFound
	}
	if err := tenant.ExpireDelegations(ctx, s.pool, s.clock.Now()); err != nil {
		return err
	}
	return store.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		current, err := tenant.LockRegistration(ctx, tx)
		if err != nil {
			return err
		}
		if _, active, err := tenant.CurrentPerson(ctx, q, handle); err != nil {
			return err
		} else if !active {
			return ErrNotPermitted
		}
		if !current {
			return ErrNotPermitted
		}
		// One Authorization of the Runtime at a time: the next one sees
		// every Grant revoked.
		if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: integration, RuntimeID: runtime}); err != nil {
			return err
		}
		now := s.clock.Now()
		tenant, err = tenant.LockRoles(ctx, q)
		if err != nil {
			return err
		}
		if !mayKill(tenant, integration, runtime, handle) {
			return ErrNotPermitted
		}
		if enrolled, err := tenant.PauseIfEnrolled(ctx, tx, handle, integration, runtime, now); err != nil || enrolled {
			return err
		}
		if rt.Workload != nil {
			if err := q.BlockProtectedAuthorizations(ctx, db.BlockProtectedAuthorizationsParams{Integration: integration, RuntimeID: runtime}); err != nil {
				return err
			}
		}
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
// with its Runtime's Kill Switch.
func revokedEvent(g db.Grant, now time.Time, handle string, tenant *policy.Tenant, killSwitch bool) audit.Event {
	ev := grantEvent(g, audit.GrantRevoked, now, audit.Actor{Kind: audit.ActorPerson, ID: handle}, tenant)
	ev.Data = map[string]string{"kill_switch": strconv.FormatBool(killSwitch)}
	return ev
}
