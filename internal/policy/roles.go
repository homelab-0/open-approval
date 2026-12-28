package policy

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store/db"
)

type roleConfig struct {
	client, issuer string
	clock          clock.Clock
	idle           time.Duration
}

// LockRoles refreshes permissions inside a writer's transaction, after
// acquiring its business locks. Conflicting logins, logout and Policy
// source changes must serialize with the action they would invalidate.
func (t *Tenant) LockRoles(ctx context.Context, q *db.Queries) (*Tenant, error) {
	epoch, err := q.LockRoleSource(ctx, t.Slug)
	if err != nil {
		return nil, err
	}
	if epoch != t.RoleEpoch {
		return nil, errors.New("stale role source")
	}
	if t.OIDCRoles {
		err = q.LockRoleSessions(ctx, db.LockRoleSessionsParams{Tenant: t.Slug, Client: t.roles.client, Epoch: epoch})
		if err != nil {
			return nil, err
		}
	}
	return t.ResolveRoles(ctx, q)
}

// ResolveRoles returns a request-local view. Only enrolled people with a
// current, verified session can exercise an IdP role. Never mutate the
// published Tenant or cache privileges across requests or replicas.
func (t *Tenant) ResolveRoles(ctx context.Context, q *db.Queries) (*Tenant, error) {
	if !t.OIDCRoles {
		return t, nil
	}
	now := t.roles.clock.Now()
	rows, err := q.ActiveRoles(ctx, db.ActiveRolesParams{
		Tenant: t.Slug, Client: t.roles.client, Issuer: &t.roles.issuer, Epoch: t.RoleEpoch,
		Now: now, IdleSince: now.Add(-t.roles.idle),
	})
	if err != nil {
		return nil, err
	}
	resolved := *t
	resolved.admins = make(map[string]bool)
	resolved.reviewers = make(map[string]bool)
	for _, row := range rows {
		if p, ok := t.people[row.Handle]; ok && p.binding() == row.Binding {
			resolved.admins[row.Handle] = row.IsAdmin
			resolved.reviewers[row.Handle] = row.IsReviewer
		}
	}
	return &resolved, nil
}

// HasReviewerRole reports the application role, not eligibility for any
// particular action. A represented user still needs a self-review rule.
func (t *Tenant) HasReviewerRole(handle string) bool {
	if t.OIDCRoles {
		return t.reviewers[handle]
	}
	return slices.Contains(t.groups["reviewers"], handle)
}
