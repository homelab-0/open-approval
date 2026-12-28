package policy

import (
	"context"
	"slices"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// ResolveRoles returns a request-local view. Only enrolled people with a
// current, verified session can exercise an IdP role. Never mutate the
// published Tenant or cache privileges across requests or replicas.
func (l *Live) ResolveRoles(ctx context.Context, q *db.Queries, t *Tenant) (*Tenant, error) {
	if !t.OIDCRoles {
		return t, nil
	}
	now := l.opts.Clock.Now()
	rows, err := q.ActiveRoles(ctx, db.ActiveRolesParams{
		Tenant: t.Slug, Client: l.opts.ClientID, Issuer: &l.opts.DeploymentIssuer,
		Now: now, IdleSince: now.Add(-l.opts.SessionIdle),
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
