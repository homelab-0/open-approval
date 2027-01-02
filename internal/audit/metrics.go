package audit

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// Evidence is a deployment-wide snapshot. Count committed events once, even
// after a retry, replay or restart. The window bounds work as the trail grows.
type Evidence struct {
	Policy, Grant                                         int64
	AuthorizationRefused, RequestRefused, DecisionRefused int64
	PolicyUnknown, GrantUnknown                           int64
}

func ReadEvidence(ctx context.Context, pool *pgxpool.Pool, now time.Time) (Evidence, error) {
	var e Evidence
	err := pool.QueryRow(ctx, `SELECT * FROM (
 SELECT count(*) FILTER (WHERE type='authorization.allowed' AND event->'data'->>'source'='policy'),
        count(*) FILTER (WHERE type='authorization.allowed' AND event ? 'grant_id'),
        count(*) FILTER (WHERE type='authorization.denied' AND event->>'code' IS DISTINCT FROM 'approval_pending'),
        count(*) FILTER (WHERE type='approval_request.refused'),
        count(*) FILTER (WHERE type='decision.refused')
 FROM audit_events
 WHERE occurred_at > $1 AND occurred_at <= $2
 AND type IN ('authorization.allowed','authorization.denied','approval_request.refused','decision.refused')
 ) recent CROSS JOIN (
 SELECT count(*) FILTER (WHERE source='policy'), count(*) FILTER (WHERE source='grant')
 FROM authorizations
 WHERE outcome_due_by IS NOT NULL AND settled_at IS NULL
 AND (outcome='unknown' OR (outcome IS NULL AND outcome_due_by <= $2))
 ) unresolved`, now.Add(-5*time.Minute), now).Scan(&e.Policy, &e.Grant, &e.AuthorizationRefused, &e.RequestRefused, &e.DecisionRefused, &e.PolicyUnknown, &e.GrantUnknown)
	return e, err
}

// ExportLag counts retained events awaiting stdout copy. A chain may begin
// above sequence one when export was enabled after a retention prune.
// Pass a single Tenant for Activity, or nil for the deployment collector.
func ExportLag(ctx context.Context, pool *pgxpool.Pool, tenants []string) (int64, error) {
	if tenants == nil {
		var err error
		tenants, err = db.New(pool).AuditTenants(ctx)
		if err != nil {
			return 0, err
		}
	}
	var lag int64
	err := pool.QueryRow(ctx, `SELECT coalesce(sum(last.seq - first.seq + 1),0)::bigint
 FROM unnest($1::text[]) t(tenant)
 LEFT JOIN audit_export_cursors c USING(tenant)
 CROSS JOIN LATERAL (SELECT seq FROM audit_events WHERE tenant=t.tenant
   AND seq>coalesce(c.seq,0) ORDER BY seq LIMIT 1) first
 CROSS JOIN LATERAL (SELECT seq FROM audit_events WHERE tenant=t.tenant ORDER BY seq DESC LIMIT 1) last`, tenants).Scan(&lag)
	return lag, err
}
