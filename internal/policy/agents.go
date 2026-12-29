package policy

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Agent is an inspection of one protected registration. Keep the summary
// small and leave the detailed event (including its actor) in Activity.
type Agent struct {
	*Runtime
	Admin, Owner, Disabled, Suspended bool
	Generation                        int64
	ReviewDue                         time.Time
	Proposal, Active                  *db.StandingDelegation
	Pending, Grants                   int
	History                           []struct {
		Type string
		At   time.Time
	}
}

func (a Agent) Available() bool { return a.Enabled && !a.Suspended && !a.Disabled }
func (a Agent) Levels() []Permission {
	return []Permission{Read, Write, Destructive}[:a.Workload.Ceiling.Rank()+1]
}
func (a Agent) ActiveLevels() []Permission { return a.Levels()[:Permission(a.Active.Ceiling).Rank()+1] }

func (t *Tenant) Agents(ctx context.Context, pool *pgxpool.Pool, actor string, clk clock.Clock) ([]Agent, error) {
	var agents []Agent
	if err := t.ExpireDelegations(ctx, pool, clk.Now()); err != nil {
		return nil, err
	}
	err := store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		viewer, _, err := t.assignmentActor(ctx, tx, actor, false)
		if err != nil {
			return err
		}
		agents, err = viewer.assignments(ctx, tx, actor, "", "", clk.Now())
		return err
	})
	return agents, err
}

// Fetch the authorized registrations and their open Delegations in two
// queries, even when one administrator manages many Runtimes. Writers load
// only their target and never need the history or work counts.
func (t *Tenant) assignments(ctx context.Context, tx pgx.Tx, actor, integration, id string, now time.Time) ([]Agent, error) {
	const visible = ` JOIN runtime_bindings r USING(integration,runtime_id) JOIN integration_tenants i USING(integration)
 WHERE i.tenant=$1 AND ($2 OR r.person=$3) AND NOT r.retired
 AND ($4='' OR (r.integration=$4 AND r.runtime_id=$5))`
	admin := t.IsAdmin(actor)
	rows, err := tx.Query(ctx, `SELECT w.integration,w.runtime_id,r.person,w.scope_hash,w.disabled,r.suspended,w.generation,w.review_due,
 CASE WHEN $4='' THEN (SELECT count(*) FROM approval_requests a WHERE a.integration=w.integration AND a.runtime_id=w.runtime_id AND a.state='pending' AND a.expires_at>$6) ELSE 0 END,
 CASE WHEN $4='' THEN (SELECT count(*) FROM grants g WHERE g.integration=w.integration AND g.runtime_id=w.runtime_id AND g.state='active' AND g.expires_at>$6) ELSE 0 END,
 CASE WHEN $4='' THEN (SELECT jsonb_agg(jsonb_build_object('Type',h.type,'At',h.occurred_at) ORDER BY h.seq DESC) FROM
   (SELECT type,occurred_at,seq FROM audit_events e WHERE e.tenant=$1 AND e.event ? 'requester'
    AND e.event->>'integration'=w.integration AND e.event->>'requester'=w.runtime_id
    AND ($2 OR e.event->>'represented_user'=$3) ORDER BY e.seq DESC LIMIT 8) h) END
 FROM workload_bindings w`+visible+" ORDER BY w.integration,w.runtime_id", t.Slug, admin, actor, integration, id, now)
	if err != nil {
		return nil, err
	}
	agents, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Agent, error) {
		var i, rt, person, hash string
		var a Agent
		if err := row.Scan(&i, &rt, &person, &hash, &a.Disabled, &a.Suspended, &a.Generation, &a.ReviewDue, &a.Pending, &a.Grants, &a.History); err != nil {
			return Agent{}, err
		}
		runtime, ok := t.Runtime(i, rt)
		if !ok || runtime.Workload == nil || runtime.Workload.Hash() != hash || runtime.Person != person {
			return Agent{}, ErrAssignment
		}
		a.Runtime, a.Admin, a.Owner = runtime, admin, actor == person
		return a, nil
	})
	if err != nil || len(agents) == 0 {
		return agents, err
	}
	rows, err = tx.Query(ctx, "SELECT d.* FROM standing_delegations d"+visible+" AND d.tenant=$1 AND d.state IN ('active','proposed')", t.Slug, admin, actor, integration, id)
	if err != nil {
		return nil, err
	}
	records, err := pgx.CollectRows(rows, pgx.RowToStructByName[db.StandingDelegation])
	if err != nil {
		return nil, err
	}
	byRuntime := make(map[[2]string]*Agent, len(agents))
	for i, a := range agents {
		byRuntime[[2]string{a.Integration, a.ID}] = &agents[i]
	}
	for i, d := range records {
		a := byRuntime[[2]string{d.Integration, d.RuntimeID}]
		if a == nil || a.Person == "" || a.Workload.Revision != d.AssignmentRevision || a.Workload.ID != d.BindingID {
			return nil, ErrAssignment
		}
		if d.State == "proposed" {
			a.Proposal = &records[i]
		} else {
			a.Active = &records[i]
		}
	}
	return agents, nil
}
