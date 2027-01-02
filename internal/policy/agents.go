package policy

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Agent is an inspection of one registered Runtime. Keep the summary
// small and leave the detailed event (including its actor) in Activity.
type Agent struct {
	*Runtime
	Admin, Owner, Disabled, Suspended bool
	GateID, ProposedBy, AuthorizedBy  string
	LastVerified                      *struct {
		ID string
		At time.Time
	}
	Generation        int64
	ReviewDue         time.Time
	Proposal, Active  *db.StandingDelegation
	Pending, Grants   int
	Control           *RuntimeControl
	ReviewRules       []ReviewScope
	LastAuthorization *struct {
		ID, Source, Action, Permission, Outcome string
		At                                      time.Time
	}
	History []struct {
		Type string
		At   time.Time
	}
}

func (a Agent) Available() bool { return a.Enabled && !a.Suspended && !a.Disabled }
func (a Agent) Levels() []Permission {
	return []Permission{Read, Write, Destructive}[:a.Workload.Ceiling.Rank()+1]
}
func (a Agent) ActiveLevels() []Permission { return a.Levels()[:Permission(a.Active.Ceiling).Rank()+1] }

func (t *Tenant) Agents(ctx context.Context, pool *pgxpool.Pool, actor, integration, id string, clk clock.Clock) ([]Agent, error) {
	var agents []Agent
	if err := t.ExpireDelegations(ctx, pool, clk.Now()); err != nil {
		return nil, err
	}
	err := store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		viewer, _, err := t.assignmentActor(ctx, tx, actor, false)
		if err != nil {
			return err
		}
		agents, err = viewer.assignments(ctx, tx, actor, integration, id, clk.Now(), true)
		return err
	})
	return agents, err
}

// Batch registration, delegation and consent reads across all visible
// Runtimes. Assignment writers still require a Workload Binding.
func (t *Tenant) assignments(ctx context.Context, tx pgx.Tx, actor, integration, id string, now time.Time, inspect bool) ([]Agent, error) {
	const visible = ` JOIN integration_tenants i USING(integration)
 WHERE i.tenant=$1 AND ($2 OR r.person=$3) AND NOT r.retired
 AND ($4='' OR (r.integration=$4 AND r.runtime_id=$5))`
	admin := t.IsAdmin(actor)
	rows, err := tx.Query(ctx, `SELECT r.integration,r.runtime_id,r.person,coalesce(w.scope_hash,''),
 coalesce(w.disabled,false) OR coalesce(c.disabled,false),r.suspended,coalesce(w.generation,0),coalesce(w.review_due,'epoch'),
 coalesce(c.generation,0),coalesce(c.consent_revision,0),coalesce(c.paused,false),
 CASE WHEN $7 THEN (SELECT jsonb_build_object('ID',a.id,'At',a.created_at)
   FROM approval_requests a JOIN protected_requests p ON p.request_id=a.id
   WHERE a.tenant=$1 AND a.integration=r.integration AND a.runtime_id=r.runtime_id
   AND p.assignment_revision=w.assignment_revision AND p.binding_id=w.binding_id AND p.origin=w.origin
   AND ($2 OR a.represented_user=$3) ORDER BY a.created_at DESC, a.id DESC LIMIT 1) END,
 CASE WHEN $7 THEN (SELECT count(*) FROM approval_requests a
   WHERE a.tenant=$1 AND a.integration=r.integration AND a.runtime_id=r.runtime_id
   AND ($2 OR a.represented_user=$3) AND a.state='pending' AND a.expires_at>$6) ELSE 0 END,
 CASE WHEN $7 THEN (SELECT count(*) FROM grants g
   WHERE g.tenant=$1 AND g.integration=r.integration AND g.runtime_id=r.runtime_id
   AND ($2 OR g.represented_user=$3) AND g.state='active' AND g.expires_at>$6) ELSE 0 END,
 CASE WHEN $7 THEN (SELECT jsonb_agg(jsonb_build_object('Type',h.type,'At',h.occurred_at) ORDER BY h.seq DESC) FROM
   (SELECT type,occurred_at,seq FROM audit_events e WHERE e.tenant=$1 AND e.event ? 'requester'
    AND e.event->>'integration'=r.integration AND e.event->>'requester'=r.runtime_id
    AND ($2 OR e.event->>'represented_user'=$3) ORDER BY e.seq DESC LIMIT 8) h) END,
 CASE WHEN $7 THEN (SELECT jsonb_build_object('ID',a.id,'Source',a.source,'Action',a.action_id,
    'Permission',a.permission,'At',a.authorized_at,'Outcome',coalesce(a.settled_outcome,a.outcome))
   FROM authorizations a LEFT JOIN grants g ON a.operation_key_hash IS NULL AND g.id=a.grant_id
   WHERE a.tenant=$1 AND a.integration=r.integration AND a.runtime_id=r.runtime_id
   AND ($2 OR coalesce(a.represented_user,g.represented_user)=$3)
   ORDER BY a.authorized_at DESC,a.id DESC LIMIT 1) END
 FROM runtime_bindings r LEFT JOIN workload_bindings w USING(integration,runtime_id)
 LEFT JOIN runtime_controls c USING(integration,runtime_id)`+visible+`
 AND ($7 OR w.integration IS NOT NULL) ORDER BY r.integration,r.runtime_id`, t.Slug, admin, actor, integration, id, now, inspect)
	if err != nil {
		return nil, err
	}
	agents, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Agent, error) {
		var i, rt, person, hash string
		var a Agent
		var c RuntimeControl
		if err := row.Scan(&i, &rt, &person, &hash, &a.Disabled, &a.Suspended, &a.Generation, &a.ReviewDue,
			&c.Generation, &c.ConsentRevision, &c.Paused, &a.LastVerified, &a.Pending, &a.Grants, &a.History, &a.LastAuthorization); err != nil {
			return Agent{}, err
		}
		runtime, ok := t.Runtime(i, rt)
		if !ok || (runtime.Workload == nil) != (hash == "") || runtime.Workload != nil && runtime.Workload.Hash() != hash || runtime.Person != person {
			return Agent{}, ErrAssignment
		}
		a.Runtime, a.Admin, a.Owner = runtime, admin, actor == person
		a.GateID = t.integrations[i].GateID
		if inspect {
			a.ReviewRules = t.reviewScopes(runtime)
			if c.Generation != 0 {
				c.Runtime, c.Admin, c.Owner = runtime, admin, a.Owner
				c.Disabled, c.Suspended = a.Disabled, a.Suspended
				a.Control = &c
			}
		}
		return a, nil
	})
	if err != nil || len(agents) == 0 {
		return agents, err
	}
	rows, err = tx.Query(ctx, `SELECT d.*,
   (SELECT handle FROM people WHERE person_id=d.administrator AND tenant=d.tenant) AS authorized_by
 FROM standing_delegations d JOIN runtime_bindings r USING(integration,runtime_id)`+visible+" AND d.tenant=$1 AND d.state IN ('active','proposed')", t.Slug, admin, actor, integration, id)
	if err != nil {
		return nil, err
	}
	type authorization struct {
		db.StandingDelegation
		AuthorizedBy string `db:"authorized_by"`
	}
	records, err := pgx.CollectRows(rows, pgx.RowToStructByName[authorization])
	if err != nil {
		return nil, err
	}
	byRuntime := make(map[[2]string]*Agent, len(agents))
	for i, a := range agents {
		byRuntime[[2]string{a.Integration, a.ID}] = &agents[i]
	}
	for i, d := range records {
		a := byRuntime[[2]string{d.Integration, d.RuntimeID}]
		if a == nil || a.Workload == nil || a.Person == "" || a.Workload.Revision != d.AssignmentRevision || a.Workload.ID != d.BindingID {
			return nil, ErrAssignment
		}
		if d.State == "proposed" {
			a.Proposal, a.ProposedBy = &records[i].StandingDelegation, d.AuthorizedBy
		} else {
			a.Active, a.AuthorizedBy = &records[i].StandingDelegation, d.AuthorizedBy
		}
	}
	if !inspect {
		return agents, nil
	}
	var personal bool
	for _, a := range agents {
		if c := a.Control; c != nil {
			c.setRequest(a, now)
			t.setOptions(c)
			personal = personal || a.Person != ""
		}
	}
	if !personal {
		return agents, nil
	}
	rows, err = tx.Query(ctx, `SELECT d.* FROM direct_consents d
 JOIN runtime_bindings r USING(integration,runtime_id) JOIN people p ON p.person_id=d.person_id AND p.tenant=d.tenant`+visible+`
 AND d.tenant=$1 AND p.handle=r.person AND d.withdrawn_at IS NULL AND d.expires_at>$6
 ORDER BY d.connection_id,d.account_id,d.action_id,d.permission`, t.Slug, admin, actor, integration, id, now)
	if err != nil {
		return nil, err
	}
	consents, err := pgx.CollectRows(rows, pgx.RowToStructByName[db.DirectConsent])
	if err != nil {
		return nil, err
	}
	for _, d := range consents {
		if a := byRuntime[[2]string{d.Integration, d.RuntimeID}]; a != nil && a.Control != nil {
			a.Control.Direct = append(a.Control.Direct, d)
		}
	}
	return agents, nil
}

// ReviewScope summarizes applicable review and denial selectors. It is
// never a promise that an action will pass registration or live checks.
type ReviewScope struct {
	Connections, Actions []string
	Permissions          []Permission
	Unlisted, Deny       bool
}

func (t *Tenant) reviewScopes(rt *Runtime) []ReviewScope {
	var scopes []ReviewScope
	matches := func(values []string, actual string) bool { return len(values) == 0 || slices.Contains(values, actual) }
	add := func(r rule, unlisted bool) {
		m := r.match
		if !matches(m.integration, rt.Integration) || !matches(m.runtime, rt.ID) || !matches(m.representedUser, rt.Person) {
			return
		}
		if b := rt.Workload; b != nil {
			if !matches(m.connection, b.Route) {
				return
			}
			m.connection = []string{b.Route}
			var actions []string
			for _, a := range b.Actions {
				if len(m.action) == 0 || slices.ContainsFunc(m.action, func(pattern string) bool { return actionMatches(pattern, a) }) {
					actions = append(actions, a)
				}
			}
			if len(actions) == 0 {
				return
			}
			m.action = actions
		}
		scopes = append(scopes, ReviewScope{Connections: m.connection, Actions: m.action, Permissions: m.permission, Unlisted: unlisted, Deny: r.deny})
	}
	if t.exactRules == nil {
		for _, r := range t.rules {
			add(r, false)
		}
	} else {
		for _, r := range t.exactRules {
			if r.approval != noReview {
				add(r.rule, r.approval == reviewUnlisted)
			}
		}
	}
	return scopes
}
