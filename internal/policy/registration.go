package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// CurrentRegistration holds the shared lock until the caller commits. A
// stale replica cannot act between a revision check and a lifecycle change.
func (t *Tenant) CurrentRegistration(ctx context.Context, q *db.Queries) (bool, error) {
	return q.CurrentRegistration(ctx, db.CurrentRegistrationParams{Tenant: t.Slug, Revision: t.RuntimeRevision, Version: t.version.Number})
}

// LockRegistration serializes containment with every reader of the current
// registration, including a reader that is about to claim or recover work.
func (t *Tenant) LockRegistration(ctx context.Context, tx pgx.Tx) (bool, error) {
	var current bool
	err := tx.QueryRow(ctx, "SELECT revision=$2 AND (operation_policy IS NULL OR operation_policy=$3) FROM runtime_sets WHERE tenant=$1 FOR UPDATE", t.Slug, t.RuntimeRevision, t.version.Number).Scan(&current)
	return current, err
}

type binding struct {
	Integration, RuntimeID, Person string
	Enabled                        bool
	Credentials                    []string
	Assignment                     int64
	WorkloadHash                   string
	Origin, BindingID              string
}

func conflict(message string) error { return registrationError{errors.New(message)} }

// Call under LockPolicyTenant. The document number can go backwards, the
// registration revision cannot. An identical snapshot can load on any replica.
func (t *Tenant) reconcile(ctx context.Context, tx pgx.Tx, now time.Time) error {
	fingerprint, err := t.registrationHash()
	if err != nil {
		return err
	}
	if err := t.protectIntegrations(ctx, tx); err != nil {
		return err
	}
	var rev int64
	var previous string
	err = tx.QueryRow(ctx, "SELECT revision, fingerprint FROM runtime_sets WHERE tenant=$1 FOR UPDATE", t.Slug).Scan(&rev, &previous)
	fresh := errors.Is(err, pgx.ErrNoRows)
	if !fresh {
		if err != nil {
			return err
		}
		if rev == 0 && previous != t.version.Hash {
			return conflict("existing installation requires verified runtime adopt before serving")
		}
		if rev > t.RuntimeRevision || rev == t.RuntimeRevision && previous != fingerprint {
			return conflict("stale or conflicting runtime_revision")
		}
		if rev == t.RuntimeRevision {
			return t.limitDelegations(ctx, tx, now)
		}
	}
	rows, err := tx.Query(ctx, `SELECT b.integration,b.runtime_id,b.person,b.enabled,
 ARRAY(SELECT credential_id FROM runtime_credentials c WHERE c.integration=b.integration AND c.runtime_id=b.runtime_id AND NOT c.retired ORDER BY credential_id), coalesce(w.assignment_revision,0),coalesce(w.scope_hash,''),coalesce(w.origin,''),coalesce(w.binding_id,'')
 FROM runtime_bindings b LEFT JOIN workload_bindings w USING(integration,runtime_id) JOIN integration_tenants i USING(integration)
 WHERE i.tenant=$1 AND NOT b.retired ORDER BY b.integration,b.runtime_id`, t.Slug)
	if err != nil {
		return err
	}
	old, err := pgx.CollectRows(rows, pgx.RowToStructByPos[binding])
	if err != nil {
		return err
	}
	if !fresh && rev == 0 {
		if err := t.verifyBaseline(ctx, tx); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO runtime_sets VALUES ($1,$2,$3) ON CONFLICT(tenant)
 DO UPDATE SET revision=excluded.revision,fingerprint=excluded.fingerprint`, t.Slug, t.RuntimeRevision, fingerprint)
	if err != nil {
		return err
	}

	actor := audit.Actor{Kind: audit.ActorSystem, ID: "policy"}
	var events []audit.Event
	seen := map[[2]string]bool{}
	for _, b := range old {
		seen[[2]string{b.Integration, b.RuntimeID}] = true
		rt, _ := t.Runtime(b.Integration, b.RuntimeID)
		reason := ""
		if rt != nil && rt.Workload != nil && b.Assignment > 0 && (rt.Person != b.Person || rt.Workload.Hash() != b.WorkloadHash) && rt.Workload.Revision <= b.Assignment {
			return conflict("changed workload or Person requires a higher assignment_revision")
		}
		switch {
		case rt == nil:
			reason = "The Runtime is no longer registered to the Integration."
		case rt.Workload != nil && b.WorkloadHash != rt.Workload.Hash():
			reason = "The workload assignment changed."
		case rt.Person != b.Person:
			reason = "The Runtime's Represented User changed."
		case b.Enabled && !rt.Enabled:
			reason = "The Runtime is disabled."
		}
		if reason != "" {
			changes, err := endAccess(ctx, tx, t.Slug, b.Integration, b.RuntimeID, actor, reason, now, &t.version.Number)
			if err != nil {
				return err
			}
			events = append(events, changes...)
		}
		if err := replaceBinding(ctx, tx, b, rt, now); err != nil {
			return err
		}
		events = append(events, t.registrationEvent(b, rt, reason, now))
	}
	for _, integration := range sortedKeys(t.runtimes) {
		for _, id := range sortedKeys(t.runtimes[integration]) {
			if seen[[2]string{integration, id}] {
				continue
			}
			rt := t.runtimes[integration][id]
			b := binding{Integration: integration, RuntimeID: id}
			result, err := tx.Exec(ctx, `INSERT INTO runtime_bindings(integration,runtime_id,person,enabled)
 VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, integration, id, rt.Person, rt.Enabled)
			if err != nil {
				return err
			}
			if result.RowsAffected() == 0 {
				return conflict("retired Runtime IDs cannot be reused")
			}
			if err := replaceBinding(ctx, tx, b, rt, now); err != nil {
				return err
			}
			// Initial registrations are recorded by policy.loaded and its immutable document.
			if !fresh {
				events = append(events, t.registrationEvent(b, rt, "registered", now))
			}
		}
	}
	if err := t.limitDelegations(ctx, tx, now); err != nil {
		return err
	}
	return appendLifecycle(ctx, tx, events)
}

// An upgrade can preserve live work only under the same verified assignment.
func (t *Tenant) verifyBaseline(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT integration,runtime_id,coalesce(represented_user,'') FROM grants WHERE tenant=$1 AND state='active'
 UNION SELECT integration,runtime_id,coalesce(represented_user,'') FROM approval_requests WHERE tenant=$1 AND state='pending'`, t.Slug)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var i, r, p string
		if err := rows.Scan(&i, &r, &p); err != nil {
			return err
		}
		rt, ok := t.Runtime(i, r)
		if !ok || !rt.Enabled || rt.Person != p {
			return conflict("ambiguous active assignment during Runtime migration")
		}
	}
	return rows.Err()
}

func replaceBinding(ctx context.Context, tx pgx.Tx, b binding, rt *Runtime, now time.Time) error {
	i, id := b.Integration, b.RuntimeID
	if rt == nil {
		if _, err := tx.Exec(ctx, "UPDATE runtime_bindings SET retired=true, enabled=false WHERE integration=$1 AND runtime_id=$2", i, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE runtime_credentials SET retired=true WHERE integration=$1 AND runtime_id=$2", i, id)
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE runtime_bindings SET person=$3,enabled=$4 WHERE integration=$1 AND runtime_id=$2", i, id, rt.Person, rt.Enabled); err != nil {
		return err
	}
	if w := rt.Workload; w != nil && b.Assignment > 0 {
		if b.Person != rt.Person && (b.Origin == w.Origin || b.BindingID == w.ID) {
			return conflict("reassignment requires a fresh SPIFFE ID and binding ID")
		}
		if b.Origin != w.Origin || b.BindingID != w.ID {
			if _, err := tx.Exec(ctx, `INSERT INTO replaced_workloads(integration,runtime_id,assignment_revision,origin,binding_id)
   VALUES($1,$2,$3,NULLIF($4::text,$5),NULLIF($6::text,$7))`, i, id, b.Assignment, b.Origin, w.Origin, b.BindingID, w.ID); err != nil {
				return err
			}
		}
	}
	if err := saveWorkload(ctx, tx, rt); err != nil {
		return err
	}
	for _, c := range b.Credentials {
		if !slices.Contains(rt.CredentialIDs, c) {
			if _, err := tx.Exec(ctx, "UPDATE runtime_credentials SET retired=true WHERE credential_id=$1", c); err != nil {
				return err
			}
		} else if b.Person != rt.Person {
			return conflict("reassignment requires fresh credentials")
		}
	}
	// During overlap the second credential is the outgoing one. A revision
	// cannot extend its deadline or promote it back to the primary slot.
	for position, c := range rt.CredentialIDs {
		if position == 1 && !slices.Contains(b.Credentials, c) {
			return conflict("overlap requires the preceding credential as the second ID")
		}
		if !slices.Contains(b.Credentials, c) {
			tag, err := tx.Exec(ctx, `INSERT INTO runtime_credentials(credential_id,integration,runtime_id)
 VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, c, i, id)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return conflict("credential ID already registered or retired")
			}
		}
		if position == 1 {
			if _, err := tx.Exec(ctx, "UPDATE runtime_credentials SET expires_at=coalesce(expires_at,$2) WHERE credential_id=$1", c, now.Add(time.Hour)); err != nil {
				return err
			}
		} else {
			var outgoing bool
			if err := tx.QueryRow(ctx, "SELECT expires_at IS NOT NULL FROM runtime_credentials WHERE credential_id=$1", c).Scan(&outgoing); err != nil {
				return err
			}
			if outgoing {
				return conflict("outgoing credential cannot become primary")
			}
		}
	}
	return nil
}

func (t *Tenant) registrationEvent(b binding, rt *Runtime, reason string, now time.Time) audit.Event {
	data := map[string]string{"revision": strconv.FormatInt(t.RuntimeRevision, 10), "hash": t.version.Hash, "source": t.version.Source, "previous_person": b.Person, "previous_credentials": strings.Join(b.Credentials, ",")}
	ev := audit.Event{Type: audit.RuntimeChanged, Actor: audit.Actor{Kind: audit.ActorSystem, ID: "policy"}, Tenant: t.Slug, OccurredAt: now, Integration: b.Integration, Requester: b.RuntimeID, PolicyVersion: &t.version.Number, Reason: reason, Data: data}
	if rt != nil {
		ev.RepresentedUser = rt.Person
		if rt.Workload != nil {
			data["binding_id"] = rt.Workload.ID
			data["assignment_revision"] = strconv.FormatInt(rt.Workload.Revision, 10)
		}
		data["credentials"] = strings.Join(rt.CredentialIDs, ",")
		data["enabled"] = strconv.FormatBool(rt.Enabled)
	}
	return ev
}

// Settle pending rows before revoking Grants. A concurrent Decision either
// sees cancellation or commits first and its new Grant is revoked here.
func endAccess(ctx context.Context, tx pgx.Tx, tenant, i, id string, actor audit.Actor, reason string, now time.Time, version *int64) ([]audit.Event, error) {
	base := audit.Event{Tenant: tenant, OccurredAt: now, Integration: i, Requester: id, Actor: actor, Reason: reason, PolicyVersion: version}
	events, err := withdrawDelegations(ctx, tx, base)
	if err != nil {
		return nil, err
	}
	changes, err := endAuthority(ctx, tx, base, false, nil)
	return append(events, changes...), err
}

// End personal authority along with work that leaves the assignment.
// Pause calls endWork directly so that it preserves valid agreements.
func endAuthority(ctx context.Context, tx pgx.Tx, base audit.Event, expire bool, keep *db.StandingDelegation) ([]audit.Event, error) {
	if err := endDirectScope(ctx, tx, base, keep); err != nil {
		return nil, err
	}
	return endWork(ctx, tx, base, expire, keep)
}

// keep is the reduced Scope, or nil when the whole assignment ends.
func endWork(ctx context.Context, tx pgx.Tx, base audit.Event, expire bool, keep *db.StandingDelegation) ([]audit.Event, error) {
	q := db.New(tx)
	i, id, now := base.Integration, base.Requester, base.OccurredAt
	actions, levels := []string{}, []string{}
	if keep != nil {
		actions = keep.Actions
		levels = []string{"read", "write", "destructive"}[:Permission(keep.Ceiling).Rank()+1]
	}
	requests, err := q.CancelRuntimeRequests(ctx, db.CancelRuntimeRequestsParams{Integration: i, RuntimeID: id, Now: now, Reason: base.Reason, KeepActions: actions, KeepLevels: levels})
	if err != nil {
		return nil, err
	}
	grants, err := q.EndRuntimeGrants(ctx, db.EndRuntimeGrantsParams{Integration: i, RuntimeID: id, Now: now, Expire: expire, KeepActions: actions, KeepLevels: levels})
	if err != nil {
		return nil, err
	}
	events, err := blockWork(ctx, tx, base, actions, levels, nil)
	if err != nil {
		return nil, err
	}
	for _, r := range requests {
		e := base
		e.Type = audit.ApprovalRequestCancelled
		e.ApprovalRequestID = &r.ID
		if r.RepresentedUser != nil {
			e.RepresentedUser = *r.RepresentedUser
		}
		events = append(events, e)
	}
	for _, g := range grants {
		e := base
		e.Type = audit.GrantRevoked
		if expire {
			e.Type = audit.GrantExpired
		}
		e.ApprovalRequestID = &g.ApprovalRequestID
		e.GrantID = &g.ID
		if g.RepresentedUser != nil {
			e.RepresentedUser = *g.RepresentedUser
		}
		events = append(events, e)
	}
	return events, nil
}

// Preserve the report window and settlement history of dispatched writes.
func blockWork(ctx context.Context, tx pgx.Tx, base audit.Event, actions, levels []string, consent *uuid.UUID) ([]audit.Event, error) {
	closed, err := db.New(tx).BlockRuntimeWork(ctx, db.BlockRuntimeWorkParams{
		Integration: base.Integration, RuntimeID: base.Requester, Now: base.OccurredAt,
		KeepActions: actions, KeepLevels: levels, ConsentID: consent,
	})
	if err != nil {
		return nil, err
	}
	return audit.CancelledDispatches(closed, base), nil
}

func appendLifecycle(ctx context.Context, tx pgx.Tx, events []audit.Event) error {
	for _, e := range events {
		if err := audit.Append(ctx, db.New(tx), e); err != nil {
			return fmt.Errorf("record Runtime lifecycle: %w", err)
		}
	}
	return nil
}
