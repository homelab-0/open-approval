package policy

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Called by every registration change, compromise and Identity Recovery.
// endAccess also invalidates the work, including work without a Delegation.
func withdrawDelegations(ctx context.Context, tx pgx.Tx, base audit.Event) ([]audit.Event, error) {
	tag, err := tx.Exec(ctx, "UPDATE workload_bindings SET generation=generation+1 WHERE integration=$1 AND runtime_id=$2", base.Integration, base.Requester)
	if err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	rows, err := tx.Query(ctx, `UPDATE standing_delegations SET state='revoked' WHERE integration=$1 AND runtime_id=$2
  AND state IN ('active','proposed') RETURNING *`, base.Integration, base.Requester)
	if err != nil {
		return nil, err
	}
	ds, err := pgx.CollectRows(rows, pgx.RowToStructByName[db.StandingDelegation])
	if err != nil {
		return nil, err
	}
	var events []audit.Event
	for _, d := range ds {
		ev := base
		ev.Type = audit.DelegationRevoked
		if err := tx.QueryRow(ctx, "SELECT handle FROM people WHERE person_id=$1", d.PersonID).Scan(&ev.RepresentedUser); err != nil {
			return nil, err
		}
		describeDelegation(&ev, &d)
		events = append(events, ev)
	}
	return events, nil
}

func (s *Set) ExpireDelegations(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	for _, t := range s.tenants {
		if err := t.ExpireDelegations(ctx, pool, now); err != nil {
			return err
		}
	}
	return nil
}

// Expiry isn't dependent on the sweep for enforcement. Match the same
// strict boundaries used by admission and Decisions, and take the writer
// lock only if there is something to end.
func (t *Tenant) ExpireDelegations(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	if t.protectedRules == "" {
		return nil
	}
	const due = ` FROM standing_delegations d JOIN workload_bindings w USING(integration,runtime_id)
 WHERE d.tenant=$1 AND d.state IN ('active','proposed') AND (d.expires_at<=$2 OR w.review_due<=$2)`
	var anyDue bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+due+")", t.Slug, now).Scan(&anyDue); err != nil || !anyDue {
		return err
	}
	return store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var current bool
		if err := tx.QueryRow(ctx, "SELECT revision=$2 FROM runtime_sets WHERE tenant=$1 FOR UPDATE", t.Slug, t.RuntimeRevision).Scan(&current); err != nil || !current {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT d.*"+due+" ORDER BY d.id", t.Slug, now)
		if err != nil {
			return err
		}
		ds, err := pgx.CollectRows(rows, pgx.RowToStructByName[db.StandingDelegation])
		if err != nil {
			return err
		}
		for _, d := range ds {
			rt, ok := t.Runtime(d.Integration, d.RuntimeID)
			if !ok {
				return ErrAssignment
			}
			base := audit.Event{Tenant: t.Slug, Integration: d.Integration, Requester: d.RuntimeID, RepresentedUser: rt.Person, Actor: audit.Actor{Kind: audit.ActorSystem, ID: "expiry"}, OccurredAt: now, PolicyVersion: &t.version.Number}
			state := "expired"
			if d.ExpiresAt == nil || now.Before(*d.ExpiresAt) {
				state = "revoked"
				base.Reason = "Assignment review overdue."
			}
			if err := closeDelegation(ctx, tx, base, &d, state); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE workload_bindings SET generation=generation+1 WHERE integration=$1 AND runtime_id=$2", d.Integration, d.RuntimeID); err != nil {
				return err
			}
		}
		return nil
	})
}

// Reconciliation holds the exclusive Tenant lock. Persist tighter deadlines
// and separation requirements so a later Policy relaxation can't undo them.
func (t *Tenant) limitDelegations(ctx context.Context, tx pgx.Tx, now time.Time) error {
	if t.protectedRules == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE workload_bindings w SET reviewed_at=coalesce(reviewed_at,$2),
 review_due=least(review_due,coalesce(reviewed_at,$2::timestamptz)+$3*interval '24 hours')
 FROM integration_tenants i WHERE i.integration=w.integration AND i.tenant=$1
 AND (review_due IS NULL OR review_due>reviewed_at+$3*interval '24 hours')`, t.Slug, now, t.Delegation.ReviewDays)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT * FROM standing_delegations WHERE tenant=$1 AND state IN ('active','proposed')
 AND (($2 AND person_id=administrator) OR (state='proposed' AND days>$3)
 OR (state='active' AND expires_at>accepted_at+$3::int*interval '24 hours')) ORDER BY id`, t.Slug, t.Delegation.SeparateAdministrator, t.Delegation.MaxStandingDays)
	if err != nil {
		return err
	}
	ds, err := pgx.CollectRows(rows, pgx.RowToStructByName[db.StandingDelegation])
	if err != nil {
		return err
	}
	for _, d := range ds {
		rt, ok := t.Runtime(d.Integration, d.RuntimeID)
		if !ok {
			return ErrAssignment
		}
		ev := audit.Event{Tenant: t.Slug, Integration: d.Integration, Requester: d.RuntimeID, RepresentedUser: rt.Person, Actor: audit.Actor{Kind: audit.ActorSystem, ID: "policy"}, OccurredAt: now, PolicyVersion: &t.version.Number, Reason: "Tenant Policy tightened the delegation limits."}
		if d.State == "proposed" || t.Delegation.SeparateAdministrator && d.PersonID == d.Administrator {
			if err := closeDelegation(ctx, tx, ev, &d, "revoked"); err != nil {
				return err
			}
			continue
		}
		end := d.AcceptedAt.Add(day * time.Duration(t.Delegation.MaxStandingDays))
		d.ExpiresAt = &end
		if _, err := tx.Exec(ctx, "UPDATE standing_delegations SET expires_at=$2 WHERE id=$1", d.ID, end); err != nil {
			return err
		}
		ev.Type = audit.DelegationNarrowed
		describeDelegation(&ev, &d)
		if err := audit.Append(ctx, db.New(tx), ev); err != nil {
			return err
		}
	}
	return nil
}
