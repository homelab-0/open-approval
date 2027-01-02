package policy

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/store/db"
)

func bindingHash(issuer, subject string) string {
	return hashOf([]byte(hashOf([]byte(issuer)) + hashOf([]byte(subject))))
}

func (p Person) binding() string { return bindingHash(p.Issuer, p.Subject) }

// reconcilePeople runs after Runtime reconciliation in the same transaction,
// with runtime_sets locked exclusively. A handle always refers to the same
// Person. Only an operator can change the binding behind that handle.
func (t *Tenant) reconcilePeople(ctx context.Context, tx pgx.Tx, issuer string) error {
	var expected string
	err := tx.QueryRow(ctx, "SELECT approved FROM identity_baselines WHERE tenant=$1", t.Slug).Scan(&expected)
	upgrading := err == nil
	if upgrading {
		if expected != bindingHash(issuer, t.version.Hash) {
			return conflict("existing installation requires identity adopt for the verified Policy and issuer")
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	handles := sortedKeys(t.people)
	for _, h := range handles {
		p := t.people[h]
		var id, current string
		err := tx.QueryRow(ctx, "SELECT person_id::text,binding FROM people WHERE tenant=$1 AND handle=$2", t.Slug, h).Scan(&id, &current)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			err = tx.QueryRow(ctx, `INSERT INTO people(tenant,handle,binding) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING person_id::text`, t.Slug, h, p.binding()).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return conflict("identity already assigned")
			}
			if err != nil {
				return err
			}
			if err := reserveIdentity(ctx, tx, id, p.binding()); err != nil {
				return err
			}
		case err != nil:
			return err
		case current != p.binding():
			return conflict("identity change requires operator recovery")
		default:
			if _, err := tx.Exec(ctx, "UPDATE people SET member=true WHERE person_id=$1 AND NOT member", id); err != nil {
				return err
			}
		}
		if upgrading {
			if _, err := tx.Exec(ctx, "UPDATE sessions SET person_id=$1 WHERE issuer=$2 AND subject=$3 AND person_id IS NULL", id, p.Issuer, p.Subject); err != nil {
				return err
			}
		}
	}
	rows, err := tx.Query(ctx, `UPDATE people SET member=false,revision=revision+1 WHERE tenant=$1 AND member AND NOT(handle=ANY($2::text[])) RETURNING person_id::text,suspended`, t.Slug, handles)
	if err != nil {
		return err
	}
	removed, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
		var id string
		var suspended bool
		if err := r.Scan(&id, &suspended); err != nil {
			return "", err
		}
		if suspended {
			return "", conflict("finish suspended recovery before removing membership")
		}
		return id, nil
	})
	if err != nil {
		return err
	}
	for _, id := range removed {
		if err := endSessions(ctx, tx, id); err != nil {
			return err
		}
	}
	if upgrading {
		_, err = tx.Exec(ctx, "DELETE FROM identity_baselines WHERE tenant=$1", t.Slug)
	}
	return err
}

func reserveIdentity(ctx context.Context, tx pgx.Tx, id, key string) error {
	result, err := tx.Exec(ctx, "INSERT INTO identity_history(binding,person_id) VALUES($1,$2) ON CONFLICT DO NOTHING", key, id)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return conflict("identity already reserved")
	}
	return nil
}

// Deleting a session also removes any unfinished channel links.
func endSessions(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, "DELETE FROM sessions WHERE person_id=$1", id)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE linked_accounts a SET revoked_at=now() FROM people p
 WHERE p.person_id=$1 AND a.tenant=p.tenant AND a.person=p.handle AND a.revoked_at IS NULL`, id)
	return err
}

// CurrentPerson checks the effective binding on this replica against the
// durable one, even if the local Policy hasn't reloaded yet.
func (t *Tenant) CurrentPerson(ctx context.Context, q *db.Queries, handle string) (uuid.UUID, bool, error) {
	p, ok := t.people[handle]
	if !ok {
		return uuid.Nil, false, nil
	}
	id, err := q.CurrentPerson(ctx, db.CurrentPersonParams{Tenant: t.Slug, Handle: handle, Binding: p.binding()})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	return id, err == nil, err
}

// CurrentViewer checks membership and registration in a read-only snapshot.
func (t *Tenant) CurrentViewer(ctx context.Context, q *db.Queries, handle string) (bool, error) {
	p, ok := t.people[handle]
	if !ok {
		return false, nil
	}
	return q.CurrentViewer(ctx, db.CurrentViewerParams{Tenant: t.Slug, Handle: handle, Binding: p.binding(), Revision: t.RuntimeRevision, Version: t.version.Number})
}

func (t *Tenant) RuntimeAvailable(ctx context.Context, q *db.Queries, integration, id string) (bool, error) {
	rt, ok := t.Runtime(integration, id)
	if !ok {
		return false, nil
	}
	if blocked, err := q.RuntimeBlocked(ctx, db.RuntimeBlockedParams{Integration: integration, RuntimeID: id}); err != nil || blocked {
		return false, err
	}
	if rt.Person == "" {
		return true, nil
	}
	_, active, err := t.CurrentPerson(ctx, q, rt.Person)
	return active, err
}
