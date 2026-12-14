package audit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// RetentionPruned is the checkpoint a prune leaves in the chain it shortened.
const RetentionPruned EventType = "retention.pruned"

// RetentionActor is the system actor that prunes.
const RetentionActor = "retention"

// Prune deletes, from the start of each Tenant's chain, the events that
// occurred before the cutoff, and returns how many went. Each Tenant's prune
// first appends a retention.pruned checkpoint naming the last event it
// deletes, so Verify can check the chain from its new start.
//
// Every replica runs it: a Tenant is pruned under a transaction-scoped
// advisory lock, one replica at a time, and what is old is read again under
// the lock, so a second replica finds nothing left to do.
func Prune(ctx context.Context, pool *pgxpool.Pool, before, now time.Time) (int64, error) {
	tenants, err := db.New(pool).AuditTenantsWithEventsBefore(ctx, before)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, tenant := range tenants {
		n, err := pruneTenant(ctx, pool, tenant, before, now)
		if err != nil {
			return total, fmt.Errorf("audit: prune %q: %w", tenant, err)
		}
		total += n
	}
	return total, nil
}

func pruneTenant(ctx context.Context, pool *pgxpool.Pool, tenant string, before, now time.Time) (int64, error) {
	var deleted int64
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if held, err := q.TryLockAuditRetention(ctx, tenant); err != nil || !held {
			return err
		}
		old, err := q.AuditPrunable(ctx, db.AuditPrunableParams{Tenant: tenant, Before: before})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		if err := Append(ctx, q, Event{
			Tenant: tenant, Type: RetentionPruned, OccurredAt: now,
			Actor: Actor{Kind: ActorSystem, ID: RetentionActor},
			Data: map[string]string{
				"through_seq":  strconv.FormatInt(old.Seq, 10),
				"through_hash": hex.EncodeToString(old.Hash),
				"pruned":       strconv.FormatInt(old.Events, 10),
				"before":       before.UTC().Format(time.RFC3339),
			},
		}); err != nil {
			return err
		}
		n, err := q.PruneAuditEvents(ctx, db.PruneAuditEventsParams{Tenant: tenant, Through: old.Seq})
		if err != nil {
			return err
		}
		if n != old.Events {
			return fmt.Errorf("deleted %d events, expected %d", n, old.Events)
		}
		deleted = n
		return nil
	})
	return deleted, err
}
