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

	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// RetentionPruned is the Checkpoint a prune leaves in the chain it shortened.
const RetentionPruned EventType = "retention.pruned"

// RetentionActor is the system actor that prunes.
const RetentionActor = "retention"

// A Checkpoint's data: the last event pruned, and how many went. The
// database's prune_audit_events reads through_seq too.
const (
	checkpointThroughSeq  = "through_seq"
	checkpointThroughHash = "through_hash"
	checkpointPruned      = "pruned"
	checkpointBefore      = "before"
)

// Prune deletes, from the start of each Tenant's chain, the events that
// occurred more than retention ago, and returns how many went. Each
// Tenant's prune first appends a retention.pruned Checkpoint naming the last
// event it deletes, so Verify can check the chain from its new start.
//
// With copiedOnly, as when this replica copies the trail to stdout, events
// not yet copied are kept until they are.
//
// Retention is counted back from the earlier of now and the database's own
// clock, which prune_audit_events checks against, so a service clock running
// ahead never asks for more than the database allows. A Tenant that fails
// does not stop the others.
//
// Every replica runs it: a Tenant is pruned under a transaction-scoped
// advisory lock, one replica at a time, and what is old is read again under
// the lock, so a second replica finds nothing left to do.
func Prune(ctx context.Context, pool *pgxpool.Pool, now time.Time, retention time.Duration, copiedOnly bool) (int64, error) {
	q := db.New(pool)
	dbNow, err := q.DatabaseNow(ctx)
	if err != nil {
		return 0, err
	}
	if dbNow.Before(now) {
		now = dbNow
	}
	before := now.Add(-retention)
	tenants, err := q.AuditTenants(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	var errs []error
	for _, tenant := range tenants {
		n, err := pruneTenant(ctx, pool, tenant, before, now, copiedOnly)
		if err != nil {
			errs = append(errs, fmt.Errorf("audit: prune %q: %w", tenant, err))
		}
		total += n
	}
	return total, errors.Join(errs...)
}

// pruneTenant appends the Checkpoint before deleting, against the repo's
// rule of locking rows before the first Append. Nothing else ever locks an
// audit event, and a second prune of the Tenant is kept out by the advisory
// lock, so the delete cannot wait on anyone holding the chain's lock.
func pruneTenant(ctx context.Context, pool *pgxpool.Pool, tenant string, before, now time.Time, copiedOnly bool) (int64, error) {
	var deleted int64
	err := store.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if held, err := q.TryLockAuditRetention(ctx, tenant); err != nil || !held {
			return err
		}
		old, err := q.AuditPrunable(ctx, db.AuditPrunableParams{Tenant: tenant, Before: before, CopiedOnly: copiedOnly})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		if err := Append(ctx, q, Event{
			Tenant: tenant, Type: RetentionPruned, OccurredAt: now,
			Actor: Actor{Kind: ActorSystem, ID: RetentionActor},
			Data: map[string]string{
				checkpointThroughSeq:  strconv.FormatInt(old.Seq, 10),
				checkpointThroughHash: hex.EncodeToString(old.Hash),
				checkpointPruned:      strconv.FormatInt(old.Events, 10),
				checkpointBefore:      before.UTC().Format(time.RFC3339),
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
