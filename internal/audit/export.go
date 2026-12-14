package audit

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// exportBatch is how many events one pass copies at most.
const exportBatch = 500

// Export copies the trail to w until ctx ends: each committed event once, as
// a JSON line tagged "audit": true, in each Tenant's chain order. Of the
// replicas exporting, one holds the copy at a time; the others wait to take
// over. It starts where the last copy ended, or at the start of the trail.
// The copy is never the trail itself (ADR-0004): a crash can repeat a line,
// and the table stays authoritative.
func Export(ctx context.Context, pool *pgxpool.Pool, w io.Writer, poll time.Duration, log *slog.Logger) {
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		if err := exportWhileHeld(ctx, pool, w, tick.C); err != nil && ctx.Err() == nil {
			log.Error("audit stdout copy failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// exportWhileHeld takes the copy if no other replica holds it, and copies
// on each tick until ctx ends or a copy fails.
func exportWhileHeld(ctx context.Context, pool *pgxpool.Pool, w io.Writer, tick <-chan time.Time) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	q := db.New(conn)
	held, err := q.TryLockAuditExport(ctx)
	if err != nil || !held {
		return err
	}
	defer func() {
		// The lock is the session's: release it before the pool reuses the
		// connection, even when ctx has ended.
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := q.UnlockAuditExport(unlockCtx); err != nil {
			conn.Conn().Close(unlockCtx) //nolint:errcheck,gosec // dropping the session drops its lock
		}
	}()
	for {
		if err := exportBatchTo(ctx, q, w); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick:
		}
	}
}

// exportBatchTo copies the events not yet copied, recording how far it got.
func exportBatchTo(ctx context.Context, q *db.Queries, w io.Writer) error {
	for {
		rows, err := q.AuditEventsToExport(ctx, exportBatch)
		if err != nil {
			return err
		}
		heads := map[string]int64{}
		for _, row := range rows {
			if _, err := fmt.Fprintf(w, "{\"audit\":true,%s\n", row.Event[1:]); err != nil {
				return err
			}
			heads[row.Tenant] = row.Seq
		}
		for tenant, seq := range heads {
			if err := q.AdvanceAuditExport(ctx, db.AdvanceAuditExportParams{Tenant: tenant, Seq: seq}); err != nil {
				return err
			}
		}
		if len(rows) < exportBatch {
			return nil
		}
	}
}
