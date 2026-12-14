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

// copyBatch is how many events of a Tenant one pass copies at most.
const copyBatch = 500

// CopyToStdout copies the Audit Trail to w until ctx ends: each committed event once, as
// a JSON line tagged "audit": true, in each Tenant's chain order. Of the
// replicas exporting, one holds the copy at a time; the others wait to take
// over. It starts where the last copy ended, or at the start of the trail.
// The copy is never the trail itself (ADR-0004): a crash can repeat a line,
// and the table stays authoritative.
func CopyToStdout(ctx context.Context, pool *pgxpool.Pool, w io.Writer, poll time.Duration, log *slog.Logger) {
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		if err := copyWhileHeld(ctx, pool, w, tick.C); err != nil && ctx.Err() == nil {
			log.Error("audit stdout copy failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// copyWhileHeld takes the copy if no other replica holds it, and copies
// on each tick until ctx ends or a copy fails.
func copyWhileHeld(ctx context.Context, pool *pgxpool.Pool, w io.Writer, tick <-chan time.Time) error {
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
		if err := copyNew(ctx, q, w); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick:
		}
	}
}

// copyNew copies, Tenant by Tenant, the events not yet copied, recording
// how far it got. Appends commit in seq order per Tenant, so none is passed
// over.
func copyNew(ctx context.Context, q *db.Queries, w io.Writer) error {
	tenants, err := q.AuditTenants(ctx)
	if err != nil {
		return err
	}
	cursors, err := q.AuditExportCursors(ctx)
	if err != nil {
		return err
	}
	copied := map[string]int64{}
	for _, c := range cursors {
		copied[c.Tenant] = c.Seq
	}
	for _, tenant := range tenants {
		for {
			rows, err := q.AuditEventsAfter(ctx, db.AuditEventsAfterParams{Tenant: tenant, After: copied[tenant], Max: copyBatch})
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				break
			}
			for _, row := range rows {
				if _, err := fmt.Fprintf(w, "{\"audit\":true,%s\n", row.Event[1:]); err != nil {
					return err
				}
			}
			copied[tenant] = rows[len(rows)-1].Seq
			if err := q.AdvanceAuditExport(ctx, db.AdvanceAuditExportParams{Tenant: tenant, Seq: copied[tenant]}); err != nil {
				return err
			}
			if len(rows) < copyBatch {
				break
			}
		}
	}
	return nil
}
