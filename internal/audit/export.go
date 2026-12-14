package audit

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// exportBatch is how many events one query reads.
const exportBatch = 1000

// ExportNDJSON writes the Tenant's events that occurred in [since, until),
// either bound zero for none, in chain order, one per line. Each line is the
// event in the canonical form its hash covers: hash = SHA-256(prev_hash ||
// line).
func ExportNDJSON(ctx context.Context, q *db.Queries, tenant string, since, until time.Time, w io.Writer) error {
	var after int64
	for {
		rows, err := q.ExportEvents(ctx, db.ExportEventsParams{
			Tenant: tenant, After: after, Since: nonZeroTime(since), Until: nonZeroTime(until), Max: exportBatch,
		})
		if err != nil {
			return err
		}
		for _, row := range rows {
			line, err := jcs.Transform(row.Event)
			if err != nil {
				return fmt.Errorf("audit: canonicalize event %d: %w", row.Seq, err)
			}
			if _, err := w.Write(append(line, '\n')); err != nil {
				return err
			}
			after = row.Seq
		}
		if len(rows) < exportBatch {
			return nil
		}
	}
}
