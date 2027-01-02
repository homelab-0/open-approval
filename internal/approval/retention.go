package approval

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/homelab-0/open-approval/internal/store/db"
)

// RowRetention is how long a request, with the Grant it issued, its
// Decisions and its Authorizations, is kept once all of it is final. Its
// history stays on the Audit Trail, under the Audit Trail's own retention.
const RowRetention = 90 * 24 * time.Hour

const pruneBatch = 500

// Prune deletes the requests that have been final for RowRetention, each
// with everything it holds, its preview included. A request whose Grant has an Outcome no one has settled
// is kept, because it is where the Outcome is settled. Replicas prune
// different rows at once, each skipping what another has locked. It returns
// how many requests went. Final Policy-backed calls age out separately.
func (s *Service) Prune(ctx context.Context) (int64, error) {
	now := s.clock.Now()
	for {
		n, err := db.New(s.pool).PruneFinalPolicyAuthorizations(ctx, db.PruneFinalPolicyAuthorizationsParams{Before: now.Add(-RowRetention), Max: pruneBatch})
		if err != nil {
			return 0, err
		}
		if n < pruneBatch {
			break
		}
	}
	var total int64
	for {
		var n int64
		err := s.inTx(ctx, func(q *db.Queries) error {
			ids, err := q.LockPrunableRequests(ctx, db.LockPrunableRequestsParams{Before: now.Add(-RowRetention), Max: pruneBatch})
			if err != nil || len(ids) == 0 {
				return err
			}
			for _, del := range []func(context.Context, []uuid.UUID) error{
				q.DeleteRequestAuthorizations, q.DeleteRequestGrants, q.DeleteRequestDecisions,
			} {
				if err := del(ctx, ids); err != nil {
					return err
				}
			}
			n, err = q.DeleteRequests(ctx, ids)
			return err
		})
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
	}
}
