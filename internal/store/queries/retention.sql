-- name: LockPrunableRequests :many
-- Requests that, with the Grant each issued and its Authorizations, have
-- all been final since before the cutoff, none of their Outcomes unsettled.
-- SKIP LOCKED lets replicas prune at once, each taking its own.
SELECT r.id FROM approval_requests r
LEFT JOIN grants g ON g.approval_request_id = r.id
WHERE r.state <> 'pending'
  AND COALESCE(r.decided_at, r.expires_at) < @before::timestamptz
  AND (g.id IS NULL OR (g.state <> 'active' AND COALESCE(g.revoked_at, g.consumed_at, g.expires_at) < @before::timestamptz))
  AND NOT EXISTS (
      SELECT 1 FROM authorizations a
      WHERE a.grant_id = g.id
        AND ((a.operation_key_hash IS NOT NULL AND a.dispatched_at IS NULL AND NOT a.replay_blocked)
             OR (a.outcome_due_by IS NOT NULL AND a.settled_at IS NULL AND (a.outcome IS NULL OR a.outcome = 'unknown'))
             OR GREATEST(a.authorized_at, a.dispatched_at, a.outcome_at, a.settled_at) >= @before::timestamptz))
ORDER BY r.id
LIMIT @max
FOR UPDATE OF r SKIP LOCKED;

-- name: DeleteRequestAuthorizations :exec
DELETE FROM authorizations a USING grants g
WHERE a.grant_id = g.id AND g.approval_request_id = ANY(@ids::uuid[]);

-- name: DeleteRequestGrants :exec
DELETE FROM grants WHERE approval_request_id = ANY(@ids::uuid[]);

-- name: DeleteRequestDecisions :exec
DELETE FROM decisions WHERE approval_request_id = ANY(@ids::uuid[]);

-- name: DeleteRequests :execrows
DELETE FROM approval_requests WHERE id = ANY(@ids::uuid[]);


-- name: PruneFinalPolicyAuthorizations :execrows
-- The operation key and audit chain have independent lifetimes.
DELETE FROM authorizations WHERE id IN (
    SELECT id FROM authorizations WHERE source='policy'
      AND (dispatched_at IS NOT NULL OR replay_blocked)
      AND (permission='read' OR settled_at IS NOT NULL OR outcome IN ('executed','not-executed'))
      AND greatest(authorized_at,coalesce(settled_at,outcome_at,dispatched_at,dispatch_by)) < @before::timestamptz
    ORDER BY id LIMIT @max FOR UPDATE SKIP LOCKED
);

