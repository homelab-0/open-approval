-- name: CancelSessionRequests :many
UPDATE approval_requests SET state='cancelled', cancel_reason='Originating Session ended', decided_at = @now::timestamptz
WHERE originating_session = @session_id::uuid AND state='pending'
RETURNING *;

-- name: RevokeSessionGrants :many
UPDATE grants SET state='revoked', revoked_at = @now::timestamptz
WHERE state='active' AND approval_request_id IN (
    SELECT id FROM approval_requests WHERE originating_session = @session_id::uuid)
RETURNING *;

-- name: BlockSessionReplay :many
WITH blocked AS (
    UPDATE authorizations a SET replay_blocked=true,
        outcome=CASE WHEN operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND permission<>'read' THEN 'not-executed' ELSE outcome END,
        outcome_at=CASE WHEN operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND permission<>'read' THEN @now::timestamptz ELSE outcome_at END
    WHERE NOT a.replay_blocked AND (a.originating_session = @session_id::uuid OR a.grant_id IN (
        SELECT g.id FROM grants g JOIN approval_requests r ON r.id=g.approval_request_id
        WHERE r.originating_session = @session_id::uuid))
    RETURNING id, operation_key_hash, dispatched_at, permission
)
SELECT a.* FROM authorizations a JOIN blocked b ON a.id=b.id
WHERE b.operation_key_hash IS NOT NULL AND b.dispatched_at IS NULL AND b.permission<>'read'
ORDER BY a.id;

-- name: SessionsToCheck :many
-- Reconcile while any request, Grant or result may still be live.
SELECT DISTINCT s.id,s.tenant,s.binding,r.integration,r.runtime_id
FROM originating_sessions s JOIN approval_requests r ON r.originating_session=s.id
LEFT JOIN grants g ON g.approval_request_id=r.id
WHERE s.ended_at IS NULL AND (r.state='pending' OR (g.state IN ('active','consumed') AND g.expires_at > @now::timestamptz))
UNION
SELECT s.id,s.tenant,s.binding,a.integration,a.runtime_id
FROM originating_sessions s JOIN authorizations a ON a.originating_session=s.id
JOIN standing_delegations d ON d.id=a.delegation_id
WHERE s.ended_at IS NULL AND NOT a.replay_blocked AND a.source='policy'
  AND d.state='active' AND d.expires_at > @now::timestamptz
ORDER BY 1,4,5;
