-- name: CancelSessionRequests :many
UPDATE approval_requests SET state='cancelled', cancel_reason='Originating Session ended', decided_at = @now::timestamptz
WHERE originating_session = @session_id::uuid AND state='pending'
RETURNING *;

-- name: RevokeSessionGrants :many
UPDATE grants SET state='revoked', revoked_at = @now::timestamptz
WHERE state='active' AND approval_request_id IN (
    SELECT id FROM approval_requests WHERE originating_session = @session_id::uuid)
RETURNING *;

-- name: BlockSessionReplay :exec
UPDATE authorizations a SET replay_blocked=true
FROM grants g JOIN approval_requests r ON r.id=g.approval_request_id
WHERE g.id=a.grant_id AND r.originating_session = @session_id::uuid AND NOT a.replay_blocked;

-- name: SessionsToCheck :many
-- Reconcile while any request, Grant or result may still be live.
SELECT DISTINCT s.id,s.tenant,s.binding,r.integration,r.runtime_id
FROM originating_sessions s JOIN approval_requests r ON r.originating_session=s.id
LEFT JOIN grants g ON g.approval_request_id=r.id
WHERE s.ended_at IS NULL AND (r.state='pending' OR (g.state IN ('active','consumed') AND g.expires_at > @now::timestamptz))
ORDER BY s.id,r.integration,r.runtime_id;
