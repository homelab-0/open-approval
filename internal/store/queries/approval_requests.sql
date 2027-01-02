-- name: LockRuntime :exec
-- Serializes request creation and Authorization per Runtime, so dedupe and
-- the pending cap agree, and against revocation, so the next Authorization
-- sees a Grant revoked.
SELECT pg_advisory_xact_lock(hashtextextended(@integration::text || E'\x1f' || @runtime_id::text, 0));

-- name: ExpireDuePending :many
UPDATE approval_requests
SET state = 'expired'
WHERE integration = @integration AND runtime_id = @runtime_id
  AND state = 'pending' AND expires_at <= @now
RETURNING *;

-- name: FindPending :one
SELECT * FROM approval_requests
WHERE integration = @integration AND runtime_id = @runtime_id
  AND digest_version = @digest_version AND digest = @digest
  AND originating_session IS NOT DISTINCT FROM sqlc.narg(originating_session)::uuid
  AND state = 'pending';

-- name: CountPending :one
SELECT count(*) FROM approval_requests
WHERE integration = @integration AND runtime_id = @runtime_id AND state = 'pending';

-- name: InsertApprovalRequest :one
INSERT INTO approval_requests (
    id, tenant, integration, runtime_id, represented_user, originating_session,
    connection_id, connection_label, account_id, account_verified,
    action_id, action_title, action_description, declared_permission, declared_scopes, suggested_shape,
    effective_permission, resource, digest_version, digest, preview,
    requirement_count, state, created_at, expires_at, policy_version, permission_source
) VALUES (
    @id, @tenant, @integration, @runtime_id, @represented_user, sqlc.narg(originating_session),
    @connection_id, @connection_label, @account_id, @account_verified,
    @action_id, @action_title, @action_description, @declared_permission, @declared_scopes, @suggested_shape,
    @effective_permission, @resource, @digest_version, @digest, @preview,
    @requirement_count, 'pending', @created_at, @expires_at, @policy_version, @permission_source
)
RETURNING *;

-- name: GetApprovalRequest :one
SELECT * FROM approval_requests
WHERE id = @id AND integration = @integration;

-- name: ListTenantPending :many
SELECT * FROM approval_requests
WHERE tenant = @tenant AND state = 'pending' AND expires_at > @now
ORDER BY expires_at;

-- name: FindDenied :one
-- A denied request for the same Runtime and digest whose pending lifetime
-- has not yet ended: an identical request returns its denial until then.
SELECT * FROM approval_requests
WHERE integration = @integration AND runtime_id = @runtime_id
  AND digest_version = @digest_version AND digest = @digest
  AND originating_session IS NOT DISTINCT FROM sqlc.narg(originating_session)::uuid
  AND state = 'denied' AND expires_at > @now
ORDER BY expires_at DESC
LIMIT 1;

-- name: PendingOnConnection :many
-- The Integration's pending requests on a connection, to cancel those asked
-- for another provider account than the one it reaches now.
SELECT * FROM approval_requests
WHERE integration = @integration AND connection_id = @connection_id
  AND state = 'pending' AND expires_at > @now;

-- name: LockPendingRequests :many
-- Locks those of the requests still pending, in one order, so that
-- cancelling several never waits on one while holding the audit lock.
SELECT * FROM approval_requests
WHERE id = ANY(@ids::uuid[]) AND state = 'pending'
ORDER BY id
FOR UPDATE;

-- name: DueRequests :many
-- Pending requests past their expiry, soonest first, for the sweep.
SELECT id FROM approval_requests
WHERE state = 'pending' AND expires_at <= @now
ORDER BY expires_at
LIMIT 500;

-- name: ExpireRequest :one
UPDATE approval_requests
SET state = 'expired'
WHERE id = @id AND state = 'pending' AND expires_at <= @now
RETURNING *;

-- name: KeptRequests :many
-- Which of the requests are still stored, not yet pruned.
SELECT id FROM approval_requests WHERE tenant = @tenant AND id = ANY(@ids::uuid[]);
