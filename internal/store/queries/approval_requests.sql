-- name: LockRuntime :exec
-- Serializes request creation per Runtime, so dedupe and the pending cap agree.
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
  AND state = 'pending';

-- name: CountPending :one
SELECT count(*) FROM approval_requests
WHERE integration = @integration AND runtime_id = @runtime_id AND state = 'pending';

-- name: InsertApprovalRequest :one
INSERT INTO approval_requests (
    id, tenant, integration, runtime_id, represented_user,
    connection_id, connection_label, account_id, account_verified,
    action_id, action_title, action_description, declared_permission, declared_scopes, suggested_shape,
    effective_permission, resource, digest_version, digest, preview,
    requirement_count, state, created_at, expires_at, policy_version
) VALUES (
    @id, @tenant, @integration, @runtime_id, @represented_user,
    @connection_id, @connection_label, @account_id, @account_verified,
    @action_id, @action_title, @action_description, @declared_permission, @declared_scopes, @suggested_shape,
    @effective_permission, @resource, @digest_version, @digest, @preview,
    @requirement_count, 'pending', @created_at, @expires_at, @policy_version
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
  AND state = 'denied' AND expires_at > @now
ORDER BY expires_at DESC
LIMIT 1;

-- name: CancelPendingOnOtherAccount :many
-- Cancels the Integration's pending requests on a connection that were asked
-- for another provider account than the one it reaches now: one told apart
-- by its verified account id, or else by the connection's label.
UPDATE approval_requests
SET state = 'cancelled', cancel_reason = @reason::text, decided_at = @now::timestamptz
WHERE integration = @integration AND connection_id = @connection_id
  AND state = 'pending' AND expires_at > @now
  AND NOT (account_verified = @account_verified::boolean AND CASE
      WHEN @account_verified::boolean THEN account_id = @account_id
      ELSE connection_label = @connection_label END)
RETURNING *;
