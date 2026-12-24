-- name: LockTenantRequest :one
-- Locks one of the Tenant's Approval Requests for a Decision, so concurrent
-- Decisions on it apply one after another.
SELECT * FROM approval_requests
WHERE id = @id AND tenant = @tenant
FOR UPDATE;

-- name: GetTenantRequest :one
SELECT * FROM approval_requests
WHERE id = @id AND tenant = @tenant;

-- name: InsertDecision :one
INSERT INTO decisions (id, approval_request_id, tenant, reviewer, verdict, shape, one_time, ceiling, lifetime_seconds, via, linked_account_id, decided_at, policy_version)
VALUES (@id, @approval_request_id, @tenant, @reviewer, @verdict, @shape, @one_time, @ceiling, @lifetime_seconds, @via, @linked_account_id, @decided_at, @policy_version)
RETURNING *;

-- name: ListDecisions :many
SELECT * FROM decisions
WHERE approval_request_id = @approval_request_id
ORDER BY decided_at, id;

-- name: SettleRequest :exec
-- Moves a pending request to its final state once its Decisions settle it.
UPDATE approval_requests
SET state = @state, decided_at = @decided_at
WHERE id = @id AND state = 'pending';

-- name: CancelRequest :execrows
-- Cancels a pending request that became invalid, keeping the reason. It
-- changes nothing once the request is settled.
UPDATE approval_requests
SET state = 'cancelled', cancel_reason = @reason::text, decided_at = @decided_at::timestamptz
WHERE id = @id AND state = 'pending';

-- name: InsertGrant :one
INSERT INTO grants (
    id, tenant, integration, runtime_id, represented_user, approval_request_id,
    shape, connection_id, connection_label, account_id, account_verified, action_pattern, resource, ceiling,
    digest_version, digest, one_time, state, issued_at, expires_at, policy_version, runtime_revision
) VALUES (
    @id, @tenant, @integration, @runtime_id, @represented_user, @approval_request_id,
    @shape, @connection_id, @connection_label, @account_id, @account_verified, @action_pattern, @resource, @ceiling,
    @digest_version, @digest, @one_time, 'active', @issued_at, @expires_at, @policy_version, @runtime_revision
)
RETURNING *;

-- name: GetRequestGrant :one
SELECT * FROM grants WHERE approval_request_id = @approval_request_id;

-- name: ListDecisionsFor :many
SELECT * FROM decisions
WHERE approval_request_id = ANY(@ids::uuid[])
ORDER BY decided_at, id;

-- name: ListTenantDecided :many
-- The Tenant's requests decided since a moment, newest first.
SELECT * FROM approval_requests
WHERE tenant = @tenant AND state IN ('approved', 'denied', 'cancelled') AND decided_at > @since::timestamptz
ORDER BY decided_at DESC, id;

-- name: LockIntegrationRequest :one
-- Locks one of the Integration's Approval Requests for it to cancel.
SELECT * FROM approval_requests
WHERE id = @id AND integration = @integration
FOR UPDATE;
