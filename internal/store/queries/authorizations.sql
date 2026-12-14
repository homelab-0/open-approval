-- name: RecentGrants :many
-- The Runtime's Grants on this connection that are active or ended since a
-- moment, soonest to expire first; the caller checks each one against the
-- Invocation.
SELECT * FROM grants
WHERE integration = @integration AND runtime_id = @runtime_id
  AND connection_id = @connection_id
  AND expires_at > @since
ORDER BY expires_at, id;

-- name: ConsumeGrant :one
-- Uses up a one-time Grant. Only one caller can succeed.
UPDATE grants
SET state = 'consumed', consumed_at = @now::timestamptz
WHERE id = @id AND state = 'active' AND expires_at > @now
RETURNING id;

-- name: InsertAuthorization :one
INSERT INTO authorizations (
    id, tenant, integration, runtime_id, grant_id, action_id, permission,
    digest_version, digest, authorized_at, outcome_due_by
) VALUES (
    @id, @tenant, @integration, @runtime_id, @grant_id, @action_id, @permission,
    @digest_version, @digest, @authorized_at, @outcome_due_by
)
RETURNING *;

-- name: LockClaim :one
-- Locks one of the Integration's claims: an authorized write or destructive
-- Invocation awaiting its Outcome.
SELECT * FROM authorizations
WHERE id = @id AND integration = @integration AND outcome_due_by IS NOT NULL
FOR UPDATE;

-- name: RecordOutcome :exec
UPDATE authorizations
SET outcome = @outcome, outcome_at = @now::timestamptz
WHERE id = @id;

-- name: GetGrant :one
SELECT * FROM grants WHERE id = @id;

-- name: DueGrants :many
-- Active Grants past their expiry, soonest first, for the sweep.
SELECT id FROM grants
WHERE state = 'active' AND expires_at <= @now
ORDER BY expires_at
LIMIT 500;

-- name: ExpireGrant :one
UPDATE grants
SET state = 'expired'
WHERE id = @id AND state = 'active' AND expires_at <= @now
RETURNING *;

-- name: ListTenantActiveGrants :many
-- The Tenant's active Grants with the requests that issued them, by
-- Runtime, soonest to expire first.
SELECT sqlc.embed(g), sqlc.embed(r)
FROM grants g JOIN approval_requests r ON r.id = g.approval_request_id
WHERE g.tenant = @tenant AND g.state = 'active' AND g.expires_at > @now
ORDER BY g.integration, g.runtime_id, g.expires_at, g.id;

-- name: LockTenantGrant :one
-- Locks one of the Tenant's Grants, with the request that issued it, to
-- revoke it.
SELECT sqlc.embed(g), sqlc.embed(r)
FROM grants g JOIN approval_requests r ON r.id = g.approval_request_id
WHERE g.id = @id AND g.tenant = @tenant
FOR UPDATE OF g;

-- name: RevokeGrant :exec
UPDATE grants SET state = 'revoked', revoked_at = @now::timestamptz
WHERE id = @id AND state = 'active';

-- name: RevokeRuntimeGrants :many
-- Revokes every active Grant of a Runtime: its Kill Switch.
UPDATE grants SET state = 'revoked', revoked_at = @now::timestamptz
WHERE integration = @integration AND runtime_id = @runtime_id
  AND state = 'active' AND expires_at > @now::timestamptz
RETURNING *;

-- name: TenantGrantRuntime :one
-- The Runtime one of the Tenant's Grants belongs to, which never changes.
SELECT integration, runtime_id FROM grants
WHERE id = @id AND tenant = @tenant;
