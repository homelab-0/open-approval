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
