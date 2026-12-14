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

-- name: UnsettledClaim :one
-- The request whose Grant authorized an unsettled claim of the Runtime's
-- with the digest: one reported unknown, or unreported past its claim window.
SELECT g.approval_request_id FROM authorizations a JOIN grants g ON g.id = a.grant_id
WHERE a.integration = @integration AND a.runtime_id = @runtime_id
  AND a.digest_version = @digest_version AND a.digest = @digest
  AND a.outcome_due_by IS NOT NULL AND a.settled_at IS NULL
  AND (a.outcome = 'unknown' OR (a.outcome IS NULL AND a.outcome_due_by <= @now::timestamptz))
ORDER BY a.authorized_at
LIMIT 1;

-- name: DueClaims :many
-- Claims with no Outcome reported within their claim window.
SELECT id, tenant FROM authorizations
WHERE outcome IS NULL AND outcome_due_by <= @now::timestamptz
ORDER BY outcome_due_by
LIMIT 500;

-- name: TimeOutClaim :one
-- Makes a claim's Outcome unknown once its claim window ends unreported.
UPDATE authorizations SET outcome = 'unknown', outcome_at = @now::timestamptz
WHERE id = @id AND outcome IS NULL AND outcome_due_by <= @now::timestamptz
RETURNING *;

-- name: SettleClaim :exec
-- Settles an unknown Outcome with what happened, and who said so.
UPDATE authorizations
SET settled_outcome = @outcome::text, settled_at = @now::timestamptz,
    settled_by_kind = @by_kind::text, settled_by = @by::text
WHERE id = @id AND outcome = 'unknown' AND settled_at IS NULL;

-- name: ListTenantUnsettled :many
-- The Tenant's unsettled claims, with their Grants and the requests that
-- issued them, oldest first; only one request's when request_id is set.
SELECT sqlc.embed(a), sqlc.embed(g), sqlc.embed(r)
FROM authorizations a
JOIN grants g ON g.id = a.grant_id
JOIN approval_requests r ON r.id = g.approval_request_id
WHERE a.tenant = @tenant AND a.outcome_due_by IS NOT NULL AND a.settled_at IS NULL
  AND (a.outcome = 'unknown' OR (a.outcome IS NULL AND a.outcome_due_by <= @now::timestamptz))
  AND (sqlc.narg(request_id)::uuid IS NULL OR r.id = sqlc.narg(request_id)::uuid)
ORDER BY a.authorized_at, a.id;

-- name: LockTenantClaim :one
-- Locks one of the Tenant's claims for a person to settle, with its Grant
-- and the request that issued it.
SELECT sqlc.embed(a), sqlc.embed(g), sqlc.embed(r)
FROM authorizations a
JOIN grants g ON g.id = a.grant_id
JOIN approval_requests r ON r.id = g.approval_request_id
WHERE a.id = @id AND a.tenant = @tenant AND a.outcome_due_by IS NOT NULL
FOR UPDATE OF a;

-- name: GetTenantClaim :one
-- One of the Tenant's claims, with its Grant and the request that issued it.
SELECT sqlc.embed(a), sqlc.embed(g), sqlc.embed(r)
FROM authorizations a
JOIN grants g ON g.id = a.grant_id
JOIN approval_requests r ON r.id = g.approval_request_id
WHERE a.id = @id AND a.tenant = @tenant AND a.outcome_due_by IS NOT NULL;

-- name: ListActiveGrantsDecidedFrom :many
-- The Tenant's active Grants issued by requests approved from a Linked
-- Account, by Runtime.
SELECT g.id, g.integration, g.runtime_id FROM grants g
WHERE g.tenant = @tenant AND g.state = 'active' AND g.expires_at > @now::timestamptz
  AND EXISTS (
      SELECT 1 FROM decisions d
      WHERE d.approval_request_id = g.approval_request_id AND d.linked_account_id = @linked_account_id AND d.verdict = 'approve')
ORDER BY g.integration, g.runtime_id, g.id;
