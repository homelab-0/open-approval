-- name: AuthorizationContractSupported :one
SELECT authorization_contract_supported()::boolean;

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

-- name: InsertAuthorization :exec
-- Snapshot the admitted Invocation. A covering lease may have been issued
-- for a different action and under a different Policy version.
INSERT INTO authorizations (
    id, tenant, integration, runtime_id, grant_id, action_id, permission,
    digest_version, digest, authorized_at, outcome_due_by,
    source, policy_version, runtime_revision, runtime_generation, matched_rule_ids, policy_rule_ids,
    principal, represented_user, person_id, credential_id,
    binding_id, assignment_revision, origin, gate_id, gateway, gateway_route,
    delegation_id, originating_session, direct_consent_id,
    connection_id, connection_label, account_id, account_verified, resource,
    declared_permission, permission_source, authority_hash, operation_key_hash, dispatch_by
) VALUES (
    @id, @tenant, @integration, @runtime_id, sqlc.narg(grant_id), @action_id, @permission,
    @digest_version, @digest, @authorized_at, @outcome_due_by,
    @source, @policy_version::bigint, @runtime_revision::bigint, @runtime_generation, @matched_rule_ids, @policy_rule_ids,
    CASE WHEN @represented_user::text = '' THEN 'automation' ELSE 'personal' END,
    NULLIF(@represented_user::text, ''),
    (SELECT p.person_id FROM people p WHERE p.tenant = @tenant AND p.handle = @represented_user::text),
    NULLIF(@credential_id::text,''),
    NULLIF(@binding_id::text,''), @assignment_revision, NULLIF(@origin::text,''), NULLIF(@gate_id::text,''),
    NULLIF(@gateway::text,''), NULLIF(@gateway_route::text,''),
    NULLIF(@delegation_id::text,'')::uuid, @originating_session, @direct_consent_id,
    @connection_id::text, @connection_label::text, @account_id::text, @account_verified::boolean, @resource,
    @declared_permission, @permission_source::text, @authority_hash, @operation_key_hash, @dispatch_by
);

-- name: AuthorizationHistory :one
-- The source and historical Scope survive registration changes. This lookup
-- does not depend on a Grant or on the current owner of the Runtime.
SELECT * FROM authorizations WHERE tenant = @tenant AND id = @id;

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
SELECT sqlc.embed(g), sqlc.embed(r), EXISTS (
    SELECT FROM runtime_controls c WHERE c.integration=g.integration AND c.runtime_id=g.runtime_id
) AS enrolled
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

-- name: RevokeGrant :many
WITH revoked AS (
    UPDATE grants SET state = 'revoked', revoked_at = @now::timestamptz
    WHERE grants.id = @id AND state = 'active' RETURNING id
), blocked AS (
    UPDATE authorizations SET replay_blocked=true,
        outcome=CASE WHEN dispatched_at IS NULL AND permission<>'read' THEN 'not-executed' ELSE outcome END,
        outcome_at=CASE WHEN dispatched_at IS NULL AND permission<>'read' THEN @now::timestamptz ELSE outcome_at END
    WHERE operation_key_hash IS NOT NULL AND NOT replay_blocked AND grant_id IN (SELECT id FROM revoked)
    RETURNING id, operation_key_hash, dispatched_at, permission
)
SELECT a.* FROM authorizations a JOIN blocked b ON a.id=b.id
WHERE b.operation_key_hash IS NOT NULL AND b.dispatched_at IS NULL AND b.permission<>'read'
ORDER BY a.id;

-- name: BlockReviewerWork :many
-- Include spent one-time Grants. Their writes can still be waiting for a
-- claim. Keep the report window intact for calls already dispatched.
WITH blocked AS (
    UPDATE authorizations SET replay_blocked=true,
        outcome=CASE WHEN operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND permission<>'read' THEN 'not-executed' ELSE outcome END,
        outcome_at=CASE WHEN operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND permission<>'read' THEN @now::timestamptz ELSE outcome_at END
    WHERE NOT replay_blocked AND grant_id IN (
        SELECT g.id FROM grants g JOIN decisions d USING (approval_request_id)
        WHERE d.tenant = @tenant AND d.reviewer = @reviewer AND d.verdict='approve'
    )
    RETURNING id, operation_key_hash, dispatched_at, permission
)
SELECT a.* FROM authorizations a JOIN blocked b ON a.id=b.id
WHERE b.operation_key_hash IS NOT NULL AND b.dispatched_at IS NULL AND b.permission<>'read'
ORDER BY a.id;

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
-- The request and Grant may be absent. Only legacy records need to
-- reconstruct the original actor and connection from a Grant.
SELECT sqlc.embed(a), coalesce(r.id,'00000000-0000-0000-0000-000000000000'::uuid)::uuid AS request_id,
    coalesce(r.action_title,a.action_id)::text AS title,
    coalesce(a.connection_label,r.connection_label,'')::text AS label,
    coalesce(a.represented_user,g.represented_user,'')::text AS person,
    coalesce(a.connection_id,g.connection_id,'')::text AS connection
FROM authorizations a
LEFT JOIN grants g ON g.id = a.grant_id
LEFT JOIN approval_requests r ON r.id = g.approval_request_id
WHERE a.tenant = @tenant AND a.outcome_due_by IS NOT NULL AND a.settled_at IS NULL
  AND (a.outcome = 'unknown' OR (a.outcome IS NULL AND a.outcome_due_by <= @now::timestamptz))
  AND (sqlc.narg(request_id)::uuid IS NULL OR r.id = sqlc.narg(request_id)::uuid)
ORDER BY a.authorized_at, a.id;

-- name: LockTenantClaim :one
SELECT * FROM authorizations
WHERE id = @id AND tenant = @tenant AND outcome_due_by IS NOT NULL
FOR UPDATE;

-- name: GetTenantClaim :one
SELECT * FROM authorizations
WHERE id = @id AND tenant = @tenant AND outcome_due_by IS NOT NULL;

-- name: ListActiveGrantsDecidedFrom :many
-- The Tenant's active Grants issued by requests approved from a Linked
-- Account, by Runtime.
SELECT g.id, g.integration, g.runtime_id FROM grants g
WHERE g.tenant = @tenant AND g.state = 'active' AND g.expires_at > @now::timestamptz
  AND EXISTS (
      SELECT 1 FROM decisions d
      WHERE d.approval_request_id = g.approval_request_id AND d.linked_account_id = @linked_account_id AND d.verdict = 'approve')
ORDER BY g.integration, g.runtime_id, g.id;

-- name: AuthorizationOperation :one
-- A lookup can still return an operation when its detailed history is gone.
SELECT * FROM authorization_operations
WHERE tenant = @tenant AND integration = @integration AND operation_key_hash = @operation_key_hash;
