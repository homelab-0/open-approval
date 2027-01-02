-- name: CurrentRegistration :one
SELECT (revision = @revision AND (operation_policy IS NULL OR operation_policy = @version::bigint))::boolean
FROM runtime_sets WHERE tenant = @tenant FOR SHARE;

-- name: LockOperation :one
SELECT * FROM authorizations
WHERE tenant = @tenant AND id = @id AND operation_key_hash IS NOT NULL
FOR UPDATE;

-- name: OpenWrite :one
-- Includes claims from the previous writer during an upgrade.
SELECT EXISTS(SELECT FROM authorizations
 WHERE integration = @integration AND runtime_id = @runtime_id
   AND digest_version = 1 AND digest = @digest
   AND permission <> 'read' AND settled_at IS NULL
   AND (outcome IS NULL OR outcome='unknown'))::boolean;

-- name: ExpiredDispatches :many
SELECT id,tenant FROM authorizations
WHERE operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND dispatch_by <= @now::timestamptz
  AND NOT replay_blocked ORDER BY dispatch_by LIMIT 500;

-- name: CloseUnclaimed :many
-- A known cancellation or a missed claim deadline proves no dispatch.
UPDATE authorizations SET replay_blocked=true,
    outcome=CASE WHEN permission<>'read' THEN 'not-executed' END,
    outcome_at=CASE WHEN permission<>'read' THEN @now::timestamptz END
WHERE operation_key_hash IS NOT NULL AND dispatched_at IS NULL AND NOT replay_blocked
  AND dispatch_by <= @now AND (id = sqlc.narg(id)::uuid OR
    (integration = @integration AND runtime_id = @runtime_id AND digest = @digest))
RETURNING *;

-- name: CurrentViewer :one
-- For the inbox's read-only snapshot. Writers take the corresponding
-- registration and Person locks before recording a settlement.
SELECT EXISTS (SELECT FROM people p JOIN runtime_sets r USING (tenant)
 WHERE p.tenant = @tenant AND p.handle = @handle AND p.binding = @binding
 AND p.member AND NOT p.suspended AND r.revision = @revision::bigint
 AND (r.operation_policy IS NULL OR r.operation_policy = @version::bigint))::boolean;
