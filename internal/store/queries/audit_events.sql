-- name: LockAuditChain :exec
-- Serializes appends to one Tenant's chain until the transaction ends.
SELECT pg_advisory_xact_lock(hashtextextended('audit' || E'\x1f' || @tenant::text, 0));

-- name: AuditChainHead :one
SELECT seq, hash FROM audit_events
WHERE tenant = @tenant
ORDER BY seq DESC
LIMIT 1;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (id, tenant, seq, type, occurred_at, approval_request_id, event, prev_hash, hash)
VALUES (@id, @tenant, @seq, @type, @occurred_at, @approval_request_id, @event, @prev_hash, @hash);

-- name: AuditTenants :many
-- Every Tenant with a chain, sorted. It walks the (tenant, seq) index one
-- Tenant at a time instead of reading every event.
WITH RECURSIVE t AS (
    SELECT min(tenant) AS tenant FROM audit_events
    UNION ALL
    SELECT (SELECT min(tenant) FROM audit_events WHERE tenant > t.tenant) FROM t WHERE t.tenant IS NOT NULL
)
SELECT tenant::text FROM t WHERE tenant IS NOT NULL;

-- name: AuditEventsAfter :many
SELECT * FROM audit_events
WHERE tenant = @tenant AND seq > @after
ORDER BY seq
LIMIT @max;

-- name: TryLockAuditExport :one
-- Held for the session by the one replica copying the trail to stdout.
SELECT pg_try_advisory_lock(hashtextextended('audit-export', 0));

-- name: UnlockAuditExport :exec
SELECT pg_advisory_unlock(hashtextextended('audit-export', 0));

-- name: AuditExportCursors :many
-- How far each Tenant's chain has been copied to stdout.
SELECT tenant, seq FROM audit_export_cursors;

-- name: AdvanceAuditExport :exec
INSERT INTO audit_export_cursors (tenant, seq) VALUES (@tenant, @seq)
ON CONFLICT (tenant) DO UPDATE SET seq = GREATEST(audit_export_cursors.seq, EXCLUDED.seq);

-- name: TryLockAuditRetention :one
-- Held until the transaction ends by the one replica pruning a Tenant.
SELECT pg_try_advisory_xact_lock(hashtextextended('audit-retention' || E'\x1f' || @tenant::text, 0));

-- name: AuditPrunable :one
-- The start of a Tenant's chain in which every event occurred before the
-- cutoff, whatever the order replicas' clocks stamped them in, and, if
-- copied_only, has been copied to stdout: its last event, and how many
-- there are.
WITH young AS (
    SELECT seq FROM audit_events
    WHERE tenant = @tenant::text AND occurred_at >= @before::timestamptz
    ORDER BY seq LIMIT 1
), old AS (
    SELECT max(o.seq)::bigint AS through, count(*)::bigint AS events FROM audit_events o
    WHERE o.tenant = @tenant::text AND o.seq < COALESCE((SELECT seq FROM young), 9223372036854775807)
      AND (NOT @copied_only::boolean
           OR o.seq <= COALESCE((SELECT c.seq FROM audit_export_cursors c WHERE c.tenant = @tenant::text), 0))
)
SELECT e.seq, e.hash, old.events FROM audit_events e, old
WHERE e.tenant = @tenant::text AND e.seq = old.through;

-- name: DatabaseNow :one
SELECT now()::timestamptz;

-- name: PruneAuditEvents :one
SELECT prune_audit_events(@tenant::text, @through::bigint)::bigint AS deleted;

-- name: ActivityEvents :many
-- A Tenant's events, newest first, before a position and narrowed by the
-- filters given. A Person's events are those naming them as the Represented
-- User, the Reviewer, the actor or, as for a Linked Account, its Person.
SELECT seq, event FROM audit_events
WHERE tenant = @tenant
  AND (sqlc.narg(before_seq)::bigint IS NULL OR seq < sqlc.narg(before_seq)::bigint)
  AND (sqlc.narg(since)::timestamptz IS NULL OR occurred_at >= sqlc.narg(since)::timestamptz)
  AND (sqlc.narg(until)::timestamptz IS NULL OR occurred_at < sqlc.narg(until)::timestamptz)
  AND (sqlc.narg(type)::text IS NULL OR type = sqlc.narg(type)::text)
  AND (sqlc.narg(runtime)::text IS NULL OR event->>'requester' = sqlc.narg(runtime)::text)
  AND (sqlc.narg(person)::text IS NULL
       OR event->>'represented_user' = sqlc.narg(person)::text
       OR event->>'reviewer' = sqlc.narg(person)::text
       OR event->'data'->>'person' = sqlc.narg(person)::text
       OR (event->'actor'->>'kind' = 'person' AND event->'actor'->>'id' = sqlc.narg(person)::text))
ORDER BY seq DESC
LIMIT @max;

-- name: ExportEvents :many
-- A Tenant's events in a time range, in chain order, after a position.
SELECT seq, event FROM audit_events
WHERE tenant = @tenant AND seq > @after
  AND (sqlc.narg(since)::timestamptz IS NULL OR occurred_at >= sqlc.narg(since)::timestamptz)
  AND (sqlc.narg(until)::timestamptz IS NULL OR occurred_at < sqlc.narg(until)::timestamptz)
ORDER BY seq
LIMIT @max;
