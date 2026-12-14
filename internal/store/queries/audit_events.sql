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
SELECT DISTINCT tenant FROM audit_events ORDER BY tenant;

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

-- name: AuditEventsToExport :many
-- Events not yet copied to stdout, in each Tenant's chain order. Appends
-- commit in seq order per Tenant, so none is passed over.
SELECT e.tenant, e.seq, e.event FROM audit_events e
LEFT JOIN audit_export_cursors c ON c.tenant = e.tenant
WHERE e.seq > COALESCE(c.seq, 0)
ORDER BY e.tenant, e.seq
LIMIT @max;

-- name: AdvanceAuditExport :exec
INSERT INTO audit_export_cursors (tenant, seq) VALUES (@tenant, @seq)
ON CONFLICT (tenant) DO UPDATE SET seq = GREATEST(audit_export_cursors.seq, EXCLUDED.seq);

-- name: AuditChainHeads :many
-- Each Tenant's newest event: what the hourly anchor logs.
SELECT DISTINCT ON (tenant) tenant, seq, hash FROM audit_events
ORDER BY tenant, seq DESC;

-- name: TryLockAuditRetention :one
-- Held until the transaction ends by the one replica pruning a Tenant.
SELECT pg_try_advisory_xact_lock(hashtextextended('audit-retention' || E'\x1f' || @tenant::text, 0));

-- name: AuditTenantsWithEventsBefore :many
SELECT DISTINCT tenant FROM audit_events WHERE occurred_at < @before ORDER BY tenant;

-- name: AuditPrunable :one
-- The start of a Tenant's chain older than the cutoff: its last event and
-- how many there are.
SELECT e.seq, e.hash, n.events FROM audit_events e,
    (SELECT max(o.seq)::bigint AS through, count(*)::bigint AS events FROM audit_events o
     WHERE o.tenant = @tenant::text AND o.occurred_at < @before::timestamptz) n
WHERE e.tenant = @tenant::text AND e.seq = n.through;

-- name: PruneAuditEvents :one
SELECT prune_audit_events(@tenant::text, @through::bigint)::bigint AS deleted;

-- name: ActivityEvents :many
-- A Tenant's events, newest first, before a position and narrowed by the
-- filters given. A Person's events are those naming them as the Represented
-- User, the Reviewer or the actor.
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
