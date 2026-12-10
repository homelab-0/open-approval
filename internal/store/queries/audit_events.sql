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
SELECT seq, event, prev_hash, hash FROM audit_events
WHERE tenant = @tenant AND seq > @after
ORDER BY seq
LIMIT @max;
