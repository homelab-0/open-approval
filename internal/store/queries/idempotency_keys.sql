-- Claims are inserted in a transaction held open for the whole request, so a
-- row is only ever visible to others together with its stored response.

-- name: DeleteExpiredIdempotencyKey :exec
DELETE FROM idempotency_keys
WHERE integration = @integration AND key = @key AND expires_at <= @now;

-- name: ClaimIdempotencyKey :execrows
-- Waits for an in-flight claim of the same key, then inserts nothing if it committed.
INSERT INTO idempotency_keys (integration, key, request_hash, created_at, expires_at)
VALUES (@integration, @key, @request_hash, @created_at, @expires_at)
ON CONFLICT (integration, key) DO NOTHING;

-- name: GetIdempotencyKey :one
SELECT * FROM idempotency_keys
WHERE integration = @integration AND key = @key;

-- name: CompleteIdempotencyKey :exec
UPDATE idempotency_keys
SET status = @status, content_type = @content_type, body = @body
WHERE integration = @integration AND key = @key;
