-- Claims are inserted in a transaction held open for the whole request, so a
-- claim is only ever visible to others together with its stored response.
-- The exception is a reservation: a committed row with no response yet, made
-- by an Authorization that waits for a Decision before it claims its key.

-- name: DeleteExpiredIdempotencyKey :exec
DELETE FROM idempotency_keys
WHERE integration = @integration AND retry_key = @key AND expires_at <= @now;

-- name: ClaimIdempotencyKey :execrows
-- Waits for an in-flight claim of the same key, then inserts nothing if it committed.
INSERT INTO idempotency_keys (integration, retry_key, request_hash, created_at, expires_at)
VALUES (@integration, @key, @request_hash, @created_at, @expires_at)
ON CONFLICT (integration, retry_key) DO NOTHING;

-- name: GetIdempotencyKey :one
SELECT * FROM idempotency_keys
WHERE integration = @integration AND retry_key = @key;

-- name: LockIdempotencyKey :one
-- Waits for whoever holds the key, then locks it.
SELECT * FROM idempotency_keys
WHERE integration = @integration AND retry_key = @key
FOR UPDATE;

-- name: CompleteIdempotencyKey :exec
UPDATE idempotency_keys
SET status = @status, content_type = @content_type, body = @body
WHERE integration = @integration AND retry_key = @key;
