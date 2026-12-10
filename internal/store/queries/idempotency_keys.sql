-- name: DeleteExpiredIdempotencyKey :exec
DELETE FROM idempotency_keys
WHERE integration = @integration AND key = @key AND expires_at <= @now;

-- name: ClaimIdempotencyKey :execrows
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

-- name: ReleaseIdempotencyKey :exec
DELETE FROM idempotency_keys
WHERE integration = @integration AND key = @key AND status IS NULL;
