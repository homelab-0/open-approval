-- name: InsertSession :exec
INSERT INTO sessions (token_hash, issuer, subject, login, created_at, last_seen_at, expires_at, auth_time)
VALUES (@token_hash, @issuer, @subject, @login, @created_at, @created_at, @expires_at, sqlc.narg(auth_time));

-- name: GetSession :one
SELECT * FROM sessions WHERE token_hash = @token_hash;

-- name: TouchSession :exec
-- Concurrent requests may commit out of order, so last_seen_at only moves forward.
UPDATE sessions SET last_seen_at = GREATEST(last_seen_at, @now) WHERE token_hash = @token_hash;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = @token_hash;

-- name: ConsumeLogin :one
-- Ends a sign-in in progress and returns its state, so each sign-in can be
-- completed at most once.
DELETE FROM sessions
WHERE token_hash = @token_hash AND login IS NOT NULL AND expires_at > @now
RETURNING login;

-- name: DeleteEndedSessions :exec
-- Sweeps sessions past their absolute end, and signed-in sessions last used
-- before idle_since. A sign-in in progress ends only at its expires_at.
DELETE FROM sessions
WHERE expires_at <= @now OR (login IS NULL AND last_seen_at <= @idle_since);
