-- name: InsertSession :exec
INSERT INTO sessions (token_hash, issuer, subject, login, created_at, last_seen_at, expires_at)
VALUES (@token_hash, @issuer, @subject, @login, @created_at, @created_at, @expires_at);

-- name: GetSession :one
SELECT * FROM sessions WHERE token_hash = @token_hash;

-- name: TouchSession :exec
UPDATE sessions SET last_seen_at = @now WHERE token_hash = @token_hash;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = @token_hash;

-- name: DeleteEndedSessions :exec
-- Sweeps sessions past their absolute end or last used before idle_since.
DELETE FROM sessions
WHERE expires_at <= @now OR last_seen_at <= @idle_since;
