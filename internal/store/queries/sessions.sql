-- name: InsertSession :exec
INSERT INTO sessions (token_hash, issuer, subject, login, created_at, last_seen_at, expires_at, auth_time, person_id, display_name, role_client, is_admin, is_reviewer, role_issued_at)
VALUES (@token_hash, @issuer, @subject, @login, @created_at, @created_at, @expires_at, sqlc.narg(auth_time), sqlc.narg(person_id), @display_name, @role_client, @is_admin, @is_reviewer, sqlc.narg(role_issued_at));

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

-- name: CurrentPerson :one
-- Locks the authorized identity until the caller's transaction commits.
SELECT person_id FROM people
WHERE tenant = @tenant AND handle = @handle AND binding = @binding AND member AND NOT suspended
FOR SHARE;

-- name: LoginEpoch :one
SELECT epoch FROM identity_epoch;

-- name: LoginFresh :one
SELECT login_epoch <= @login_epoch::bigint FROM people WHERE person_id = @person_id;

-- name: LockRoleLogin :exec
-- Serialize concurrent callbacks across replicas before comparing role assertions.
SELECT pg_advisory_xact_lock(hashtextextended('open_approval.roles:' || @person::text, 0));

-- name: NewerRoleLogin :one
SELECT EXISTS (SELECT 1 FROM sessions WHERE person_id = @person_id
    AND role_issued_at > @issued::timestamptz);

-- name: EndConflictingSessions :exec
DELETE FROM sessions WHERE person_id = @person_id
    AND (role_client <> @role_client OR is_admin <> @is_admin OR is_reviewer <> @is_reviewer);

-- name: ActiveRoles :many
SELECT DISTINCT p.handle, p.binding, s.is_admin, s.is_reviewer
FROM sessions s JOIN people p ON p.person_id = s.person_id
WHERE p.tenant = @tenant AND p.member AND NOT p.suspended
    AND s.role_client = @client AND s.issuer = @issuer
    AND s.role_issued_at IS NOT NULL AND s.expires_at > @now
    AND s.last_seen_at > @idle_since;
