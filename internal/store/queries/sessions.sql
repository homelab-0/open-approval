-- name: InsertSession :exec
INSERT INTO sessions (token_hash, issuer, subject, login, created_at, last_seen_at, expires_at, auth_time, person_id, display_name, role_client, is_admin, is_reviewer, role_epoch)
VALUES (@token_hash, @issuer, @subject, @login, @created_at, @created_at, @expires_at, sqlc.narg(auth_time), sqlc.narg(person_id), @display_name, @role_client, @is_admin, @is_reviewer, @role_epoch);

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

-- name: SetRoleSource :one
-- Called under LockPolicyTenant. A changed source invalidates all sessions,
-- even when returning to a previously loaded Policy version.
INSERT INTO role_sources (tenant, oidc, epoch) VALUES (@tenant, @oidc, 0)
ON CONFLICT (tenant) DO UPDATE SET oidc = EXCLUDED.oidc,
    epoch = role_sources.epoch + (role_sources.oidc <> EXCLUDED.oidc)::int
RETURNING epoch;

-- name: LockRoleSource :one
SELECT epoch FROM role_sources WHERE tenant = @tenant FOR SHARE;

-- name: AcceptRoleAssertion :one
-- The upsert locks the Person's row through session insertion. For tokens
-- issued in the same second, retain only the intersection of their roles.
INSERT INTO role_assertions AS prior (person_id, issued_at, is_admin, is_reviewer)
VALUES (@person_id, @issued_at, @is_admin, @is_reviewer)
ON CONFLICT (person_id) DO UPDATE SET
    issued_at = EXCLUDED.issued_at,
    is_admin = EXCLUDED.is_admin AND (prior.issued_at < EXCLUDED.issued_at OR prior.is_admin),
    is_reviewer = EXCLUDED.is_reviewer AND (prior.issued_at < EXCLUDED.issued_at OR prior.is_reviewer)
WHERE prior.issued_at <= EXCLUDED.issued_at
RETURNING is_admin, is_reviewer;

-- name: EndConflictingSessions :exec
DELETE FROM sessions WHERE person_id = @person_id
    AND (role_client <> @role_client OR is_admin <> @is_admin OR is_reviewer <> @is_reviewer);

-- name: LockRoleSessions :exec
-- Lock after the request, before resolving the deciding and counted people.
-- Logout or a conflicting login cannot delete a session until settlement.
SELECT s.token_hash FROM sessions s JOIN people p ON p.person_id = s.person_id
WHERE p.tenant = @tenant AND s.role_client = @client AND s.role_epoch = @epoch
ORDER BY s.token_hash FOR SHARE OF s;

-- name: ActiveRoles :many
SELECT DISTINCT p.handle, p.binding, s.is_admin, s.is_reviewer
FROM sessions s JOIN people p ON p.person_id = s.person_id
JOIN role_sources r ON r.tenant = p.tenant AND r.oidc AND r.epoch = s.role_epoch
WHERE p.tenant = @tenant AND p.member AND NOT p.suspended
    AND s.role_client = @client AND s.issuer = @issuer
    AND s.role_epoch = @epoch AND s.expires_at > @now
    AND s.last_seen_at > @idle_since;

-- name: LockRoleLogin :one
-- Serialize sign-ins with source changes and role-dependent settlements.
SELECT epoch FROM role_sources WHERE tenant = @tenant FOR UPDATE;
