-- name: InsertPendingLink :exec
INSERT INTO pending_links (state, session_hash, channel, verifier, expires_at)
VALUES (@state, @session_hash, @channel, @verifier, @expires_at);

-- name: ConsumePendingLink :one
-- Ends a link in progress, so each completes at most once, and only from the
-- session that started it.
DELETE FROM pending_links
WHERE state = @state AND session_hash = @session_hash AND channel = @channel AND expires_at > @now
RETURNING verifier;

-- name: DeleteEndedPendingLinks :exec
DELETE FROM pending_links WHERE expires_at <= @now;

-- name: ActiveLinkedAccounts :many
-- A Tenant's Linked Accounts in use, by Person and Channel.
SELECT * FROM linked_accounts
WHERE tenant = @tenant AND revoked_at IS NULL
ORDER BY person, channel;

-- name: InsertLinkedAccount :exec
INSERT INTO linked_accounts (id, tenant, person, channel, platform_user_id, mfa_at_link, linked_at)
VALUES (@id, @tenant, @person, @channel, @platform_user_id, @mfa_at_link, @linked_at);

-- name: LockLinkedAccount :one
-- Locks one of the Tenant's Linked Accounts, in use or not, to unlink it.
SELECT * FROM linked_accounts WHERE id = @id AND tenant = @tenant FOR UPDATE;

-- name: RevokeLinkedAccount :exec
UPDATE linked_accounts SET revoked_at = @now::timestamptz WHERE id = @id;

-- name: UndeliverableChannelsOf :many
-- The Channels on which a Person's account in use takes no messages.
SELECT channel FROM linked_accounts
WHERE tenant = @tenant AND person = @person AND revoked_at IS NULL AND undeliverable_since IS NOT NULL
ORDER BY channel;

-- name: ActiveLinkedAccountOf :one
SELECT * FROM linked_accounts
WHERE tenant = @tenant AND person = @person AND channel = @channel AND revoked_at IS NULL;

-- name: ShareLinkedAccount :one
-- Locks one of the Tenant's Linked Accounts against unlinking while a
-- Decision from it is recorded, so an unlink that revokes the Grants
-- decided from it sees that Decision's.
SELECT * FROM linked_accounts WHERE id = @id AND tenant = @tenant FOR SHARE;
