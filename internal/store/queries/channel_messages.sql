-- name: EnsureChannelCursor :exec
INSERT INTO channel_cursors (tenant, seq) VALUES (@tenant, 0) ON CONFLICT DO NOTHING;

-- name: LockChannelCursor :one
-- Takes a Tenant's cursor, unless another replica is reading its trail.
SELECT seq, policy_version, reviewers FROM channel_cursors WHERE tenant = @tenant FOR UPDATE SKIP LOCKED;

-- name: AdvanceChannelCursor :exec
UPDATE channel_cursors SET seq = @seq, policy_version = @policy_version, reviewers = @reviewers WHERE tenant = @tenant;

-- name: EventsAfter :many
SELECT seq, event FROM audit_events
WHERE tenant = @tenant AND seq > @after
ORDER BY seq
LIMIT @max;

-- name: QueueRequestMessage :exec
-- Queues a request's message to an account, or, if it has one, asks for it
-- to be rendered again. A message waiting out a failure keeps waiting.
INSERT INTO channel_messages (id, tenant, kind, approval_request_id, linked_account_id, button_key, next_attempt_at, created_at)
VALUES (@id, @tenant, 'request', @approval_request_id, @linked_account_id, @button_key, @now, @now)
ON CONFLICT (approval_request_id, linked_account_id) DO UPDATE
SET version = channel_messages.version + 1;

-- name: RefreshRequestMessages :exec
-- Asks for every message about a request to be rendered again. A message
-- waiting out a failure keeps waiting.
UPDATE channel_messages SET version = version + 1
WHERE approval_request_id = @approval_request_id;

-- name: ClaimDueMessage :one
-- Takes the message due longest, on a Channel this replica offers, unless
-- another replica is sending it.
SELECT sqlc.embed(m), sqlc.embed(la)
FROM channel_messages m JOIN linked_accounts la ON la.id = m.linked_account_id
WHERE m.sent_version < m.version AND m.next_attempt_at <= @now AND la.channel = ANY(@channels::text[])
ORDER BY m.next_attempt_at, m.seq
LIMIT 1
FOR UPDATE OF m SKIP LOCKED;

-- name: MarkMessageSent :exec
UPDATE channel_messages
SET sent_version = @version, attempts = 0, conversation_id = @conversation_id, message_id = @message_id
WHERE id = @id;

-- name: RetryMessage :exec
UPDATE channel_messages SET attempts = attempts + 1, next_attempt_at = @next_attempt_at WHERE id = @id;

-- name: AbandonMessage :exec
-- Stops trying to send a message at its version: nothing about it is worth
-- sending now.
UPDATE channel_messages SET sent_version = @version, attempts = 0 WHERE id = @id;

-- name: MarkAccountUndeliverable :exec
UPDATE linked_accounts SET undeliverable_since = COALESCE(undeliverable_since, @now::timestamptz) WHERE id = @id;

-- name: MarkAccountReachable :exec
UPDATE linked_accounts SET undeliverable_since = NULL WHERE id = @id AND undeliverable_since IS NOT NULL;

-- name: ActiveLinkedAccountsOf :many
SELECT * FROM linked_accounts
WHERE tenant = @tenant AND person = @person AND revoked_at IS NULL AND channel = ANY(@channels::text[]);

-- name: RetireChannelHandles :exec
-- Ends the buttons an account was sent for a request.
DELETE FROM channel_handles WHERE approval_request_id = @approval_request_id AND linked_account_id = @linked_account_id;

-- name: InsertChannelHandle :exec
INSERT INTO channel_handles (handle, tenant, approval_request_id, linked_account_id, verdict, digest_version, digest, policy_version, created_at)
VALUES (@handle, @tenant, @approval_request_id, @linked_account_id, @verdict, @digest_version, @digest, @policy_version, @created_at);

-- name: QueueOutcomeMessage :exec
-- Queues the message about a claim's unknown Outcome to an account, once,
-- unless retention has deleted the claim since.
INSERT INTO channel_messages (id, tenant, kind, authorization_id, linked_account_id, button_key, next_attempt_at, created_at)
SELECT @id, @tenant, 'outcome_unknown', a.id, @linked_account_id, @button_key, @now, @now
FROM authorizations a WHERE a.id = @authorization_id
ON CONFLICT (authorization_id, linked_account_id) DO NOTHING;

-- name: RefreshOutcomeMessages :exec
-- Asks for every message about a claim's Outcome to be rendered again.
UPDATE channel_messages SET version = version + 1
WHERE authorization_id = @authorization_id;

-- name: GetChannelHandle :one
-- What a pressed button stands for, and the account it was sent to.
SELECT sqlc.embed(h), sqlc.embed(la)
FROM channel_handles h JOIN linked_accounts la ON la.id = h.linked_account_id
WHERE h.handle = @handle;

-- name: QueueDecisionMessage :exec
-- Queues the confirmation of a Reviewer's Decision on a request to the
-- Linked Account it came from, if it came from one, once.
INSERT INTO channel_messages (id, tenant, kind, decision_id, linked_account_id, button_key, next_attempt_at, created_at)
SELECT @id, @tenant, 'decision', d.id, d.linked_account_id, @button_key, @now, @now
FROM decisions d
WHERE d.approval_request_id = @approval_request_id AND d.reviewer = @reviewer AND d.linked_account_id IS NOT NULL
ON CONFLICT (decision_id, linked_account_id) DO NOTHING;

-- name: GetDecision :one
SELECT * FROM decisions WHERE id = @id AND tenant = @tenant;
