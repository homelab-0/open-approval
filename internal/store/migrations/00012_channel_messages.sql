-- +goose Up
-- How far each Tenant's Audit Trail has been read for what to announce. The
-- trail records every change in the change's own transaction, so reading it
-- in order misses none. A Tenant can also return to a Policy version it had
-- before, which the trail doesn't record again, so the cursor keeps the
-- version its messages were last brought in line with.
CREATE TABLE channel_cursors (
    tenant         text   PRIMARY KEY,
    seq            bigint NOT NULL,
    policy_version bigint NOT NULL DEFAULT 0
);

-- The queue of direct messages to Linked Accounts: one per request and
-- account, sent once and then edited as the request changes, or one about
-- an unknown Outcome. A message is due while the version wanted is ahead of
-- the version sent; what it says is rendered when it is sent, from the state
-- then.
CREATE TABLE channel_messages (
    id                  uuid        PRIMARY KEY,
    seq                 bigint      GENERATED ALWAYS AS IDENTITY,
    tenant              text        NOT NULL,
    kind                text        NOT NULL CHECK (kind IN ('request', 'outcome_unknown')),
    approval_request_id uuid        REFERENCES approval_requests (id) ON DELETE CASCADE,
    authorization_id    uuid        REFERENCES authorizations (id) ON DELETE CASCADE,
    linked_account_id   uuid        NOT NULL REFERENCES linked_accounts (id),
    -- Where the Channel put the message, once sent.
    conversation_id     text,
    message_id          text,
    version             integer     NOT NULL DEFAULT 1,
    sent_version        integer     NOT NULL DEFAULT 0,
    attempts            integer     NOT NULL DEFAULT 0,
    -- Keys the handles of the message's buttons, so that rendering a
    -- version again, as a retry does, gives the same buttons.
    button_key          bytea       NOT NULL,
    next_attempt_at     timestamptz NOT NULL,
    created_at          timestamptz NOT NULL,
    UNIQUE (approval_request_id, linked_account_id),
    UNIQUE (authorization_id, linked_account_id),
    CHECK ((kind = 'request') = (approval_request_id IS NOT NULL)),
    CHECK ((kind = 'outcome_unknown') = (authorization_id IS NOT NULL)),
    CHECK ((message_id IS NULL) = (conversation_id IS NULL))
);

CREATE INDEX channel_messages_due ON channel_messages (next_attempt_at, seq) WHERE sent_version < version;

-- What an Approve or Deny button stands for. The handle is all the Channel
-- carries, so a press resolves to the request and verdict shown, and the
-- digest and Policy version it was shown under, which must still hold. Only
-- the buttons a Linked Account was last sent are kept.
CREATE TABLE channel_handles (
    handle              text        PRIMARY KEY,
    tenant              text        NOT NULL,
    approval_request_id uuid        NOT NULL REFERENCES approval_requests (id) ON DELETE CASCADE,
    linked_account_id   uuid        NOT NULL REFERENCES linked_accounts (id),
    verdict             text        NOT NULL CHECK (verdict IN ('approve', 'deny')),
    digest_version      integer     NOT NULL,
    digest              text        NOT NULL,
    policy_version      bigint      NOT NULL,
    created_at          timestamptz NOT NULL
);

CREATE INDEX channel_handles_shown ON channel_handles (approval_request_id, linked_account_id);

-- Since when the Channel has refused to deliver to the account, as when its
-- user takes no direct messages from the bot; cleared once one arrives.
ALTER TABLE linked_accounts ADD COLUMN undeliverable_since timestamptz;

-- +goose Down
ALTER TABLE linked_accounts DROP COLUMN undeliverable_since;
DROP TABLE channel_handles;
DROP TABLE channel_messages;
DROP TABLE channel_cursors;
