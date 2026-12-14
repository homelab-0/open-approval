-- +goose Up
-- A Channel account bound to one Person, so a Decision made in that Channel
-- is attributed to them. Unlinking keeps the row, revoked, for the record of
-- Decisions made from it.
CREATE TABLE linked_accounts (
    id               uuid        PRIMARY KEY,
    tenant           text        NOT NULL,
    person           text        NOT NULL,
    channel          text        NOT NULL,
    platform_user_id text        NOT NULL,
    -- Whether the account had multi-factor authentication on when linked.
    mfa_at_link      boolean     NOT NULL,
    linked_at        timestamptz NOT NULL,
    revoked_at       timestamptz
);

-- One Person per platform account, deployment-wide, and one account per
-- Person per Channel.
CREATE UNIQUE INDEX linked_accounts_one_person_per_account
    ON linked_accounts (channel, platform_user_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX linked_accounts_one_account_per_person
    ON linked_accounts (tenant, person, channel) WHERE revoked_at IS NULL;

-- A link in progress at the Channel's sign-in: its state, bound to the
-- session that started it, and its PKCE verifier.
CREATE TABLE pending_links (
    state        text        PRIMARY KEY,
    session_hash bytea       NOT NULL REFERENCES sessions (token_hash) ON DELETE CASCADE,
    channel      text        NOT NULL,
    verifier     text        NOT NULL,
    expires_at   timestamptz NOT NULL
);

-- When the Person last authenticated at the issuer, from the ID token's
-- auth_time, or the sign-in itself when the issuer gives none. Linking needs
-- it recent.
ALTER TABLE sessions ADD COLUMN auth_time timestamptz;

-- +goose Down
ALTER TABLE sessions DROP COLUMN auth_time;
DROP TABLE pending_links;
DROP TABLE linked_accounts;
