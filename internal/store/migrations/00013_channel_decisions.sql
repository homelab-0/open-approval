-- +goose Up
-- A Decision may come from a button pressed in a Channel, from the Linked
-- Account the button was sent to.
ALTER TABLE decisions DROP CONSTRAINT decisions_via_check;
ALTER TABLE decisions ADD CONSTRAINT decisions_via_check CHECK (via IN ('inbox', 'discord'));
ALTER TABLE decisions ADD COLUMN linked_account_id uuid REFERENCES linked_accounts (id);
ALTER TABLE decisions ADD CONSTRAINT decisions_channel_account CHECK ((via = 'inbox') = (linked_account_id IS NULL));
CREATE INDEX decisions_linked_account ON decisions (linked_account_id) WHERE linked_account_id IS NOT NULL;

-- Each Decision from a Linked Account is confirmed to it by a direct
-- message, so that its owner notices one they didn't make.
ALTER TABLE channel_messages ADD COLUMN decision_id uuid REFERENCES decisions (id) ON DELETE CASCADE;
ALTER TABLE channel_messages DROP CONSTRAINT channel_messages_kind_check;
ALTER TABLE channel_messages ADD CONSTRAINT channel_messages_kind_check CHECK (kind IN ('request', 'outcome_unknown', 'decision'));
ALTER TABLE channel_messages ADD CONSTRAINT channel_messages_decision CHECK ((kind = 'decision') = (decision_id IS NOT NULL));
ALTER TABLE channel_messages ADD CONSTRAINT channel_messages_decision_once UNIQUE (decision_id, linked_account_id);

-- The presses handled lately, so that one the platform delivers twice is
-- handled once. A platform delivers again only soon after, so a day is kept.
CREATE TABLE channel_presses (
    channel     text        NOT NULL,
    event_id    text        NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (channel, event_id)
);
CREATE INDEX channel_presses_received ON channel_presses (received_at);

-- +goose Down
DROP TABLE channel_presses;
DELETE FROM channel_messages WHERE kind = 'decision';
ALTER TABLE channel_messages DROP CONSTRAINT channel_messages_decision_once;
ALTER TABLE channel_messages DROP CONSTRAINT channel_messages_decision;
ALTER TABLE channel_messages DROP CONSTRAINT channel_messages_kind_check;
ALTER TABLE channel_messages ADD CONSTRAINT channel_messages_kind_check CHECK (kind IN ('request', 'outcome_unknown'));
ALTER TABLE channel_messages DROP COLUMN decision_id;
DROP INDEX decisions_linked_account;
ALTER TABLE decisions DROP CONSTRAINT decisions_channel_account;
ALTER TABLE decisions DROP COLUMN linked_account_id;
ALTER TABLE decisions DROP CONSTRAINT decisions_via_check;
ALTER TABLE decisions ADD CONSTRAINT decisions_via_check CHECK (via IN ('inbox'));
