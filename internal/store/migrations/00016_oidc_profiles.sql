-- +goose Up
-- Keep only the display label and application-specific role decisions.
-- Empty client IDs distinguish Policy sessions from OIDC role sessions.
ALTER TABLE sessions
    ADD COLUMN display_name text NOT NULL DEFAULT '',
    ADD COLUMN role_client text NOT NULL DEFAULT '',
    ADD COLUMN is_admin boolean NOT NULL DEFAULT false,
    ADD COLUMN is_reviewer boolean NOT NULL DEFAULT false,
    ADD COLUMN role_epoch bigint NOT NULL DEFAULT 0;

-- Keep the latest assertion independent of session logout and expiry.
CREATE TABLE role_assertions (
    person_id uuid PRIMARY KEY REFERENCES people(person_id),
    issued_at timestamptz NOT NULL,
    is_admin boolean NOT NULL,
    is_reviewer boolean NOT NULL
);

-- Reverting to a previous Policy document must not revive its sessions.
CREATE TABLE role_sources (
    tenant text PRIMARY KEY,
    oidc boolean NOT NULL,
    epoch bigint NOT NULL
);

ALTER TABLE channel_cursors ADD COLUMN reviewers text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE channel_cursors DROP COLUMN reviewers;
DROP TABLE role_sources, role_assertions;
ALTER TABLE sessions DROP COLUMN display_name, DROP COLUMN role_client,
    DROP COLUMN is_admin, DROP COLUMN is_reviewer, DROP COLUMN role_epoch;
