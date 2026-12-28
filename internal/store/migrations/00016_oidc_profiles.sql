-- +goose Up
-- Keep only the display label and application-specific role decisions.
-- Empty client IDs distinguish Policy sessions from OIDC role sessions.
ALTER TABLE sessions
    ADD COLUMN display_name text NOT NULL DEFAULT '',
    ADD COLUMN role_client text NOT NULL DEFAULT '',
    ADD COLUMN is_admin boolean NOT NULL DEFAULT false,
    ADD COLUMN is_reviewer boolean NOT NULL DEFAULT false,
    ADD COLUMN role_issued_at timestamptz;

-- +goose Down
ALTER TABLE sessions DROP COLUMN display_name, DROP COLUMN role_client,
    DROP COLUMN is_admin, DROP COLUMN is_reviewer, DROP COLUMN role_issued_at;
