-- +goose Up
-- The audit trail (ADR-0004): append-only, written in the same transaction as
-- each change, and hash-chained per Tenant so tampering is detectable.
CREATE TABLE audit_events (
    id                  uuid        PRIMARY KEY,
    tenant              text        NOT NULL,
    -- Position in the Tenant's chain: 1, 2, 3, ...
    seq                 bigint      NOT NULL CHECK (seq > 0),
    type                text        NOT NULL,
    occurred_at         timestamptz NOT NULL,
    approval_request_id uuid,
    -- The whole event; hash = SHA-256(prev_hash || JCS(event)).
    event               jsonb       NOT NULL,
    prev_hash           bytea       NOT NULL CHECK (length(prev_hash) = 32),
    hash                bytea       NOT NULL CHECK (length(hash) = 32),
    UNIQUE (tenant, seq)
);

CREATE INDEX audit_events_approval_request
    ON audit_events (approval_request_id) WHERE approval_request_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Only the retention job may delete, and it says so for its transaction.
    IF TG_OP = 'DELETE' AND current_setting('open_approval.audit_retention', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_append_only_rows
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

CREATE TRIGGER audit_events_append_only_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

-- The role running migrations is the service's role: leave it INSERT and SELECT.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM PUBLIC, CURRENT_USER;

-- +goose Down
DROP TABLE audit_events;
DROP FUNCTION audit_events_append_only();
