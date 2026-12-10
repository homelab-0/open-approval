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

-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- The retention prune deletes, and says so for its transaction. The
    -- setting gives nothing to the service's role, which holds no DELETE
    -- (store.Migrate grants it INSERT and SELECT only); the prune will run
    -- as a function owned by the table's owner.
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

REVOKE ALL ON audit_events FROM PUBLIC;

-- +goose Down
DROP TABLE audit_events;
DROP FUNCTION audit_events_append_only();
