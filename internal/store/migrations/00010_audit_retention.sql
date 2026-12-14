-- +goose Up
-- How far each Tenant's audit chain has been copied to stdout
-- (OA_AUDIT_STDOUT). One replica copies at a time; a crash between writing
-- and recording repeats lines, never skips them.
CREATE TABLE audit_export_cursors (
    tenant text   PRIMARY KEY,
    seq    bigint NOT NULL
);

-- +goose StatementBegin
-- The one way to delete audit events (ADR-0004): the start of a Tenant's
-- chain, through p_through, once a retention.pruned checkpoint later in the
-- chain accounts for it. It runs as the table's owner, so the service's role
-- needs only EXECUTE, and refuses events younger than the 30-day minimum by
-- the database's clock, whatever the service asks. Returns how many it
-- deleted.
CREATE FUNCTION prune_audit_events(p_tenant text, p_through bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    deleted bigint;
BEGIN
    IF EXISTS (SELECT 1 FROM audit_events
               WHERE tenant = p_tenant AND seq <= p_through
                 AND occurred_at > now() - interval '30 days') THEN
        RAISE EXCEPTION 'audit events younger than 30 days are kept'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM audit_events
                   WHERE tenant = p_tenant AND seq > p_through AND type = 'retention.pruned'
                     AND event->'data'->>'through_seq' = p_through::text) THEN
        RAISE EXCEPTION 'no retention.pruned checkpoint accounts for seq %', p_through
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM set_config('open_approval.audit_retention', 'on', true);
    DELETE FROM audit_events WHERE tenant = p_tenant AND seq <= p_through;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The function sees only its own schema's tables, never a temporary table a
-- caller made to shadow one: pg_temp, searched first by default, goes last.
DO $$
BEGIN
    EXECUTE format('ALTER FUNCTION prune_audit_events(text, bigint) SET search_path = %I, pg_temp', current_schema());
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION prune_audit_events(text, bigint) FROM PUBLIC;

-- +goose Down
DROP FUNCTION prune_audit_events(text, bigint);
DROP TABLE audit_export_cursors;
