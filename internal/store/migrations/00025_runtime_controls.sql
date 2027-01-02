-- +goose Up
-- Only the operator enrolls a Runtime, after activating the compatible
-- writer. A Policy reload or secret rotation must never reset this row.
CREATE TABLE runtime_controls (
    integration text NOT NULL,
    runtime_id text NOT NULL,
    contract smallint NOT NULL DEFAULT 2 REFERENCES authorization_minimum(minimum),
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    consent_revision bigint NOT NULL DEFAULT 1 CHECK (consent_revision > 0),
    paused boolean NOT NULL DEFAULT false,
    disabled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (integration,runtime_id),
    FOREIGN KEY (integration,runtime_id) REFERENCES runtime_bindings
);
ALTER TABLE runtime_controls ENABLE ROW LEVEL SECURITY;
CREATE POLICY read_controls ON runtime_controls FOR SELECT USING (authorization_contract_supported());
CREATE POLICY change_controls ON runtime_controls FOR UPDATE USING (authorization_contract_supported());

-- +goose StatementBegin
CREATE FUNCTION preserve_runtime_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT ((NEW.generation = OLD.generation + 1 AND NEW.consent_revision = OLD.consent_revision)
        OR (NEW.generation = OLD.generation AND NEW.consent_revision = OLD.consent_revision + 1
            AND NEW.paused = OLD.paused AND NEW.disabled = OLD.disabled)) OR
       (NEW.integration,NEW.runtime_id) IS DISTINCT FROM (OLD.integration,OLD.runtime_id) THEN
        RAISE EXCEPTION 'stale Runtime generation' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER next_runtime_generation BEFORE UPDATE ON runtime_controls
    FOR EACH ROW EXECUTE FUNCTION preserve_runtime_generation();

-- Capture the generation at the start of an Attempt, never at the end of
-- a wait or confirmation.
ALTER TABLE authorizations ADD COLUMN runtime_generation bigint,
    ADD CONSTRAINT authorization_generation CHECK (
        (operation_key_hash IS NULL) = (runtime_generation IS NULL));

-- A generation identifies a Runtime lifecycle, never a Person or a
-- credential. Identity and invocation scope must be verified separately.
-- +goose StatementBegin
CREATE FUNCTION active_runtime_generation(text,text) RETURNS bigint LANGUAGE sql AS $$
        SELECT c.generation FROM runtime_controls c JOIN runtime_bindings r USING (integration,runtime_id)
        LEFT JOIN workload_bindings w USING (integration,runtime_id)
        WHERE c.integration=$1 AND c.runtime_id=$2 AND NOT c.paused AND NOT c.disabled
          AND r.enabled AND NOT r.retired AND NOT r.suspended AND NOT coalesce(w.disabled,false)
        FOR SHARE OF c
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION check_runtime_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.operation_key_hash IS NULL THEN
        IF EXISTS (SELECT FROM runtime_controls WHERE integration=NEW.integration AND runtime_id=NEW.runtime_id) THEN
            RAISE EXCEPTION 'enrolled Runtime requires an Attempt' USING ERRCODE='23514';
        END IF;
    ELSIF NEW.runtime_generation IS NULL OR
        active_runtime_generation(NEW.integration, NEW.runtime_id) IS DISTINCT FROM NEW.runtime_generation THEN
        RAISE EXCEPTION 'inactive Runtime or stale Attempt' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER current_runtime_generation BEFORE INSERT OR UPDATE OF dispatched_at ON authorizations
    FOR EACH ROW EXECUTE FUNCTION check_runtime_generation();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM authorization_minimum) THEN
        RAISE EXCEPTION 'cannot discard Runtime controls';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER current_runtime_generation ON authorizations;
DROP FUNCTION check_runtime_generation();
DROP FUNCTION active_runtime_generation(text,text);
ALTER TABLE authorizations DROP COLUMN runtime_generation;
DROP TABLE runtime_controls;
DROP FUNCTION preserve_runtime_generation();
