-- +goose Up
-- One logical key per Integration. A changed authority or Invocation is a
-- conflict, not a new operation. Only the hashes and identifiers needed for
-- replay detection outlive the Authorization. Never cascade history pruning.
CREATE TABLE authorization_operations (
    tenant text NOT NULL,
    integration text NOT NULL,
    runtime_id text NOT NULL,
    operation_key_hash text NOT NULL,
    authority_hash text NOT NULL,
    digest_version integer NOT NULL,
    digest text NOT NULL,
    source text NOT NULL,
    authorization_id uuid UNIQUE NOT NULL,
    PRIMARY KEY (integration, operation_key_hash)
);
ALTER TABLE authorization_operations ENABLE ROW LEVEL SECURITY;
CREATE POLICY read_operations ON authorization_operations FOR SELECT USING (authorization_contract_supported());

-- +goose StatementBegin
CREATE FUNCTION remember_authorization_operation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
    INSERT INTO authorization_operations (
        tenant, integration, runtime_id, operation_key_hash, authority_hash,
        digest_version, digest, source, authorization_id
    ) VALUES (
        NEW.tenant, NEW.integration, NEW.runtime_id, NEW.operation_key_hash, NEW.authority_hash,
        NEW.digest_version, NEW.digest, NEW.source, NEW.id
    );
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
-- Only the trigger can append. Keep caller-controlled schemas out of the
-- owner's search path, including the implicit temporary schema.
-- +goose StatementBegin
DO $$ BEGIN
    EXECUTE format('ALTER FUNCTION remember_authorization_operation() SET search_path = %I, pg_temp', current_schema());
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION remember_authorization_operation() FROM PUBLIC;
CREATE TRIGGER remember_operation AFTER INSERT ON authorizations
    FOR EACH ROW WHEN (NEW.operation_key_hash IS NOT NULL)
    EXECUTE FUNCTION remember_authorization_operation();

-- The released contract starts the report window at authorization. The
-- opt-in contract starts it at dispatch. A never-claimed cancellation is
-- definitive without acquiring a report deadline.
ALTER TABLE authorizations DROP CONSTRAINT authorizations_check,
    ADD CONSTRAINT authorization_claim CHECK ((
        CASE WHEN operation_key_hash IS NULL THEN
            outcome IS NULL OR outcome_due_by IS NOT NULL
        ELSE
            (outcome IS NULL) = (outcome_at IS NULL)
            AND CASE WHEN dispatched_at IS NULL THEN
                claimant_hash IS NULL AND outcome_due_by IS NULL
                AND CASE WHEN replay_blocked AND permission <> 'read'
                    THEN outcome = 'not-executed'
                    ELSE outcome IS NULL
                END
            ELSE
                dispatched_at >= authorized_at AND dispatched_at < dispatch_by
                AND claimant_hash ~ '^[0-9a-f]{64}$'
                AND ((permission = 'read' AND outcome_due_by IS NULL AND outcome IS NULL)
                  OR (permission <> 'read' AND outcome_due_by > dispatched_at))
            END
        END
    ) IS TRUE);

-- Keep v0.3.1 rows as they were, even if two old reports are outstanding.
-- Enforce the new single-writer guarantee across both sources and all keys.
CREATE UNIQUE INDEX authorization_one_open_write
    ON authorizations (integration, runtime_id, digest_version, digest)
    WHERE operation_key_hash IS NOT NULL AND permission <> 'read'
      AND settled_at IS NULL AND (outcome IS NULL OR outcome = 'unknown');
CREATE INDEX authorization_unclaimed ON authorizations (dispatch_by)
    WHERE dispatched_at IS NULL AND dispatch_by IS NOT NULL AND NOT replay_blocked;
CREATE INDEX authorization_session ON authorizations (originating_session)
    WHERE originating_session IS NOT NULL AND NOT replay_blocked;
CREATE INDEX authorization_policy_history ON authorizations (tenant, authorized_at, id)
    WHERE source='policy';

-- +goose StatementBegin
CREATE FUNCTION check_authorization_claim() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.operation_key_hash IS NOT NULL AND (
            (OLD.permission <> 'read' AND OLD.settled_at IS NULL AND (OLD.outcome IS NULL OR OLD.outcome = 'unknown'))
            OR (OLD.dispatched_at IS NULL AND NOT OLD.replay_blocked)
        ) THEN
            RAISE EXCEPTION 'cannot prune an open Authorization' USING ERRCODE='23514';
        END IF;
        RETURN OLD;
    END IF;
    -- Compatibility calls have no operation key. Serialize the two paths
    -- on the same Runtime lock as LockRuntime, without imposing a new
    -- uniqueness constraint on historical v1 writes.
    IF TG_OP = 'INSERT' AND NEW.permission <> 'read' AND EXISTS (SELECT FROM authorization_minimum) THEN
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.integration || E'\x1f' || NEW.runtime_id, 0));
        IF EXISTS (
            SELECT FROM authorizations a
            WHERE a.integration = NEW.integration AND a.runtime_id = NEW.runtime_id
              AND a.digest_version = NEW.digest_version AND a.digest = NEW.digest
              AND a.settled_at IS NULL AND (a.outcome IS NULL OR a.outcome = 'unknown')
              AND ((NEW.operation_key_hash IS NOT NULL AND a.outcome_due_by IS NOT NULL)
                OR (NEW.operation_key_hash IS NULL AND a.operation_key_hash IS NOT NULL AND a.permission <> 'read'))
        ) THEN
            RAISE EXCEPTION 'a matching write is still open' USING ERRCODE='23505';
        END IF;
    END IF;
    IF TG_OP = 'INSERT' AND NEW.operation_key_hash IS NOT NULL THEN
        IF NEW.dispatched_at IS NOT NULL OR NEW.outcome IS NOT NULL OR NEW.replay_blocked THEN
            RAISE EXCEPTION 'Authorization must start unclaimed' USING ERRCODE='23514';
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.dispatched_at IS NULL AND NEW.dispatched_at IS NOT NULL THEN
        IF OLD.replay_blocked OR NEW.replay_blocked OR NEW.outcome IS NOT NULL THEN
            RAISE EXCEPTION 'Authorization cannot be claimed' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER authorization_claim_state BEFORE INSERT OR UPDATE OR DELETE ON authorizations
    FOR EACH ROW EXECUTE FUNCTION check_authorization_claim();

-- Only now is it safe to make the original Grant reference optional.
ALTER TABLE authorizations
    DROP CONSTRAINT authorization_review_only,
    ALTER COLUMN grant_id DROP NOT NULL;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM authorization_minimum) OR EXISTS (SELECT FROM authorization_operations) THEN
        RAISE EXCEPTION 'cannot discard authorization operations';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER authorization_claim_state ON authorizations;
ALTER TABLE authorizations
    ALTER COLUMN grant_id SET NOT NULL,
    ADD CONSTRAINT authorization_review_only CHECK (operation_key_hash IS NULL);
DROP FUNCTION check_authorization_claim();
DROP INDEX authorization_policy_history, authorization_session, authorization_unclaimed, authorization_one_open_write;
ALTER TABLE authorizations DROP CONSTRAINT authorization_claim,
    ADD CONSTRAINT authorizations_check CHECK (outcome IS NULL OR outcome_due_by IS NOT NULL);
DROP TRIGGER remember_operation ON authorizations;
DROP FUNCTION remember_authorization_operation();
DROP TABLE authorization_operations;
