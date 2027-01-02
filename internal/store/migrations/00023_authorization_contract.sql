-- +goose Up
-- Empty until an explicit operator activation. The protected API version
-- alone cannot identify a process that understands both authority sources.
CREATE TABLE authorization_minimum (
    minimum smallint PRIMARY KEY DEFAULT 2 CHECK (minimum = 2),
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE authorization_minimum ENABLE ROW LEVEL SECURITY;
CREATE POLICY read_minimum ON authorization_minimum FOR SELECT USING (true);

-- +goose StatementBegin
CREATE FUNCTION preserve_authorization_minimum() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the authorization minimum is permanent' USING ERRCODE='23514';
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER permanent_minimum BEFORE UPDATE OR DELETE OR TRUNCATE ON authorization_minimum
    FOR EACH STATEMENT EXECUTE FUNCTION preserve_authorization_minimum();

-- This is a mixed-version fence for the non-owner service role. Check it
-- on each statement, including cached responses and already-open sessions.
-- +goose StatementBegin
CREATE FUNCTION authorization_contract_supported() RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT NOT EXISTS (SELECT FROM authorization_minimum)
        OR coalesce(current_setting('open_approval.authorization_contract', true), '') = '2'
$$;
-- +goose StatementEnd

CREATE POLICY contract_registration ON runtime_sets AS RESTRICTIVE USING (authorization_contract_supported());
CREATE POLICY contract_requests ON approval_requests AS RESTRICTIVE USING (authorization_contract_supported());
CREATE POLICY contract_grants ON grants AS RESTRICTIVE USING (authorization_contract_supported());
CREATE POLICY contract_authorizations ON authorizations AS RESTRICTIVE USING (authorization_contract_supported());
CREATE POLICY contract_replies ON idempotency_keys AS RESTRICTIVE USING (authorization_contract_supported());

ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY contract_sessions ON sessions USING (authorization_contract_supported());
ALTER TABLE protected_operations ENABLE ROW LEVEL SECURITY;
CREATE POLICY contract_operations ON protected_operations USING (authorization_contract_supported());
ALTER TABLE protected_attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY contract_attempts ON protected_attempts USING (authorization_contract_supported());
ALTER TABLE protected_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY contract_protected_requests ON protected_requests USING (authorization_contract_supported());
ALTER TABLE originating_sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY contract_originating_sessions ON originating_sessions USING (authorization_contract_supported());

-- +goose StatementBegin
CREATE FUNCTION check_authorization_contract() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    contract text := coalesce(current_setting('open_approval.authorization_contract', true), '');
    active boolean := EXISTS (SELECT FROM authorization_minimum);
BEGIN
    IF active AND contract <> '2' THEN
        RAISE EXCEPTION 'incompatible authorization contract' USING ERRCODE='42501';
    END IF;
    IF (NEW.source = 'policy' OR NEW.operation_key_hash IS NOT NULL) AND NOT active THEN
        RAISE EXCEPTION 'authorization contract inactive' USING ERRCODE='23514';
    END IF;
    -- Only the released writer can still use its original column list.
    IF (active OR contract <> '') AND NEW.policy_version IS NULL THEN
        RAISE EXCEPTION 'missing authorization context' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER authorization_contract BEFORE INSERT ON authorizations
    FOR EACH ROW EXECUTE FUNCTION check_authorization_contract();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM authorization_minimum) THEN
        RAISE EXCEPTION 'cannot discard the authorization minimum';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER authorization_contract ON authorizations;
DROP FUNCTION check_authorization_contract();
DROP POLICY contract_originating_sessions ON originating_sessions;
ALTER TABLE originating_sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY contract_protected_requests ON protected_requests;
ALTER TABLE protected_requests DISABLE ROW LEVEL SECURITY;
DROP POLICY contract_attempts ON protected_attempts;
ALTER TABLE protected_attempts DISABLE ROW LEVEL SECURITY;
DROP POLICY contract_operations ON protected_operations;
ALTER TABLE protected_operations DISABLE ROW LEVEL SECURITY;
DROP POLICY contract_sessions ON sessions;
ALTER TABLE sessions DISABLE ROW LEVEL SECURITY;
DROP POLICY contract_replies ON idempotency_keys;
DROP POLICY contract_authorizations ON authorizations;
DROP POLICY contract_grants ON grants;
DROP POLICY contract_requests ON approval_requests;
DROP POLICY contract_registration ON runtime_sets;
DROP FUNCTION authorization_contract_supported();
DROP TABLE authorization_minimum;
DROP FUNCTION preserve_authorization_minimum();
