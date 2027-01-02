-- +goose Up
-- One immutable agreement per effective action and level. No consent is
-- inferred from a prior Delegation or from permission to submit requests.
CREATE TABLE direct_consents (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    integration text NOT NULL,
    runtime_id text NOT NULL,
    runtime_revision bigint NOT NULL CHECK (runtime_revision > 0),
    policy_version bigint NOT NULL,
    person_id uuid NOT NULL REFERENCES people,
    delegation_id uuid REFERENCES standing_delegations,
    session_authority text,
    session_binding text,
    CHECK ((session_authority IS NULL AND session_binding IS NULL)
           OR (delegation_id IS NOT NULL AND session_authority IS NOT NULL AND session_authority <> ''
               AND session_binding IS NOT NULL AND session_binding ~ '^[0-9a-f]{64}$')),
    connection_id text NOT NULL CHECK (connection_id <> ''),
    account_id text NOT NULL CHECK (account_id <> ''),
    resource text,
    action_id text NOT NULL CHECK (action_id <> '' AND position('*' in action_id)=0),
    permission text NOT NULL CHECK (permission IN ('read','write')),
    accepted_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    withdrawn_at timestamptz,
    CHECK (expires_at > accepted_at AND expires_at <= accepted_at + interval '2160 hours'),
    FOREIGN KEY (tenant,policy_version) REFERENCES policy_versions,
    FOREIGN KEY (integration,runtime_id) REFERENCES runtime_controls
);
CREATE INDEX direct_consent_runtime ON direct_consents(integration,runtime_id,expires_at) WHERE withdrawn_at IS NULL;
ALTER TABLE direct_consents ENABLE ROW LEVEL SECURITY;
CREATE POLICY current_contract ON direct_consents USING (authorization_contract_supported());
ALTER TABLE authorizations
    ADD CONSTRAINT authorization_consent FOREIGN KEY (direct_consent_id) REFERENCES direct_consents,
    DROP CONSTRAINT authorization_no_direct_consent;
CREATE INDEX authorization_consent_replay ON authorizations(direct_consent_id)
    WHERE direct_consent_id IS NOT NULL AND NOT replay_blocked;

-- Resolve the assignment at acceptance, not from an identifier the form
-- supplied. Rotation can subsequently change the registration revision
-- without changing the owner or the historical terms.
-- +goose StatementBegin
CREATE FUNCTION check_direct_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.withdrawn_at IS NOT NULL OR NOT EXISTS (
        SELECT FROM runtime_bindings r JOIN integration_tenants i USING(integration)
        JOIN runtime_sets s USING(tenant)
        JOIN people p ON p.tenant=i.tenant AND p.handle=r.person
        WHERE r.integration=NEW.integration AND r.runtime_id=NEW.runtime_id
          AND i.tenant=NEW.tenant AND s.revision=NEW.runtime_revision
          AND p.person_id=NEW.person_id AND p.member AND NOT p.suspended
        FOR SHARE OF s,p
    ) OR active_runtime_generation(NEW.integration,NEW.runtime_id) IS NULL THEN
        RAISE EXCEPTION 'inactive personal assignment' USING ERRCODE='23514';
    END IF;
    IF NEW.delegation_id IS NULL THEN
        IF EXISTS (SELECT FROM protected_integrations WHERE integration=NEW.integration) THEN
            RAISE EXCEPTION 'protected consent requires Delegation' USING ERRCODE='23514';
        END IF;
    ELSIF NOT EXISTS (
        SELECT FROM standing_delegations d JOIN workload_bindings w USING(integration,runtime_id)
        WHERE d.id=NEW.delegation_id AND d.tenant=NEW.tenant AND d.person_id=NEW.person_id
          AND d.integration=NEW.integration AND d.runtime_id=NEW.runtime_id
          AND d.binding_id=w.binding_id AND d.assignment_revision=w.assignment_revision
          AND d.state='active' AND d.interactive=(NEW.session_binding IS NOT NULL)
          AND d.accepted_at<=NEW.accepted_at AND d.expires_at>=NEW.expires_at AND w.review_due>=NEW.expires_at
          AND NEW.action_id=ANY(d.actions) AND (NEW.permission='read' OR d.ceiling<>'read')
    ) THEN
        RAISE EXCEPTION 'consent exceeds current Delegation' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER current_direct_assignment BEFORE INSERT ON direct_consents
    FOR EACH ROW EXECUTE FUNCTION check_direct_assignment();

-- Restrict withdrawal even if a rollback binary reapplies older grants.
-- +goose StatementBegin
CREATE FUNCTION preserve_direct_consent() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    expected direct_consents%ROWTYPE := OLD;
BEGIN
    IF TG_OP='UPDATE' AND OLD.withdrawn_at IS NULL AND NEW.withdrawn_at IS NOT NULL THEN
        expected.withdrawn_at := NEW.withdrawn_at;
        IF NEW IS NOT DISTINCT FROM expected THEN RETURN NEW; END IF;
    END IF;
    RAISE EXCEPTION 'cannot rewrite direct consent' USING ERRCODE='23514';
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER immutable_direct_consent BEFORE UPDATE OR DELETE ON direct_consents
    FOR EACH ROW EXECUTE FUNCTION preserve_direct_consent();

-- A durable reference alone is insufficient. Recheck at the time of the
-- claim as well. A later withdrawal must never prevent a late report.
-- +goose StatementBegin
CREATE FUNCTION check_personal_consent() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    at_time timestamptz := coalesce(NEW.dispatched_at,NEW.authorized_at);
BEGIN
    IF NOT EXISTS (
        SELECT FROM direct_consents c JOIN people p USING(person_id,tenant)
        JOIN runtime_bindings r USING(integration,runtime_id)
        LEFT JOIN standing_delegations d ON d.id=c.delegation_id
        LEFT JOIN workload_bindings w ON w.integration=c.integration AND w.runtime_id=c.runtime_id
        WHERE c.id=NEW.direct_consent_id AND c.tenant=NEW.tenant
          AND c.integration=NEW.integration AND c.runtime_id=NEW.runtime_id
          AND c.person_id=NEW.person_id AND p.member AND NOT p.suspended AND p.handle=r.person
          AND c.delegation_id IS NOT DISTINCT FROM NEW.delegation_id
          AND c.connection_id=NEW.connection_id AND c.account_id=NEW.account_id
          AND c.resource IS NOT DISTINCT FROM NEW.resource
          AND c.action_id=NEW.action_id AND c.permission=NEW.permission
          AND c.accepted_at<=at_time AND c.expires_at>at_time AND c.withdrawn_at IS NULL
          AND ((c.delegation_id IS NULL AND w.binding_id IS NULL AND EXISTS (
              SELECT FROM runtime_credentials k WHERE k.credential_id=NEW.credential_id
                AND k.integration=r.integration AND k.runtime_id=r.runtime_id AND NOT k.retired
                AND NOT k.compromised AND (k.expires_at IS NULL OR k.expires_at>at_time)))
            OR (d.state='active' AND d.expires_at>at_time AND w.review_due>at_time
              AND d.person_id=c.person_id AND d.assignment_revision=w.assignment_revision AND d.binding_id=w.binding_id
              AND c.action_id=ANY(d.actions) AND (c.permission='read' OR d.ceiling<>'read')
              AND d.interactive=(c.session_binding IS NOT NULL)
              AND (NOT d.interactive OR EXISTS (SELECT FROM originating_sessions s
                  WHERE s.id=NEW.originating_session AND s.person_id=c.person_id AND s.ended_at IS NULL
                    AND s.authority=c.session_authority AND s.binding=c.session_binding))))
        FOR SHARE OF c
    ) THEN
        RAISE EXCEPTION 'missing or mismatched direct consent' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER current_personal_consent BEFORE INSERT OR UPDATE OF dispatched_at ON authorizations
    FOR EACH ROW WHEN (NEW.direct_consent_id IS NOT NULL) EXECUTE FUNCTION check_personal_consent();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM authorization_minimum) THEN
        RAISE EXCEPTION 'cannot discard personal consent';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER current_personal_consent ON authorizations;
DROP FUNCTION check_personal_consent();
DROP INDEX authorization_consent_replay;
ALTER TABLE authorizations DROP CONSTRAINT authorization_consent,
    ADD CONSTRAINT authorization_no_direct_consent CHECK (direct_consent_id IS NULL);
DROP TABLE direct_consents;
DROP FUNCTION preserve_direct_consent();
DROP FUNCTION check_direct_assignment();
