-- +goose Up
-- Empty is valid for anonymous reviewed rules. Reject NULL elements, empty
-- identifiers, duplicate evidence and multidimensional arrays.
-- +goose StatementBegin
CREATE FUNCTION authorization_rule_ids(ids text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT coalesce(array_ndims(ids), 1) = 1 AND cardinality(ids) = (
        SELECT count(DISTINCT id) FROM unnest(ids) AS r(id)
        WHERE id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$'
    )
$$;
-- +goose StatementEnd

-- A released writer supplies only the original columns. Preserve the Grant
-- link and leave evidence it could not have recorded unknown.
ALTER TABLE authorizations
    ADD COLUMN source text NOT NULL DEFAULT 'grant',
    ADD COLUMN policy_version bigint,
    ADD COLUMN runtime_revision bigint,
    ADD COLUMN matched_rule_ids text[],
    ADD COLUMN policy_rule_ids text[],
    ADD COLUMN operation_key_hash text,
    ADD COLUMN principal text,
    ADD COLUMN represented_user text,
    ADD COLUMN person_id uuid REFERENCES people(person_id),
    ADD COLUMN credential_id text REFERENCES runtime_credentials(credential_id),
    ADD COLUMN binding_id text,
    ADD COLUMN assignment_revision bigint,
    ADD COLUMN origin text,
    ADD COLUMN gate_id text,
    ADD COLUMN gateway text,
    ADD COLUMN gateway_route text,
    ADD COLUMN delegation_id uuid REFERENCES standing_delegations(id),
    ADD COLUMN originating_session uuid REFERENCES originating_sessions(id),
    ADD COLUMN direct_consent_id uuid,
    ADD COLUMN connection_id text,
    ADD COLUMN connection_label text,
    ADD COLUMN account_id text,
    ADD COLUMN account_verified boolean,
    ADD COLUMN resource text,
    ADD COLUMN declared_permission text,
    ADD COLUMN permission_source text,
    ADD COLUMN authority_hash text,
    ADD COLUMN dispatch_by timestamptz,
    ADD COLUMN dispatched_at timestamptz,
    ADD COLUMN claimant_hash text,

    -- Keep new operations closed until the minimum and replay guard exist.
    ADD CONSTRAINT authorization_review_only CHECK (operation_key_hash IS NULL),
    -- No direct personal authority until the distinct consent ledger exists.
    ADD CONSTRAINT authorization_no_direct_consent CHECK (direct_consent_id IS NULL),
    ADD CONSTRAINT authorization_policy FOREIGN KEY (tenant, policy_version)
        REFERENCES policy_versions (tenant, version),
    ADD CONSTRAINT authorization_source CHECK ((
        (source = 'grant' AND grant_id IS NOT NULL AND policy_rule_ids IS NULL AND direct_consent_id IS NULL)
        OR (source = 'policy' AND grant_id IS NULL AND policy_version IS NOT NULL
            AND operation_key_hash IS NOT NULL AND permission_source = 'operator'
            AND declared_permission IN ('read','write') AND permission IN ('read','write')
            AND (declared_permission = 'read' OR permission = 'write')
            AND (principal = 'personal') = (direct_consent_id IS NOT NULL)
            AND authorization_rule_ids(policy_rule_ids) AND cardinality(policy_rule_ids) > 0
            AND policy_rule_ids <@ matched_rule_ids)
    ) IS TRUE),
    -- A row is either historical or a complete snapshot. IS TRUE matters:
    -- a bare CHECK accepts NULL, including comparisons with missing fields.
    ADD CONSTRAINT authorization_context CHECK ((
        CASE WHEN policy_version IS NULL THEN
            num_nonnulls(runtime_revision, matched_rule_ids, principal, represented_user, person_id,
                credential_id, binding_id, assignment_revision, origin, gate_id, gateway, gateway_route,
                delegation_id, originating_session, direct_consent_id, connection_id, connection_label,
                account_id, account_verified, resource, declared_permission, permission_source,
                authority_hash, operation_key_hash, dispatch_by, dispatched_at, claimant_hash) = 0
        ELSE
            runtime_revision > 0 AND authorization_rule_ids(matched_rule_ids)
            AND action_id <> '' AND digest_version = 1 AND digest ~ '^[0-9a-f]{64}$'
            AND connection_id <> '' AND connection_label <> '' AND account_id <> ''
            AND account_verified IS NOT NULL
            AND permission_source IN ('legacy','operator','provider','unknown')
            -- v1 treats unfamiliar declarations as destructive. Preserve
            -- that evidence without extending the new operation grammar.
            AND (declared_permission IS NULL OR declared_permission IN ('read','write','destructive')
                 OR (permission_source='legacy' AND permission='destructive'
                     AND char_length(declared_permission) BETWEEN 1 AND 32))
            AND ((principal = 'personal' AND person_id IS NOT NULL AND represented_user <> '')
              OR (principal = 'automation' AND person_id IS NULL AND represented_user IS NULL
                  AND delegation_id IS NULL AND originating_session IS NULL))
            AND ((credential_id IS NOT NULL AND num_nonnulls(binding_id,assignment_revision,
                     origin,gate_id,gateway,gateway_route,delegation_id,originating_session) = 0)
              OR (credential_id IS NULL AND binding_id <> '' AND assignment_revision > 0
                  AND origin <> '' AND gate_id <> '' AND authority_hash ~ '^[0-9a-f]{64}$'
                  AND (gateway IS NULL) = (gateway_route IS NULL)
                  AND (principal = 'personal') = (delegation_id IS NOT NULL)))
        END
    ) IS TRUE),
    ADD CONSTRAINT authorization_operation CHECK ((
        (operation_key_hash IS NULL AND dispatch_by IS NULL AND dispatched_at IS NULL AND claimant_hash IS NULL)
        OR (operation_key_hash ~ '^[0-9a-f]{64}$' AND authority_hash ~ '^[0-9a-f]{64}$'
            AND dispatch_by > authorized_at AND dispatch_by <= authorized_at + interval '30 seconds')
    ) IS TRUE);

-- Check mutable ownership once at insertion. A later reassignment, rotation
-- or retirement cannot change the historical identity or prevent settlement.
-- +goose StatementBegin
CREATE FUNCTION check_authorization_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.grant_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM grants g WHERE g.id = NEW.grant_id AND g.tenant = NEW.tenant
            AND g.integration = NEW.integration AND g.runtime_id = NEW.runtime_id
            AND (NEW.policy_version IS NULL OR (g.connection_id = NEW.connection_id
                AND g.represented_user IS NOT DISTINCT FROM NEW.represented_user))
    ) THEN
        RAISE EXCEPTION 'Grant does not belong to this scope' USING ERRCODE='23514';
    END IF;
    IF NEW.policy_version IS NULL THEN RETURN NEW; END IF;
    IF NOT EXISTS (
        SELECT FROM runtime_bindings r JOIN integration_tenants i USING (integration)
        JOIN runtime_sets s USING (tenant)
        WHERE r.integration = NEW.integration AND r.runtime_id = NEW.runtime_id
          AND i.tenant = NEW.tenant AND s.revision = NEW.runtime_revision
          AND r.person = coalesce(NEW.represented_user, '')
          AND (r.person = '' OR EXISTS (SELECT FROM people p
              WHERE p.tenant = i.tenant AND p.handle = r.person AND p.person_id = NEW.person_id))
    ) THEN
        RAISE EXCEPTION 'Authorization registration mismatch' USING ERRCODE='23514';
    END IF;
    IF NEW.credential_id IS NOT NULL THEN
        IF NOT EXISTS (SELECT FROM runtime_credentials c WHERE c.credential_id = NEW.credential_id
            AND c.integration = NEW.integration AND c.runtime_id = NEW.runtime_id)
            OR EXISTS (SELECT FROM protected_integrations WHERE integration = NEW.integration) THEN
            RAISE EXCEPTION 'Authorization credential mismatch' USING ERRCODE='23514';
        END IF;
    ELSIF NOT EXISTS (
        SELECT FROM workload_bindings w JOIN protected_integrations i USING (integration)
        WHERE w.integration = NEW.integration AND w.runtime_id = NEW.runtime_id
          AND w.binding_id = NEW.binding_id AND w.assignment_revision = NEW.assignment_revision
          AND w.origin = NEW.origin AND i.gate_id = NEW.gate_id
          AND (NEW.gateway IS NOT NULL) = EXISTS (SELECT FROM shared_runtimes s
              WHERE s.integration = w.integration AND s.runtime_id = w.runtime_id)
          AND (NEW.originating_session IS NOT NULL) = EXISTS (SELECT FROM interactive_runtimes x
              WHERE x.integration = w.integration AND x.runtime_id = w.runtime_id)
    ) THEN
        RAISE EXCEPTION 'Authorization workload mismatch' USING ERRCODE='23514';
    END IF;
    IF NEW.delegation_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM standing_delegations d WHERE d.id = NEW.delegation_id AND d.tenant = NEW.tenant
          AND d.integration = NEW.integration AND d.runtime_id = NEW.runtime_id
          AND d.person_id = NEW.person_id AND d.binding_id = NEW.binding_id
          AND d.assignment_revision = NEW.assignment_revision AND d.interactive = (NEW.originating_session IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'Authorization Delegation mismatch' USING ERRCODE='23514';
    END IF;
    IF NEW.originating_session IS NOT NULL AND NOT EXISTS (
        SELECT FROM originating_sessions s WHERE s.id = NEW.originating_session
          AND s.tenant = NEW.tenant AND s.person_id = NEW.person_id
    ) THEN
        RAISE EXCEPTION 'Authorization session mismatch' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER authorization_owner BEFORE INSERT ON authorizations
    FOR EACH ROW EXECUTE FUNCTION check_authorization_owner();

-- A rollback binary may reapply its older, broader service grants. Keep
-- the evidence immutable independently of column permissions.
-- +goose StatementBegin
CREATE FUNCTION protect_authorization() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    expected authorizations%ROWTYPE := OLD;
BEGIN
    IF NOT OLD.replay_blocked THEN
        expected.replay_blocked := NEW.replay_blocked;
    END IF;
    IF OLD.operation_key_hash IS NOT NULL AND OLD.dispatched_at IS NULL AND OLD.outcome IS NULL THEN
        expected.dispatched_at := NEW.dispatched_at;
        expected.claimant_hash := NEW.claimant_hash;
        expected.outcome_due_by := NEW.outcome_due_by;
    END IF;
    IF OLD.outcome IS NULL THEN
        expected.outcome := NEW.outcome;
        expected.outcome_at := NEW.outcome_at;
    END IF;
    IF OLD.outcome = 'unknown' AND OLD.settled_at IS NULL THEN
        expected.settled_outcome := NEW.settled_outcome;
        expected.settled_at := NEW.settled_at;
        expected.settled_by := NEW.settled_by;
        expected.settled_by_kind := NEW.settled_by_kind;
    END IF;
    IF NEW IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'cannot rewrite Authorization evidence' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER immutable_authorization BEFORE UPDATE ON authorizations
    FOR EACH ROW EXECUTE FUNCTION protect_authorization();

-- +goose Down
DROP TRIGGER immutable_authorization ON authorizations;
DROP FUNCTION protect_authorization();
DROP TRIGGER authorization_owner ON authorizations;
DROP FUNCTION check_authorization_owner();
ALTER TABLE authorizations
    DROP CONSTRAINT authorization_context,
    DROP CONSTRAINT authorization_operation,
    DROP CONSTRAINT authorization_source,
    DROP CONSTRAINT authorization_policy,
    DROP COLUMN principal,
    DROP COLUMN represented_user,
    DROP COLUMN person_id,
    DROP COLUMN credential_id,
    DROP COLUMN binding_id,
    DROP COLUMN assignment_revision,
    DROP COLUMN origin,
    DROP COLUMN gate_id,
    DROP COLUMN gateway,
    DROP COLUMN gateway_route,
    DROP COLUMN delegation_id,
    DROP COLUMN originating_session,
    DROP COLUMN direct_consent_id,
    DROP COLUMN connection_id,
    DROP COLUMN connection_label,
    DROP COLUMN account_id,
    DROP COLUMN account_verified,
    DROP COLUMN resource,
    DROP COLUMN declared_permission,
    DROP COLUMN permission_source,
    DROP COLUMN authority_hash,
    DROP COLUMN dispatch_by,
    DROP COLUMN dispatched_at,
    DROP COLUMN claimant_hash,
    DROP COLUMN operation_key_hash,
    DROP COLUMN policy_rule_ids,
    DROP COLUMN matched_rule_ids,
    DROP COLUMN runtime_revision,
    DROP COLUMN policy_version,
    DROP COLUMN source;
DROP FUNCTION authorization_rule_ids(text[]);
