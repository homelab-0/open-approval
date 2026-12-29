-- +goose Up
-- Web disablement is independent of Policy and emergency suspension.
ALTER TABLE workload_bindings
    ADD COLUMN disabled boolean NOT NULL DEFAULT false,
    ADD COLUMN generation bigint NOT NULL DEFAULT 1,
    ADD COLUMN reviewed_at timestamptz,
    ADD COLUMN review_due timestamptz;

-- Reserve replaced IDs as well as the current and retired Runtime rows.
CREATE TABLE replaced_workloads (
    integration text NOT NULL,
    runtime_id text NOT NULL,
    assignment_revision bigint NOT NULL,
    origin text UNIQUE,
    binding_id text,
    UNIQUE (integration,binding_id),
    PRIMARY KEY (integration,runtime_id,assignment_revision),
    FOREIGN KEY (integration,runtime_id) REFERENCES workload_bindings
);

CREATE TABLE standing_delegations (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    integration text NOT NULL,
    runtime_id text NOT NULL,
    assignment_revision bigint NOT NULL,
    binding_id text NOT NULL,
    person_id uuid NOT NULL REFERENCES people,
    administrator uuid NOT NULL REFERENCES people,
    actions text[] NOT NULL CHECK (cardinality(actions)>0),
    ceiling text NOT NULL CHECK (ceiling IN ('read','write','destructive')),
    days integer NOT NULL CHECK (days BETWEEN 1 AND 90),
    proposed_at timestamptz NOT NULL,
    accepted_at timestamptz,
    expires_at timestamptz,
    state text NOT NULL CHECK (state IN ('proposed','active','declined','revoked','expired')),
    FOREIGN KEY (integration,runtime_id) REFERENCES workload_bindings,
    CHECK (state <> 'active' OR (accepted_at IS NOT NULL AND expires_at IS NOT NULL))
);
-- A pending renewal never silently replaces active consent.
CREATE UNIQUE INDEX one_open_delegation ON standing_delegations(integration,runtime_id,state)
    WHERE state IN ('proposed','active');
CREATE INDEX audit_workload ON audit_events(tenant,(event->>'integration'),(event->>'requester'),seq DESC)
    WHERE event ? 'requester';
CREATE INDEX delegation_expiry ON standing_delegations(expires_at) WHERE state='active';
ALTER TABLE protected_requests ADD COLUMN delegation_id uuid REFERENCES standing_delegations;

-- Pre-consent binaries must not issue Decisions or serve protected work
-- during a rolling upgrade. The existing v1 fence remains in force.
CREATE POLICY registration_consent ON runtime_sets AS RESTRICTIVE USING (
    current_setting('open_approval.delegations',true) = '1' OR
    NOT EXISTS (SELECT FROM integration_tenants i JOIN protected_integrations USING(integration)
                WHERE i.tenant=runtime_sets.tenant)
);
CREATE POLICY request_consent ON approval_requests AS RESTRICTIVE USING (
    current_setting('open_approval.delegations',true) = '1' OR
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration=approval_requests.integration)
);
CREATE POLICY grant_consent ON grants AS RESTRICTIVE USING (
    current_setting('open_approval.delegations',true) = '1' OR
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration=grants.integration)
);
CREATE POLICY authorization_consent ON authorizations AS RESTRICTIVE USING (
    current_setting('open_approval.delegations',true) = '1' OR
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration=authorizations.integration)
);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM replaced_workloads) OR EXISTS (SELECT FROM standing_delegations) OR EXISTS (SELECT FROM workload_bindings WHERE disabled) THEN
        RAISE EXCEPTION 'cannot discard consent or disabled assignments';
    END IF;
END $$;
-- +goose StatementEnd
DROP POLICY authorization_consent ON authorizations;
DROP POLICY grant_consent ON grants;
DROP POLICY request_consent ON approval_requests;
DROP POLICY registration_consent ON runtime_sets;
ALTER TABLE protected_requests DROP COLUMN delegation_id;
DROP INDEX audit_workload;
DROP TABLE standing_delegations;
DROP TABLE replaced_workloads;
ALTER TABLE workload_bindings DROP COLUMN review_due, DROP COLUMN reviewed_at, DROP COLUMN generation, DROP COLUMN disabled;
