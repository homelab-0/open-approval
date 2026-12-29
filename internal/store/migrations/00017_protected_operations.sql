-- +goose Up
-- A Gate identifies exactly one Integration. Its owner is already immutable in
-- integration_tenants. Keep this boundary even after the last Runtime retires.
CREATE TABLE protected_integrations (
    integration text PRIMARY KEY REFERENCES integration_tenants(integration),
    gate_id text UNIQUE NOT NULL,
    minimum_api smallint NOT NULL DEFAULT 2 CHECK (minimum_api = 2),
    minimum_trust text NOT NULL DEFAULT 'workload' CHECK (minimum_trust = 'workload')
);

CREATE TABLE workload_bindings (
    integration text NOT NULL REFERENCES protected_integrations(integration),
    runtime_id text NOT NULL,
    origin text UNIQUE NOT NULL,
    binding_id text NOT NULL,
    assignment_revision bigint NOT NULL CHECK (assignment_revision > 0),
    scope_hash text NOT NULL,
    PRIMARY KEY (integration,runtime_id),
    UNIQUE (integration,binding_id),
    FOREIGN KEY (integration,runtime_id) REFERENCES runtime_bindings
);

-- Retain the original authority independently of renewable evidence.
CREATE TABLE protected_requests (
    request_id uuid PRIMARY KEY REFERENCES approval_requests(id) ON DELETE CASCADE,
    authority text NOT NULL,
    invocation text NOT NULL
);

-- Only hashes of logical operations and observations, never reusable proof
-- or cached HTTP responses. Tombstones survive history pruning, so an old
-- delivery cannot become a new dispatch simply because its result expired.
CREATE TABLE protected_operations (
    integration text NOT NULL REFERENCES protected_integrations(integration),
    key_hash text NOT NULL,
    signature text NOT NULL,
    request_id uuid,
    authorization_id uuid UNIQUE,
    dispatched_at timestamptz,
    PRIMARY KEY (integration,key_hash),
    CHECK (request_id IS NULL OR authorization_id IS NULL),
    CHECK (dispatched_at IS NULL OR authorization_id IS NOT NULL)
);
CREATE TABLE protected_attempts (
    integration text NOT NULL REFERENCES protected_integrations(integration),
    attempt_id uuid NOT NULL,
    signature text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (integration,attempt_id)
);
CREATE INDEX protected_attempts_expiry ON protected_attempts(expires_at);

-- Older service binaries do not declare a reader/writer version. Deny
-- those connections protected rows, including fast v1 replay. The deployment
-- must use a separate non-owner service login without BYPASSRLS. This version
-- fence is for mixed binaries, never authentication of a database client.
ALTER TABLE runtime_sets ENABLE ROW LEVEL SECURITY;
CREATE POLICY registration_version ON runtime_sets USING (
    current_setting('open_approval.api_version',true) = '2' OR
    NOT EXISTS (SELECT FROM integration_tenants i JOIN protected_integrations USING(integration)
                WHERE i.tenant = runtime_sets.tenant)
);
ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY request_version ON approval_requests USING (
    current_setting('open_approval.api_version',true) = '2' OR
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration = approval_requests.integration)
);
ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY grant_version ON grants USING (
    current_setting('open_approval.api_version',true) = '2' OR
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration = grants.integration)
);
ALTER TABLE authorizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY authorization_version ON authorizations USING (
    current_setting('open_approval.api_version',true) = '2' OR
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration = authorizations.integration)
);
ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY credential_keys_only ON idempotency_keys USING (
    NOT EXISTS (SELECT FROM protected_integrations p WHERE p.integration = idempotency_keys.integration)
);

-- +goose Down
-- A database downgrade would remove the authorization floor.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM protected_integrations) THEN
        RAISE EXCEPTION 'cannot drop protected registrations';
    END IF;
END $$;
-- +goose StatementEnd
DROP POLICY credential_keys_only ON idempotency_keys;
ALTER TABLE idempotency_keys DISABLE ROW LEVEL SECURITY;
DROP POLICY authorization_version ON authorizations;
ALTER TABLE authorizations DISABLE ROW LEVEL SECURITY;
DROP POLICY grant_version ON grants;
ALTER TABLE grants DISABLE ROW LEVEL SECURITY;
DROP POLICY request_version ON approval_requests;
ALTER TABLE approval_requests DISABLE ROW LEVEL SECURITY;
DROP POLICY registration_version ON runtime_sets;
ALTER TABLE runtime_sets DISABLE ROW LEVEL SECURITY;
DROP TABLE protected_attempts;
DROP TABLE protected_operations;
DROP TABLE protected_requests;
DROP TABLE workload_bindings;
DROP TABLE protected_integrations;
