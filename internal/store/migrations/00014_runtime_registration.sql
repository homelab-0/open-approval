-- +goose Up
-- Revisions cover the entire Tenant's Runtime set, including omissions.
CREATE TABLE runtime_sets (
    tenant text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision >= 0),
    fingerprint text NOT NULL
);
-- Existing installations must explicitly adopt a verified baseline.
INSERT INTO runtime_sets
SELECT tenant, 0, '' FROM policy_versions
UNION SELECT tenant, 0, '' FROM integration_tenants;

CREATE TABLE runtime_bindings (
    integration text NOT NULL REFERENCES integration_tenants(integration),
    runtime_id text NOT NULL,
    person text NOT NULL,
    enabled boolean NOT NULL,
    retired boolean NOT NULL DEFAULT false,
    suspended boolean NOT NULL DEFAULT false,
    PRIMARY KEY (integration, runtime_id)
);

CREATE TABLE runtime_credentials (
    credential_id text PRIMARY KEY,
    integration text NOT NULL,
    runtime_id text NOT NULL,
    expires_at timestamptz,
    retired boolean NOT NULL DEFAULT false,
    compromised boolean NOT NULL DEFAULT false,
    FOREIGN KEY (integration,runtime_id) REFERENCES runtime_bindings
);
CREATE INDEX runtime_credentials_current ON runtime_credentials (integration,runtime_id) WHERE NOT retired;

ALTER TABLE authorizations ADD COLUMN replay_blocked boolean NOT NULL DEFAULT false;

-- Old replicas must fail closed even on their fast idempotency replay
-- path. Retain all keys, but require the new lookup contract on every POST.
ALTER TABLE idempotency_keys RENAME COLUMN key TO retry_key;

-- Previously issued Grants predate the revision counter. Require new
-- writers (including the reload worker) to identify the revision they saw.
ALTER TABLE grants ADD COLUMN runtime_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE grants ALTER COLUMN runtime_revision DROP DEFAULT;

-- +goose Down
ALTER TABLE grants DROP COLUMN runtime_revision;
ALTER TABLE idempotency_keys RENAME COLUMN retry_key TO key;
ALTER TABLE authorizations DROP COLUMN replay_blocked;
DROP TABLE runtime_credentials;
DROP TABLE runtime_bindings;
DROP TABLE runtime_sets;
