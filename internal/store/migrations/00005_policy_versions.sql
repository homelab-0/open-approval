-- +goose Up
-- Every distinct Policy document a Tenant has had in force. A version is
-- identified by the SHA-256 of the document and numbered per Tenant in the
-- order first loaded; loading a stored document again changes nothing, so
-- replicas agree on the numbers. Versions are never edited.
CREATE TABLE policy_versions (
    tenant    text        NOT NULL,
    version   bigint      NOT NULL CHECK (version > 0),
    hash      text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    -- Where the document was read from.
    source    text        NOT NULL,
    document  text        NOT NULL,
    loaded_at timestamptz NOT NULL,
    PRIMARY KEY (tenant, version),
    UNIQUE (tenant, hash)
);

-- +goose StatementBegin
CREATE FUNCTION policy_versions_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'policy versions are never edited';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER policy_versions_immutable
    BEFORE UPDATE ON policy_versions
    FOR EACH ROW EXECUTE FUNCTION policy_versions_immutable();

-- Each distinct invalid document a Policy file has held, so that it is
-- recorded once however often, and by however many replicas, it is read.
CREATE TABLE policy_rejections (
    source      text        NOT NULL,
    hash        text        NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    rejected_at timestamptz NOT NULL,
    PRIMARY KEY (source, hash)
);

-- The Tenant each Integration first belonged to. Stored requests, Grants
-- and claims name only their Integration, so an Integration id never moves
-- to another Tenant: a Policy that moves one is rejected.
CREATE TABLE integration_tenants (
    integration text        PRIMARY KEY,
    tenant      text        NOT NULL,
    bound_at    timestamptz NOT NULL
);

-- An Integration with stored records belongs to the Tenant of its earliest.
INSERT INTO integration_tenants (integration, tenant, bound_at)
SELECT DISTINCT ON (integration) integration, tenant, at
FROM (
    SELECT integration, tenant, created_at AS at FROM approval_requests
    UNION ALL
    SELECT integration, tenant, issued_at FROM grants
    UNION ALL
    SELECT integration, tenant, authorized_at FROM authorizations
) AS records
ORDER BY integration, at;

-- The Policy version in force when each was created, for audit. Rows from
-- before versions were recorded have none.
ALTER TABLE approval_requests ADD COLUMN policy_version bigint;
ALTER TABLE decisions ADD COLUMN policy_version bigint;
ALTER TABLE grants ADD COLUMN policy_version bigint;

-- +goose Down
DROP TABLE integration_tenants;
ALTER TABLE grants DROP COLUMN policy_version;
ALTER TABLE decisions DROP COLUMN policy_version;
ALTER TABLE approval_requests DROP COLUMN policy_version;
DROP TABLE policy_rejections;
DROP TRIGGER policy_versions_immutable ON policy_versions;
DROP FUNCTION policy_versions_immutable();
DROP TABLE policy_versions;
