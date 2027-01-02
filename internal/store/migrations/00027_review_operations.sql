-- +goose Up
-- Request keys must never become dispatch keys, even when the request
-- itself ages out. No input, response body or credential is retained.
CREATE TABLE review_operations (
    integration text NOT NULL REFERENCES integration_tenants(integration),
    operation_key_hash text NOT NULL CHECK (operation_key_hash ~ '^[0-9a-f]{64}$'),
    signature text NOT NULL CHECK (signature ~ '^[0-9a-f]{64}$'),
    request_id uuid NOT NULL,
    PRIMARY KEY (integration,operation_key_hash)
);
ALTER TABLE review_operations ENABLE ROW LEVEL SECURITY;
CREATE POLICY read_review_operations ON review_operations FOR SELECT USING (authorization_contract_supported());
CREATE POLICY save_review_operations ON review_operations FOR INSERT WITH CHECK (
    authorization_contract_supported() AND EXISTS (SELECT FROM authorization_minimum)
    AND EXISTS (SELECT FROM approval_requests a WHERE a.id=review_operations.request_id
        AND a.integration=review_operations.integration)
);

ALTER TABLE approval_requests ADD COLUMN permission_source text CHECK (permission_source IN ('operator','provider','unknown'));
-- A rule-only edit need not rotate credentials. Pin its version under
-- the same lock as registration to refuse stale replicas after reload.
ALTER TABLE runtime_sets ADD COLUMN operation_policy bigint,
    ADD CONSTRAINT current_operation_policy FOREIGN KEY (tenant,operation_policy) REFERENCES policy_versions;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM authorization_minimum) THEN
        RAISE EXCEPTION 'cannot discard operation history';
    END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE runtime_sets DROP COLUMN operation_policy;
ALTER TABLE approval_requests DROP COLUMN permission_source;
DROP TABLE review_operations;
