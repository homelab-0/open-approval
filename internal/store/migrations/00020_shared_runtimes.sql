-- +goose Up
-- Once enabled, even a higher assignment revision cannot drop gateway
-- confirmation. Replicas predating this contract must not act on its rows.
CREATE TABLE shared_runtimes (
    integration text NOT NULL,
    runtime_id text NOT NULL,
    PRIMARY KEY (integration,runtime_id),
    FOREIGN KEY (integration,runtime_id) REFERENCES interactive_runtimes
);

CREATE POLICY registration_shared ON runtime_sets AS RESTRICTIVE USING (
    current_setting('open_approval.shared',true) = '1' OR
    NOT EXISTS (SELECT FROM integration_tenants i JOIN shared_runtimes USING(integration)
                WHERE i.tenant=runtime_sets.tenant)
);
CREATE POLICY request_shared ON approval_requests AS RESTRICTIVE USING (
    current_setting('open_approval.shared',true) = '1' OR
    NOT EXISTS (SELECT FROM shared_runtimes i WHERE (i.integration,i.runtime_id) =
                  (approval_requests.integration,approval_requests.runtime_id))
);
CREATE POLICY grant_shared ON grants AS RESTRICTIVE USING (
    current_setting('open_approval.shared',true) = '1' OR
    NOT EXISTS (SELECT FROM shared_runtimes i WHERE (i.integration,i.runtime_id) =
                  (grants.integration,grants.runtime_id))
);
CREATE POLICY authorization_shared ON authorizations AS RESTRICTIVE USING (
    current_setting('open_approval.shared',true) = '1' OR
    NOT EXISTS (SELECT FROM shared_runtimes i WHERE (i.integration,i.runtime_id) =
                  (authorizations.integration,authorizations.runtime_id))
);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM shared_runtimes) THEN
        RAISE EXCEPTION 'cannot discard shared registrations';
    END IF;
END $$;
-- +goose StatementEnd
DROP POLICY authorization_shared ON authorizations;
DROP POLICY grant_shared ON grants;
DROP POLICY request_shared ON approval_requests;
DROP POLICY registration_shared ON runtime_sets;
DROP TABLE shared_runtimes;
