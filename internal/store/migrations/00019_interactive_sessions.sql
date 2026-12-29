-- +goose Up
-- Both modes require an accepted assignment. Interactive consent is an
-- upper bound on individual sessions and can never authorize offline use.
ALTER TABLE standing_delegations ADD COLUMN interactive boolean NOT NULL DEFAULT false;
CREATE TABLE interactive_runtimes (
    integration text NOT NULL,
    runtime_id text NOT NULL,
    PRIMARY KEY (integration,runtime_id),
    FOREIGN KEY (integration,runtime_id) REFERENCES workload_bindings
);

-- This correlation ID is independent of every browser credential. Keep
-- termination even after all the requests have left the retention window.
CREATE TABLE originating_sessions (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    authority text NOT NULL,
    person_id uuid NOT NULL REFERENCES people,
    binding text NOT NULL,
    ended_at timestamptz
);
ALTER TABLE approval_requests ADD COLUMN originating_session uuid REFERENCES originating_sessions;
CREATE INDEX session_requests ON approval_requests (originating_session)
    WHERE originating_session IS NOT NULL;
DROP INDEX approval_requests_one_pending;
CREATE UNIQUE INDEX approval_requests_one_pending
    ON approval_requests (integration, runtime_id, digest_version, digest, originating_session)
    NULLS NOT DISTINCT WHERE state = 'pending';

-- Older replicas cannot interpret session restrictions.
CREATE POLICY registration_interactive ON runtime_sets AS RESTRICTIVE USING (
    current_setting('open_approval.interactive',true) = '1' OR
    NOT EXISTS (SELECT FROM integration_tenants i JOIN interactive_runtimes USING(integration)
                WHERE i.tenant=runtime_sets.tenant)
);
CREATE POLICY request_interactive ON approval_requests AS RESTRICTIVE USING (
    current_setting('open_approval.interactive',true) = '1' OR
    NOT EXISTS (SELECT FROM interactive_runtimes i WHERE (i.integration,i.runtime_id) =
                  (approval_requests.integration,approval_requests.runtime_id))
);
CREATE POLICY grant_interactive ON grants AS RESTRICTIVE USING (
    current_setting('open_approval.interactive',true) = '1' OR
    NOT EXISTS (SELECT FROM interactive_runtimes i WHERE (i.integration,i.runtime_id) =
                  (grants.integration,grants.runtime_id))
);
CREATE POLICY authorization_interactive ON authorizations AS RESTRICTIVE USING (
    current_setting('open_approval.interactive',true) = '1' OR
    NOT EXISTS (SELECT FROM interactive_runtimes i WHERE (i.integration,i.runtime_id) =
                  (authorizations.integration,authorizations.runtime_id))
);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT FROM interactive_runtimes) THEN
        RAISE EXCEPTION 'cannot discard interactive registrations';
    END IF;
END $$;
-- +goose StatementEnd
DROP POLICY authorization_interactive ON authorizations;
DROP POLICY grant_interactive ON grants;
DROP POLICY request_interactive ON approval_requests;
DROP POLICY registration_interactive ON runtime_sets;
DROP INDEX approval_requests_one_pending;
ALTER TABLE approval_requests DROP COLUMN originating_session;
DROP TABLE originating_sessions;
CREATE UNIQUE INDEX approval_requests_one_pending
    ON approval_requests (integration, runtime_id, digest_version, digest) WHERE state='pending';
DROP TABLE interactive_runtimes;
ALTER TABLE standing_delegations DROP COLUMN interactive;
