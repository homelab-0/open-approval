-- +goose Up
-- Snapshot the assignment admitted by the service. Older rows deliberately
-- have no snapshot. Today's registration cannot attest a historical call.
ALTER TABLE protected_requests
    ADD COLUMN runtime_name text,
    ADD COLUMN origin text,
    ADD COLUMN gate_id text,
    ADD COLUMN binding_id text,
    ADD COLUMN assignment_revision bigint,
    ADD COLUMN gateway text,
    ADD COLUMN gateway_route text,
    ADD CONSTRAINT request_identity_complete CHECK (
        (num_nonnulls(origin, gate_id, binding_id, assignment_revision) = 0 AND gateway IS NULL)
        OR (origin IS NOT NULL AND gate_id IS NOT NULL AND binding_id IS NOT NULL AND assignment_revision > 0
            AND assignment_revision IS NOT NULL)
    ),
    ADD CONSTRAINT gateway_pair CHECK ((gateway IS NULL) = (gateway_route IS NULL));

CREATE INDEX approval_requests_runtime_time ON approval_requests(integration, runtime_id, created_at DESC);

-- +goose Down
DROP INDEX approval_requests_runtime_time;
ALTER TABLE protected_requests
    DROP COLUMN runtime_name,
    DROP COLUMN origin,
    DROP COLUMN gate_id,
    DROP COLUMN binding_id,
    DROP COLUMN assignment_revision,
    DROP COLUMN gateway,
    DROP COLUMN gateway_route;
