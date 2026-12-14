-- +goose Up
-- The sweep finds what has passed its expiry.
CREATE INDEX approval_requests_pending_expiry ON approval_requests (expires_at) WHERE state = 'pending';
CREATE INDEX grants_active_expiry ON grants (expires_at) WHERE state = 'active';

-- When a Grant was revoked; who revoked it is on the audit trail.
ALTER TABLE grants ADD COLUMN revoked_at timestamptz;

-- +goose Down
ALTER TABLE grants DROP COLUMN revoked_at;
DROP INDEX grants_active_expiry;
DROP INDEX approval_requests_pending_expiry;
