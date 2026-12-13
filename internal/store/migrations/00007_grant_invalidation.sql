-- +goose Up
-- A Grant keeps the provider account it was approved for, told apart by its
-- verified account id, or else by the connection's label.
ALTER TABLE grants
    ADD COLUMN connection_label text,
    ADD COLUMN account_verified boolean;
UPDATE grants g
SET connection_label = r.connection_label, account_verified = r.account_verified
FROM approval_requests r
WHERE r.id = g.approval_request_id;
ALTER TABLE grants
    ALTER COLUMN connection_label SET NOT NULL,
    ALTER COLUMN account_verified SET NOT NULL;

-- Authorization looks at every Grant of the Runtime on the connection that
-- ended recently, not only the active ones, to say why none applies.
DROP INDEX grants_active;
CREATE INDEX grants_recent ON grants (integration, runtime_id, connection_id, expires_at);

-- Why a request was cancelled.
ALTER TABLE approval_requests
    ADD COLUMN cancel_reason text,
    ADD CONSTRAINT approval_requests_cancel_reason
        CHECK ((state = 'cancelled') = (cancel_reason IS NOT NULL));

-- An Invocation showing another provider account cancels the pending
-- requests on its connection.
CREATE INDEX approval_requests_pending_connection
    ON approval_requests (integration, connection_id) WHERE state = 'pending';

-- +goose Down
DROP INDEX approval_requests_pending_connection;
ALTER TABLE approval_requests
    DROP CONSTRAINT approval_requests_cancel_reason,
    DROP COLUMN cancel_reason;
DROP INDEX grants_recent;
CREATE INDEX grants_active ON grants (integration, runtime_id) WHERE state = 'active';
ALTER TABLE grants DROP COLUMN connection_label, DROP COLUMN account_verified;
