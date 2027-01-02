-- +goose Up
-- One bounded lookup per visible registration, including reviewed calls.
CREATE INDEX authorization_runtime_history ON authorizations
    (tenant, integration, runtime_id, authorized_at DESC, id DESC);
CREATE INDEX audit_recent_authority ON audit_events (occurred_at)
    WHERE type IN ('authorization.allowed','authorization.denied','approval_request.refused','decision.refused');

-- +goose Down
DROP INDEX audit_recent_authority;
DROP INDEX authorization_runtime_history;
