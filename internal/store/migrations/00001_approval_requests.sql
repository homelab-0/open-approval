-- +goose Up
CREATE TABLE approval_requests (
    id                   uuid PRIMARY KEY,
    tenant               text        NOT NULL,
    integration          text        NOT NULL,
    runtime_id           text        NOT NULL,
    represented_user     text,
    connection_id        text        NOT NULL,
    connection_label     text        NOT NULL,
    account_id           text        NOT NULL,
    account_verified     boolean     NOT NULL,
    action_id            text        NOT NULL,
    action_title         text        NOT NULL,
    action_description   text,
    declared_permission  text CHECK (declared_permission IN ('read', 'write', 'destructive')),
    declared_scopes      text[]      NOT NULL DEFAULT '{}',
    effective_permission text        NOT NULL CHECK (effective_permission IN ('read', 'write', 'destructive')),
    resource             text,
    digest_version       integer     NOT NULL,
    digest               text        NOT NULL,
    preview              jsonb       NOT NULL DEFAULT '[]',
    requirement_count    integer     NOT NULL CHECK (requirement_count > 0),
    state                text        NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'cancelled')),
    created_at           timestamptz NOT NULL,
    expires_at           timestamptz NOT NULL
);

-- At most one pending request per Runtime and digest: the dedupe guarantee.
CREATE UNIQUE INDEX approval_requests_one_pending
    ON approval_requests (integration, runtime_id, digest_version, digest)
    WHERE state = 'pending';

CREATE TABLE idempotency_keys (
    integration  text        NOT NULL,
    key          text        NOT NULL,
    request_hash bytea       NOT NULL,
    -- status, content_type and body are set before the claim's transaction commits.
    status       integer,
    content_type text,
    body         bytea,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (integration, key)
);

-- +goose Down
DROP TABLE idempotency_keys;
DROP TABLE approval_requests;
