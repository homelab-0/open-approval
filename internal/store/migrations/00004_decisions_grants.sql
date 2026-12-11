-- +goose Up
ALTER TABLE approval_requests ADD COLUMN decided_at timestamptz;

-- A Decision is one Reviewer's verdict on an Approval Request. Decisions are
-- never edited: a Reviewer decides a request at most once.
CREATE TABLE decisions (
    id                  uuid PRIMARY KEY,
    approval_request_id uuid        NOT NULL REFERENCES approval_requests (id),
    tenant              text        NOT NULL,
    reviewer            text        NOT NULL,
    verdict             text        NOT NULL CHECK (verdict IN ('approve', 'deny')),
    -- The Grant shape an approving Decision chose.
    shape               text CHECK (shape IN ('exact', 'named', 'lease')),
    via                 text        NOT NULL CHECK (via IN ('inbox')),
    decided_at          timestamptz NOT NULL,
    UNIQUE (approval_request_id, reviewer),
    CHECK ((verdict = 'approve') = (shape IS NOT NULL))
);

-- +goose StatementBegin
CREATE FUNCTION decisions_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'decisions are never edited';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER decisions_immutable
    BEFORE UPDATE ON decisions
    FOR EACH ROW EXECUTE FUNCTION decisions_immutable();

-- A Grant authorizes Invocations that fall within its shape until it
-- expires, is revoked or, if one-time, is consumed.
CREATE TABLE grants (
    id                  uuid PRIMARY KEY,
    tenant              text        NOT NULL,
    integration         text        NOT NULL,
    runtime_id          text        NOT NULL,
    represented_user    text,
    approval_request_id uuid        NOT NULL UNIQUE REFERENCES approval_requests (id),
    shape               text        NOT NULL CHECK (shape IN ('exact', 'named', 'lease')),
    connection_id       text        NOT NULL,
    account_id          text        NOT NULL,
    -- An exact action id, or "<service>.*".
    action_pattern      text        NOT NULL,
    -- NULL: the Invocation carries no resource.
    resource            text,
    ceiling             text        NOT NULL CHECK (ceiling IN ('read', 'write', 'destructive')),
    -- Bound for an Exact-Action Grant only.
    digest_version      integer,
    digest              text,
    one_time            boolean     NOT NULL,
    state               text        NOT NULL CHECK (state IN ('active', 'consumed', 'expired', 'revoked')),
    issued_at           timestamptz NOT NULL,
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    CHECK ((digest IS NULL) = (digest_version IS NULL)),
    CHECK (shape <> 'exact' OR (digest IS NOT NULL AND one_time))
);

CREATE INDEX grants_active ON grants (integration, runtime_id) WHERE state = 'active';

-- An Authorization is one Invocation authorized under a Grant. A write or
-- destructive one is a claim: it awaits the Integration's Outcome report.
CREATE TABLE authorizations (
    id                  uuid PRIMARY KEY,
    tenant              text        NOT NULL,
    integration         text        NOT NULL,
    runtime_id          text        NOT NULL,
    grant_id            uuid        NOT NULL REFERENCES grants (id),
    action_id           text        NOT NULL,
    permission          text        NOT NULL CHECK (permission IN ('read', 'write', 'destructive')),
    digest_version      integer     NOT NULL,
    digest              text        NOT NULL,
    authorized_at       timestamptz NOT NULL,
    -- Set for a claim.
    outcome_due_by      timestamptz,
    outcome             text CHECK (outcome IN ('executed', 'not-executed', 'unknown')),
    outcome_at          timestamptz,
    CHECK (outcome IS NULL OR outcome_due_by IS NOT NULL)
);

-- +goose Down
DROP TABLE authorizations;
DROP TABLE grants;
DROP TRIGGER decisions_immutable ON decisions;
DROP FUNCTION decisions_immutable();
DROP TABLE decisions;
ALTER TABLE approval_requests DROP COLUMN decided_at;
