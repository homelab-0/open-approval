-- +goose Up
-- An unrecognized declared Permission is kept as declared, and counts as
-- destructive.
ALTER TABLE approval_requests DROP CONSTRAINT approval_requests_declared_permission_check;

-- The Grant shape the Requester suggested, shown to Reviewers as advice.
ALTER TABLE approval_requests ADD COLUMN suggested_shape text
    CHECK (suggested_shape IN ('exact', 'named', 'lease'));

-- What an approving Decision chose besides the shape: one-time or
-- reusable, the Permission ceiling and the lifetime. Only the last
-- approver's choice issues a Grant. Decisions recorded before this are
-- never edited, so the check holds for new ones only (NOT VALID).
ALTER TABLE decisions
    ADD COLUMN one_time boolean,
    ADD COLUMN ceiling text CHECK (ceiling IN ('read', 'write', 'destructive')),
    ADD COLUMN lifetime_seconds bigint CHECK (lifetime_seconds > 0),
    ADD CONSTRAINT decisions_choice CHECK (
        (shape IS NULL) = (one_time IS NULL) AND (shape IS NULL) = (ceiling IS NULL)
        AND (shape IS NULL) = (lifetime_seconds IS NULL)) NOT VALID;

-- +goose Down
ALTER TABLE decisions DROP CONSTRAINT decisions_choice,
    DROP COLUMN one_time, DROP COLUMN ceiling, DROP COLUMN lifetime_seconds;
ALTER TABLE approval_requests DROP COLUMN suggested_shape;
UPDATE approval_requests SET declared_permission = NULL
WHERE declared_permission NOT IN ('read', 'write', 'destructive');
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_declared_permission_check
    CHECK (declared_permission IN ('read', 'write', 'destructive'));
