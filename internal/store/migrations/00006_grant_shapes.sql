-- +goose Up
-- An unrecognized declared Permission is kept as declared, and counts as
-- destructive.
ALTER TABLE approval_requests DROP CONSTRAINT approval_requests_declared_permission_check;

-- The Grant shape the Requester suggested, shown to Reviewers as advice.
ALTER TABLE approval_requests ADD COLUMN suggested_shape text
    CHECK (suggested_shape IN ('exact', 'named', 'lease'));

-- +goose Down
ALTER TABLE approval_requests DROP COLUMN suggested_shape;
UPDATE approval_requests SET declared_permission = NULL
WHERE declared_permission NOT IN ('read', 'write', 'destructive');
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_declared_permission_check
    CHECK (declared_permission IN ('read', 'write', 'destructive'));
