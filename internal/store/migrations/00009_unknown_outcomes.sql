-- +goose Up
-- An unknown Outcome keeps outcome = 'unknown' once settled: the settlement
-- records what a person, or a late report, said happened.
ALTER TABLE authorizations
    ADD COLUMN settled_outcome  text CHECK (settled_outcome IN ('executed', 'not-executed')),
    ADD COLUMN settled_at       timestamptz,
    ADD COLUMN settled_by_kind  text CHECK (settled_by_kind IN ('person', 'integration')),
    ADD COLUMN settled_by       text,
    ADD CONSTRAINT authorizations_settlement CHECK (
        (settled_at IS NULL AND settled_outcome IS NULL AND settled_by_kind IS NULL AND settled_by IS NULL)
        OR (outcome IS NOT NULL AND outcome = 'unknown' AND settled_at IS NOT NULL AND settled_outcome IS NOT NULL
            AND settled_by_kind IS NOT NULL AND settled_by IS NOT NULL)
    );

-- Claims that may be unsettled: unreported or unknown, not yet settled.
CREATE INDEX authorizations_unsettled ON authorizations (integration, runtime_id, digest)
    WHERE outcome_due_by IS NOT NULL AND settled_at IS NULL AND (outcome IS NULL OR outcome = 'unknown');

-- Claims awaiting a report, for the sweep to time out.
CREATE INDEX authorizations_awaiting_outcome ON authorizations (outcome_due_by)
    WHERE outcome IS NULL AND outcome_due_by IS NOT NULL;

-- +goose Down
DROP INDEX authorizations_awaiting_outcome;
DROP INDEX authorizations_unsettled;
ALTER TABLE authorizations
    DROP CONSTRAINT authorizations_settlement,
    DROP COLUMN settled_by,
    DROP COLUMN settled_by_kind,
    DROP COLUMN settled_at,
    DROP COLUMN settled_outcome;
