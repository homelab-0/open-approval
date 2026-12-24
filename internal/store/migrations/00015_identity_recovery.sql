-- +goose Up
-- Existing documents record first use, not the active file or default issuer.
CREATE TABLE identity_baselines (tenant text PRIMARY KEY, approved text NOT NULL DEFAULT '');
INSERT INTO identity_baselines (tenant) SELECT tenant FROM runtime_sets;

-- Sign-in starts before the issuer reveals which Person it concerns.
-- A transactional counter orders recovery commits without relying on clocks.
CREATE TABLE identity_epoch (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    epoch bigint NOT NULL DEFAULT 0
);
INSERT INTO identity_epoch DEFAULT VALUES;

CREATE TABLE people (
    login_epoch bigint NOT NULL DEFAULT 0,
    person_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant text NOT NULL REFERENCES runtime_sets(tenant),
    handle text NOT NULL,
    binding text NOT NULL UNIQUE,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    member boolean NOT NULL DEFAULT true,
    suspended boolean NOT NULL DEFAULT false,
    UNIQUE (tenant, handle)
);
-- Includes reserved replacements and superseded bindings, never recycled.
CREATE TABLE identity_history (
    binding text PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES people(person_id)
);
CREATE TABLE identity_recoveries (
    operation uuid PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES people(person_id),
    revision bigint NOT NULL,
    intent text NOT NULL,
    authorizer text NOT NULL,
    completed boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX one_pending_recovery ON identity_recoveries(person_id) WHERE NOT completed;
ALTER TABLE sessions ADD COLUMN person_id uuid REFERENCES people(person_id);
CREATE INDEX sessions_person ON sessions(person_id);

-- +goose Down
ALTER TABLE sessions DROP COLUMN person_id;
DROP TABLE identity_recoveries, identity_history, people, identity_baselines, identity_epoch;
