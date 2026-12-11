-- +goose Up
-- Inbox sessions: server-side and opaque. The cookie holds a random token;
-- only its SHA-256 hash is stored.
CREATE TABLE sessions (
    token_hash   bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    -- Who signed in. Both are null while a sign-in is in progress.
    issuer       text,
    subject      text,
    -- While signing in: the OIDC state, nonce, PKCE verifier and the path
    -- to return to. Null once signed in.
    login        jsonb,
    created_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    -- The absolute end of the session, however busy it is.
    expires_at   timestamptz NOT NULL,
    CHECK ((subject IS NULL) = (issuer IS NULL)),
    CHECK ((subject IS NULL) <> (login IS NULL))
);

CREATE INDEX sessions_expires_at ON sessions (expires_at);

-- +goose Down
DROP TABLE sessions;
