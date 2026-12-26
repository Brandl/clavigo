PRAGMA user_version = 3;

CREATE TABLE vault (
    id INTEGER PRIMARY KEY CHECK(id=1),
    key_check BLOB NOT NULL,
    needs_review INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE secrets (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    version INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE versions (
    secret TEXT NOT NULL REFERENCES secrets(id),
    version INTEGER NOT NULL,
    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fields TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (secret, version)
) STRICT;

CREATE TABLE resources (
    name TEXT PRIMARY KEY,
    revision TEXT NOT NULL UNIQUE,
    secret TEXT NOT NULL REFERENCES secrets(id),
    field TEXT NOT NULL,
    target TEXT NOT NULL
) STRICT;

-- One-use plaintext handoffs are separate from HTTP permissions.
CREATE TABLE grants (
    proof BLOB PRIMARY KEY,
    revision TEXT NOT NULL REFERENCES resources(revision) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    expires INTEGER NOT NULL
) STRICT;

-- Fixed GETs are single-use, exact, version-pinned HTTP grants.
CREATE TABLE api_grants (
    id TEXT PRIMARY KEY,
    proof BLOB NOT NULL,
    revision TEXT NOT NULL REFERENCES resources(revision) ON DELETE CASCADE,
    client TEXT NOT NULL,
    rules TEXT NOT NULL,
    version INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    remaining INTEGER NOT NULL CHECK(remaining >= -1)
) STRICT;

-- Store only the child token digest and issuing client fingerprint.
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE,
    parent BLOB NOT NULL,
    client TEXT NOT NULL,
    project TEXT NOT NULL,
    isolated INTEGER NOT NULL,
    expires INTEGER NOT NULL
) STRICT;

CREATE TRIGGER end_session AFTER DELETE ON sessions BEGIN
    DELETE FROM api_grants WHERE client='session:' || OLD.id;
END;

CREATE TABLE events (
    seq INTEGER PRIMARY KEY,
    at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    action TEXT NOT NULL,
    object TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(detail)),
    command BLOB
) STRICT;
