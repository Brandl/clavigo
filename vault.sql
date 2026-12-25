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

-- Only approved, unspent grants survive a restart. Unbinding a resource
-- deletes its grants even when a new resource reuses the same name.
CREATE TABLE grants (
    proof BLOB PRIMARY KEY,
    revision TEXT NOT NULL REFERENCES resources(revision) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    expires INTEGER NOT NULL
) STRICT;

CREATE TABLE events (
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    action TEXT NOT NULL,
    object TEXT NOT NULL,
    actor TEXT NOT NULL
) STRICT;
