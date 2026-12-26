-- A retired name and certificate cannot silently acquire a replacement's authority.
CREATE TABLE machines (
    name TEXT PRIMARY KEY,
    certificate BLOB NOT NULL UNIQUE,
    management TEXT NOT NULL,
    auditor INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE project_grants (
    id TEXT PRIMARY KEY,
    machine TEXT NOT NULL REFERENCES machines(name) ON DELETE CASCADE,
    session TEXT REFERENCES sessions(id) ON DELETE CASCADE,
    directory TEXT NOT NULL,
    profile TEXT NOT NULL,
    mappings TEXT NOT NULL CHECK(json_valid(mappings)),
    follow INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    remaining INTEGER NOT NULL CHECK(remaining >= -1)
) STRICT;

PRAGMA user_version = 4;
