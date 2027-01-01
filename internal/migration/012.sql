CREATE TABLE scoped_grants (
    id TEXT PRIMARY KEY,
    remaining INTEGER NOT NULL CHECK(remaining>=0),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
) STRICT;
CREATE TABLE scoped_leaves (
    grant_id TEXT NOT NULL REFERENCES scoped_grants(id) ON DELETE CASCADE,
    secret TEXT NOT NULL REFERENCES secrets(id),
    ticket BLOB NOT NULL CHECK(json_valid(CAST(ticket AS TEXT))),
    record BLOB,
    PRIMARY KEY(grant_id,secret)
) STRICT;
CREATE TABLE scoped_uses (
    grant_id TEXT NOT NULL REFERENCES scoped_grants(id) ON DELETE CASCADE,
    attempt TEXT NOT NULL,
    committed INTEGER NOT NULL,
    machine TEXT NOT NULL,
    project TEXT NOT NULL,
    action TEXT NOT NULL,
    secret TEXT NOT NULL,
    field TEXT NOT NULL,
    version INTEGER NOT NULL,
    PRIMARY KEY(grant_id,attempt)
) STRICT;
PRAGMA user_version=12;
