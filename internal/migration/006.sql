-- Old, revoked machine names remain reserved. No bearer is stored in the vault.
CREATE TABLE machine_tokens (
    name TEXT PRIMARY KEY REFERENCES machines(name) ON DELETE CASCADE,
    digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32)
) STRICT;

-- Only the live TLS handler knows which request to complete. Keep closed
-- codes reserved for the whole window, including after a disconnect.
CREATE TABLE pairings (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    fingerprint BLOB NOT NULL,
    expires INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('waiting','approved','closed'))
) STRICT;

PRAGMA user_version=6;
