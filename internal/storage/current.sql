PRAGMA user_version=12;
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
CREATE TABLE grants (
    proof BLOB PRIMARY KEY,
    revision TEXT NOT NULL REFERENCES resources(revision) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    expires INTEGER NOT NULL
) STRICT;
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
CREATE TABLE managed_keys (
    secret TEXT NOT NULL,
    version INTEGER NOT NULL,
    public BLOB NOT NULL UNIQUE CHECK(length(public)=32),
    state TEXT NOT NULL CHECK(state IN ('active','retired','revoked')),
    PRIMARY KEY (secret, version),
    FOREIGN KEY (secret, version) REFERENCES versions(secret, version)
) STRICT;
CREATE UNIQUE INDEX one_active_key ON managed_keys(secret) WHERE state='active';
CREATE TRIGGER key_state_transition BEFORE UPDATE ON managed_keys
WHEN NEW.secret!=OLD.secret OR NEW.version!=OLD.version OR NEW.public!=OLD.public
 OR OLD.state='revoked' OR NEW.state='active'
BEGIN SELECT RAISE(ABORT,'invalid managed key transition'); END;
CREATE TABLE machine_tokens (
    name TEXT PRIMARY KEY REFERENCES machines(name) ON DELETE CASCADE,
    digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32)
) STRICT;
CREATE TABLE pairings (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    fingerprint BLOB NOT NULL,
    expires INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('waiting','approved','closed'))
) STRICT;
CREATE TABLE gateway_names (name TEXT PRIMARY KEY) STRICT;
CREATE TABLE operator_devices (
    operator TEXT NOT NULL,
    machine TEXT NOT NULL REFERENCES machines(name) ON DELETE CASCADE,
    PRIMARY KEY (operator, machine)
) STRICT;
CREATE TABLE tuf_keys (
    secret TEXT NOT NULL,
    version INTEGER NOT NULL,
    policy TEXT NOT NULL CHECK(json_valid(policy)),
    PRIMARY KEY (secret, version),
    FOREIGN KEY (secret, version) REFERENCES managed_keys(secret, version)
) STRICT;
CREATE TABLE tuf_versions (
    repository TEXT NOT NULL,
    role TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version>0),
    PRIMARY KEY (repository,role)
) STRICT;
CREATE TABLE machine_authorities (
    name TEXT PRIMARY KEY REFERENCES machines(name) ON DELETE CASCADE,
    pin BLOB NOT NULL CHECK(length(pin)=32)
) STRICT;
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
