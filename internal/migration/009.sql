-- No existing key acquires a publishing purpose. The policy is also bound to
-- the encrypted seed, so dropping a policy cannot create an unrestricted key.
CREATE TABLE tuf_keys (
    secret TEXT NOT NULL,
    version INTEGER NOT NULL,
    policy TEXT NOT NULL CHECK(json_valid(policy)),
    PRIMARY KEY (secret, version),
    FOREIGN KEY (secret, version) REFERENCES managed_keys(secret, version)
) STRICT;

-- A key change must not reset the published sequence for a repository role.
CREATE TABLE tuf_versions (
    repository TEXT NOT NULL,
    role TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version>0),
    PRIMARY KEY (repository,role)
) STRICT;
PRAGMA user_version=9;
