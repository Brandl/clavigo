-- Only opaque versions use the ordinary credential encryption label. Managed
-- versions have no deliverable fields and bind their ciphertext to the public key.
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
PRAGMA user_version=5;
