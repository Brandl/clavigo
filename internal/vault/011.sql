-- Only enrollments that received a grant authority during pairing are
-- candidates for sealed custody. Never infer a pin for an existing machine.
CREATE TABLE machine_authorities (
    name TEXT PRIMARY KEY REFERENCES machines(name) ON DELETE CASCADE,
    pin BLOB NOT NULL CHECK(length(pin)=32)
) STRICT;
PRAGMA user_version=11;
