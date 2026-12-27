-- Eligible devices can present an operator identity, never act as one by
-- possession alone. No existing or newly paired machine inherits a row.
CREATE TABLE operator_devices (
    operator TEXT NOT NULL,
    machine TEXT NOT NULL REFERENCES machines(name) ON DELETE CASCADE,
    PRIMARY KEY (operator, machine)
) STRICT;
PRAGMA user_version=8;
