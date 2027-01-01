-- Persist only configured identity names, never gateway bearers. A stopped
-- gateway must not lose its names when another broker accepts a pairing.
CREATE TABLE gateway_names (name TEXT PRIMARY KEY) STRICT;
PRAGMA user_version=7;
