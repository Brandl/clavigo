-- Authority reset, not a credential conversion. Keep retired names and
-- certificate-pinned resources: a fresh enrollment cannot inherit either.
DELETE FROM pairings;
DELETE FROM project_grants;
DELETE FROM sessions;
DELETE FROM grants;
DELETE FROM api_grants;
DELETE FROM operator_devices;
DELETE FROM machine_tokens;
UPDATE machines SET revoked=1, management='', auditor=0;
PRAGMA user_version=10;
