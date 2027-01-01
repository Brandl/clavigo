package storage

import (
	"errors"
	"os"
)

const BackupLabel = "clavigo/v1/backup"
const SnapshotLimit = 128 << 20

const ClearAccess = `DELETE FROM sessions; DELETE FROM grants; DELETE FROM api_grants; DELETE FROM machines; UPDATE vault SET needs_review=1`
const ClearPaired = `DELETE FROM pairings; ` + ClearAccess
const ClearAuthority = `DELETE FROM scoped_grants; ` + ClearPaired

// Recovery never restores signing authority. Keep public history, but discard
// sealed seeds and revoke even versions that were active at snapshot time.
// Repeat on restore for snapshots made before seed removal was introduced.
const ClearSigningKeys = `
UPDATE versions SET ciphertext=x'' WHERE (secret,version) IN (SELECT secret,version FROM managed_keys);
UPDATE managed_keys SET state='revoked' WHERE state!='revoked';`

func ReadSnapshot(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > SnapshotLimit {
		return nil, errors.New("expected a regular snapshot no larger than 128 MiB")
	}
	return os.ReadFile(path)
}
