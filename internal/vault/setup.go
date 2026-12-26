package vault

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
)

func validOrigin(origin string) bool {
	u, err := credential.HTTPS(origin)
	return err == nil && origin == "https://"+u.Host
}

// Refuse existing paths, including deleted secrets. The preflight avoids an
// unnecessary secret prompt; the transaction repeats it to close the race.
func (v *vault) createAPI(name, origin string) error {
	if !credential.ValidName(name) || !validPath(name) || !validOrigin(origin) {
		return errors.New("use clavigo resources api NAME https://host[:port] without a path")
	}
	const check = `SELECT EXISTS(SELECT 1 FROM resources WHERE name=?1), EXISTS(SELECT 1 FROM secrets WHERE path=?1)`
	available := func(row *sql.Row) error {
		var bound, exists bool
		if err := row.Scan(&bound, &exists); err != nil {
			return err
		}
		if bound {
			return fmt.Errorf("resource %s already exists; check clavigo resources list", name)
		}
		if exists {
			return fmt.Errorf("secret %s already exists; to bind it explicitly use clavigo resources api NAME PATH HTTPS_ORIGIN", name)
		}
		return nil
	}
	if err := available(v.db.QueryRow(check, name)); err != nil {
		return err
	}
	value, err := readValue("Bearer token for " + origin)
	if err != nil {
		return err
	}
	defer clear(value)
	err = v.write(func(tx *sql.Tx) error {
		if err := available(tx.QueryRow(check, name)); err != nil {
			return err
		}
		if err := v.putVersion(tx, name, fields{"value": value}, nil, 0); err != nil {
			return err
		}
		return v.bindTx(tx, name, name, "value", origin, true)
	})
	if err == nil {
		fmt.Fprintf(os.Stderr, "Created secret and API %s for %s. No access granted.\n", name, origin)
	}
	return err
}

// Open only for this invocation. The detached broker independently opens the
// vault and validates the selected names; no management capability is retained.
func openForUnlock(password []byte) (*vault, error) {
	path, key, err := vaultPaths()
	if err != nil {
		return nil, err
	}
	if len(password) == 0 {
		return nil, errors.New("unlock requires a master password")
	}
	box, err := unlockKey(key, password)
	if err != nil {
		return nil, err
	}
	return openDB(path, box)
}

func RegisterForUnlock(password []byte, name, origin string) error {
	v, err := openForUnlock(password)
	if err != nil {
		return err
	}
	defer v.db.Close()
	return v.createAPI(name, origin)
}

type ResourceChoice struct{ Name, Destination string }

func UnlockChoices(password []byte) ([]ResourceChoice, error) {
	v, err := openForUnlock(password)
	if err != nil {
		return nil, err
	}
	defer v.db.Close()
	rows, err := v.db.Query(`SELECT name,target FROM resources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var choices []ResourceChoice
	for rows.Next() {
		var choice ResourceChoice
		var target string
		if err := rows.Scan(&choice.Name, &target); err != nil {
			return nil, err
		}
		switch {
		case target == credential.Disclosure:
			choice.Destination = "PLAINTEXT disclosure (serve alone)"
		case strings.HasPrefix(target, "api+"):
			choice.Destination = fmt.Sprintf("API %q", strings.TrimPrefix(target, "api+"))
		default:
			choice.Destination = fmt.Sprintf("GET %q", target)
		}
		choices = append(choices, choice)
	}
	return choices, rows.Err()
}
