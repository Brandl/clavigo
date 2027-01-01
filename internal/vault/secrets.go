package vault

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Brandl/clavigo/internal/credential"
)

type fields map[string][]byte

// ValidPath checks a proposed destination before previewing a local import.
func ValidPath(path string) bool { return validPath(path) }

func validPath(path string) bool {
	if !utf8.ValidString(path) || strings.ContainsFunc(path, unicode.IsControl) {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Read one object explicitly: duplicate JSON names must not silently overwrite a field.
func namedFields(data []byte) (fields, error) {
	invalid := errors.New("expected one JSON object with distinct field names and nonempty string values")
	if !utf8.Valid(data) {
		return nil, invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	out := fields{}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		var value string
		if err != nil || !ok || !credential.ValidName(name) || out[name] != nil || d.Decode(&value) != nil || value == "" {
			return nil, invalid
		}
		out[name] = []byte(value)
	}
	if _, err := d.Token(); err != nil || len(out) == 0 || d.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	return out, nil
}

func versionLabel(id string, n int) []byte { return fmt.Appendf(nil, "clavigo/v1/secret/%s/%d", id, n) }

func (v *vault) readVersion(tx *sql.Tx, id string, n int) (fields, error) {
	var sealed []byte
	if err := tx.QueryRow(`SELECT ciphertext FROM versions WHERE secret=?1 AND version=?2 AND NOT EXISTS(SELECT 1 FROM managed_keys WHERE secret=?1)`, id, n).Scan(&sealed); err != nil {
		return nil, err
	}
	plain, err := v.box.Open(nil, nil, sealed, versionLabel(id, n))
	defer clear(plain)
	var values fields
	if err != nil || json.Unmarshal(plain, &values) != nil {
		return nil, errors.New("credential authentication failed")
	}
	return values, nil
}

func (v *vault) put(path string, values fields, description *string, rollback int) error {
	return v.write(func(tx *sql.Tx) error { return v.putVersion(tx, path, values, description, rollback, "operator") })
}

func (v *vault) putVersion(tx *sql.Tx, path string, values fields, description *string, rollback int, actor string) error {
	var id string
	var n int
	var deleted, managed bool
	err := tx.QueryRow(`SELECT id,version,deleted,EXISTS(SELECT 1 FROM managed_keys WHERE secret=s.id) FROM secrets s WHERE path=?`, path).Scan(&id, &n, &deleted, &managed)
	if managed {
		return errors.New("managed keys cannot be replaced or rolled back; use clavigo keys rotate")
	}
	switch {
	case err == sql.ErrNoRows && rollback == 0:
		id = rand.Text()
		if _, err = tx.Exec(`INSERT INTO secrets VALUES(?,?,'',0,0)`, id, path); err != nil {
			return err
		}
	case err != nil:
		return err
	case deleted:
		return errors.New("secret is deleted; restore it first")
	case rollback != 0:
		values, err = v.readVersion(tx, id, rollback)
		if err != nil {
			return err
		}
	}
	if err := checkBindings(tx, id, values); err != nil {
		return err
	}
	n++
	plain, err := json.Marshal(values)
	if err != nil {
		return err
	}
	sealed := v.box.Seal(nil, nil, plain, versionLabel(id, n))
	clear(plain)
	names, _ := json.Marshal(slices.Sorted(maps.Keys(values)))
	if _, err = tx.Exec(`INSERT INTO versions(secret,version,fields,ciphertext) VALUES(?,?,?,?)`, id, n, string(names), sealed); err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE secrets SET version=?,description=coalesce(?,description) WHERE id=?`, n, description, id); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM grants WHERE revision IN (SELECT revision FROM resources WHERE secret=?)`, id); err != nil {
		return err
	}
	if err := invalidateGrants(tx, id, true); err != nil {
		return err
	}
	return event(tx, "version", fmt.Sprintf("%s@%d", id, n), actor)
}

func checkBindings(tx *sql.Tx, id string, values fields) error {
	rows, err := tx.Query(`SELECT name,field,target FROM resources WHERE secret=?`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, field, target string
		if err := rows.Scan(&name, &field, &target); err != nil {
			return err
		}
		if !compatible(values[field], target) {
			return fmt.Errorf("resource %s requires a compatible %s field", name, field)
		}
	}
	return rows.Err()
}

func invalidateGrants(tx *sql.Tx, id string, rotation bool) error {
	if err := invalidateDelegations(tx, id, "", ""); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM project_grants WHERE (follow=0 OR NOT ?) AND EXISTS(SELECT 1 FROM json_each(mappings) WHERE json_extract(value,'$.id')=?)`, rotation, id)
	return err
}

func change(tx *sql.Tx, action, path, to, actor string) error {
	var id string
	var deleted bool
	if err := tx.QueryRow(`SELECT id,deleted FROM secrets s WHERE path=? AND NOT EXISTS(SELECT 1 FROM managed_keys WHERE secret=s.id)`, path).Scan(&id, &deleted); err != nil {
		return err
	}
	if deleted != (action == "restore") {
		return errors.New("unexpected deletion state")
	}
	var err error
	switch action {
	case "move":
		_, err = tx.Exec(`UPDATE secrets SET path=? WHERE id=?`, to, id)
	case "delete":
		var bound bool
		if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM resources WHERE secret=?)`, id).Scan(&bound); err != nil {
			return err
		}
		if bound {
			return errors.New("unbind dependent resources before deleting")
		}
		_, err = tx.Exec(`UPDATE secrets SET deleted=1 WHERE id=?`, id)
	case "restore":
		_, err = tx.Exec(`UPDATE secrets SET deleted=0 WHERE id=?`, id)
	}
	if err != nil {
		return err
	}
	if action != "restore" {
		if err = invalidateGrants(tx, id, false); err != nil {
			return err
		}
	}
	return event(tx, action, id, actor)
}
