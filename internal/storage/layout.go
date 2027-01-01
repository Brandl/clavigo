package storage

import (
	"database/sql"
	_ "embed"
	"errors"
)

const Version = 11

//go:embed current.sql
var Schema string

type Reader interface{ QueryRow(string, ...any) *sql.Row }

// Reject databases that merely claim to be the requested schema. SQLite
// stores the original CREATE statements, including insignificant spacing.
func VerifyLayout(db Reader, version int, ddl string) error {
	reference, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer reference.Close()
	if _, err := reference.Exec(ddl); err != nil {
		return err
	}
	definitions := func(source Reader) (string, error) {
		var text string
		err := source.QueryRow(`SELECT json_group_array(sql ORDER BY type,name) FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*'`).Scan(&text)
		return text, err
	}
	expected, err := definitions(reference)
	if err != nil {
		return err
	}
	actual, err := definitions(db)
	if err != nil || expected != actual {
		return errors.New("unexpected database layout; update refused")
	}
	var n int
	var result string
	if db.QueryRow(`PRAGMA user_version`).Scan(&n) != nil || n != version || db.QueryRow(`PRAGMA integrity_check`).Scan(&result) != nil || result != "ok" || db.QueryRow(`SELECT count(*) FROM pragma_foreign_key_check`).Scan(&n) != nil || n != 0 {
		return errors.New("vault integrity verification failed")
	}
	return nil
}
