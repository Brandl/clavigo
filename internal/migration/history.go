package migration

import (
	"database/sql"
	"fmt"
	"strings"
)

// Only fixed, reviewed projections cross the database boundary. Never copy
// vault.key_check, grants, bearer digests, pairing codes or seed ciphertext.
func copyRows(src *sql.DB, tx *sql.Tx, table, query string) error {
	rows, err := src.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	values := make([]any, len(cols))
	dest := make([]any, len(cols))
	for i := range values {
		dest[i] = &values[i]
	}
	stmt, err := tx.Prepare(`INSERT INTO ` + table + ` VALUES(?` + strings.Repeat(",?", len(values)-1) + `)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for rows.Next() {
		if err = rows.Scan(dest...); err != nil {
			return err
		}
		if _, err = stmt.Exec(values...); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (p SigningPlan) history(src *sql.DB, tx *sql.Tx) error {
	var last int64
	if src.QueryRow(`SELECT coalesce(max(seq),0) FROM events WHERE
 (SELECT needs_review FROM vault WHERE id=1)=0 AND NOT EXISTS(SELECT 1 FROM events WHERE command IS NOT NULL OR seq<=0)
 AND (SELECT count(*) FROM secrets)=3 AND (SELECT count(*) FROM versions)=3 AND (SELECT count(*) FROM resources)=3`).Scan(&last) != nil || last <= 0 {
		return errCustody
	}
	if err := emptyDestination(tx); err != nil {
		return err
	}
	return p.appendHistory(src, tx, last)
}

func emptyDestination(tx *sql.Tx) error {
	var ready int
	if tx.QueryRow(`SELECT 1 FROM vault WHERE needs_review=0 AND NOT EXISTS(SELECT 1 FROM secrets) AND NOT EXISTS(SELECT 1 FROM tuf_versions)
 AND NOT EXISTS(SELECT 1 FROM events WHERE seq<=0 OR command IS NOT NULL) AND (SELECT count(*) FROM machines)=2 AND (SELECT count(*) FROM operator_devices)=1
 AND NOT EXISTS(SELECT 1 FROM scoped_grants) AND NOT EXISTS(SELECT 1 FROM sessions) AND NOT EXISTS(SELECT 1 FROM project_grants) AND NOT EXISTS(SELECT 1 FROM gateway_names)`).Scan(&ready) != nil {
		return errCustody
	}
	return nil
}

func (p SigningPlan) appendHistory(src *sql.DB, tx *sql.Tx, last int64) error {
	var ready int
	// Preserve every source sequence number. Append fresh initialization and
	// enrollment events in their original order, avoiding primary-key collisions.
	if _, err := tx.Exec(`UPDATE events SET seq=-seq`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE events SET seq=?-seq`, last); err != nil {
		return err
	}
	for _, item := range []struct{ table, query string }{
		{"secrets", `SELECT id,path,description,version,deleted FROM secrets`},
		{"machines", `SELECT name,certificate,'',0,1 FROM machines`},
		{"gateway_names", `SELECT name FROM gateway_names`},
		{"resources", `SELECT name,revision,secret,field,target FROM resources`},
		{"tuf_versions", `SELECT repository,role,version FROM tuf_versions`},
		{"events", `SELECT seq,at,action,object,actor,detail,command FROM events`},
	} {
		if err := copyRows(src, tx, item.table, item.query); err != nil {
			return err
		}
	}
	if tx.QueryRow(`SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM gateway_names JOIN machines USING(name) WHERE revoked=0)`).Scan(&ready) != nil {
		return errCustody
	}
	_, err := tx.Exec(`INSERT INTO events(seq,action,object,actor) SELECT max(seq)+1,'convert',?,'operator' FROM events`, fmt.Sprintf("custody:%x", p.Digest()))
	return err
}
