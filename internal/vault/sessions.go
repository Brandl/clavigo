package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
)

func (r *Binding) Start(c scope.Context, parent []byte, d time.Duration) (string, error) {
	token := rand.Text() + rand.Text()
	digest := sha256.Sum256([]byte(token))
	id := rand.Text()
	err := r.write(func(tx *sql.Tx) error {
		if err := active(tx, c); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sessions WHERE expires<=?`, time.Now().UnixNano()); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO sessions(id,digest,parent,client,project,isolated,expires) VALUES(?,?,?,?,?,?,?)`, id, digest[:], parent, c.Client, c.Project, c.Isolated, time.Now().Add(d).UnixNano())
		if err != nil {
			return err
		}
		return (auditDetail{Project: c.Project}).record(tx, "start", id, c.Client)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (r *Binding) Session(token string) (scope.Context, []byte, error) {
	var c scope.Context
	var parent []byte
	digest := sha256.Sum256([]byte(token))
	err := r.db.QueryRow(`SELECT id,client,project,isolated,expires,parent FROM sessions WHERE digest=? AND expires>?`, digest[:], time.Now().UnixNano()).Scan(&c.Session, &c.Client, &c.Project, &c.Isolated, &c.Expires, &parent)
	return c, parent, err
}

// Check again inside the same transaction that will charge or create a grant.
func active(tx *sql.Tx, c scope.Context) error {
	if c.Enrolled {
		var ok int
		if err := tx.QueryRow(`SELECT 1 FROM machines,vault WHERE name=? AND revoked=0 AND needs_review=0`, c.Client).Scan(&ok); err != nil {
			return err
		}
	}
	if c.Session == "" {
		return nil
	}
	var found int
	return tx.QueryRow(`SELECT 1 FROM sessions WHERE id=? AND client=? AND expires>?`, c.Session, c.Client, time.Now().UnixNano()).Scan(&found)
}

func (v *vault) End(id string) error {
	return v.write(func(tx *sql.Tx) error {
		var client, project string
		if err := tx.QueryRow(`DELETE FROM sessions WHERE id=? RETURNING client,project`, id).Scan(&client, &project); err != nil {
			return err
		}
		return (auditDetail{Project: project}).record(tx, "end", id, client)
	})
}

func (v *vault) sessions() error {
	return v.printRows(`SELECT json_object('id',id,'client',client,'project',project,'isolated',isolated,'expires',datetime(expires/1000000000,'unixepoch')) FROM sessions WHERE expires>? ORDER BY expires`, time.Now().UnixNano())
}
