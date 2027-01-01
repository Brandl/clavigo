package vault

import (
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

func (v *vault) machines(action string, args []string) error {
	if action == "list" && len(args) == 0 {
		return v.printRows(`SELECT json_object('name',name,'manage',management,'audit',auditor,
 'operator',EXISTS(SELECT 1 FROM operator_devices WHERE operator='owner' AND machine=machines.name),
 'revoked',revoked) FROM machines ORDER BY name`)
	}
	if action == "approve" && len(args) == 1 {
		return v.approvePairing(args[0], reviewPairing)
	}
	if len(args) == 0 || !credential.ValidName(args[0]) || args[0] == "operator" {
		return errors.New(Usage)
	}
	name := args[0]
	switch {
	case action == "permissions":
		flags := flag.NewFlagSet("permissions", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		manage := flags.String("manage", "", "")
		audit := flags.Bool("audit", false, "")
		operator := flags.Bool("operator", false, "")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *manage != "" && !validPath(*manage) {
			return errors.New(Usage)
		}
		return v.write(func(tx *sql.Tx) error {
			var found string
			if err := tx.QueryRow(`UPDATE machines SET management=?,auditor=? WHERE name=? AND revoked=0
				AND EXISTS(SELECT 1 FROM vault WHERE needs_review=0) RETURNING name`, *manage, *audit, name).Scan(&found); err != nil {
				return err
			}
			if err := setOperatorPermission(tx, name, *operator); err != nil {
				return err
			}
			return event(tx, "machine-permissions", name, "operator")
		})
	case action == "revoke" && len(args) == 1:
		return v.write(func(tx *sql.Tx) error {
			var found string
			if err := tx.QueryRow(`UPDATE machines SET revoked=1 WHERE name=? AND revoked=0 RETURNING name`, name).Scan(&found); err != nil {
				return err
			}
			if err := setOperatorPermission(tx, name, false); err != nil {
				return err
			}
			for _, q := range []string{`DELETE FROM sessions WHERE client=?`, `DELETE FROM api_grants WHERE client=?`, `DELETE FROM project_grants WHERE machine=?`} {
				if _, err := tx.Exec(q, name); err != nil {
					return err
				}
			}
			if err := invalidateDelegations(tx, "", "", name); err != nil {
				return err
			}
			return event(tx, "revoke-machine", name, "operator")
		})
	}
	return errors.New(Usage)
}

// Changing eligibility never changes the operator credential or unlocks a vault.
func setOperatorPermission(tx *sql.Tx, name string, enable bool) error {
	query, action := `DELETE FROM operator_devices WHERE machine=? AND operator='owner'`, "disable-operator-login"
	if enable {
		query, action = `INSERT INTO operator_devices(operator,machine) VALUES('owner',?) ON CONFLICT DO NOTHING`, "enable-operator-login"
	}
	result, err := tx.Exec(query, name)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	return event(tx, action, name, "operator")
}

// Report stored authority for review, not a claim about actual use.
func (v *vault) checkAuthority(out io.Writer) error {
	now := time.Now()
	certs, err := collect(v.db, `SELECT name,certificate FROM machines WHERE revoked=0 ORDER BY name`, func(rows *sql.Rows, line *string) error {
		var name string
		var der []byte
		if err := rows.Scan(&name, &der); err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if !cert.NotAfter.After(now.Add(7 * 24 * time.Hour)) {
			*line = fmt.Sprintf("Machine %s: certificate expires %s", name, cert.NotAfter.UTC().Format(time.RFC3339))
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, line := range certs {
		if line != "" {
			if _, err := fmt.Fprintln(out, line); err != nil {
				return err
			}
		}
	}
	rows, err := v.db.Query(`SELECT a.id,CASE WHEN a.client='@global' THEN 'global API grant' ELSE 'permanent unlimited API grant' END FROM api_grants a JOIN resources r ON r.revision=a.revision JOIN secrets s ON s.id=r.secret WHERE (a.version=0 OR a.version=s.version) AND (a.expires=0 OR a.expires>?) AND a.remaining!=0 AND (a.client='@global' OR (a.expires=0 AND a.remaining=-1))
 UNION ALL SELECT id,'permanent unlimited project grant' FROM project_grants WHERE expires=0 AND remaining=-1 ORDER BY 1`, now.UnixNano())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind string
		if err := rows.Scan(&id, &kind); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "Review %s: %s\n", kind, id); err != nil {
			return err
		}
	}
	return rows.Err()
}

// OpenService starts a project-only broker without inventing an API binding.
func OpenService() (*Binding, error) {
	v, err := openVault()
	if err != nil {
		return nil, err
	}
	var active int
	if err := v.db.QueryRow(`SELECT 1 FROM vault WHERE needs_review=0`).Scan(&active); err != nil {
		v.db.Close()
		return nil, errors.New("vault requires restore review")
	}
	return &Binding{vault: v}, nil
}

func (r *Binding) MachineRoots() (*x509.CertPool, error) {
	rows, err := r.db.Query(`SELECT certificate FROM machines WHERE revoked=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pool := x509.NewCertPool()
	for rows.Next() {
		var der []byte
		if err := rows.Scan(&der); err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		pool.AddCert(cert)
	}
	return pool, rows.Err()
}

func (r *Binding) MachineClient(peer *x509.Certificate, token string) (string, error) {
	digest := sha256.Sum256([]byte(token))
	var name string
	err := r.db.QueryRow(`SELECT name FROM machines JOIN machine_tokens USING(name) WHERE certificate=? AND digest=? AND revoked=0`, peer.Raw, digest[:]).Scan(&name)
	return name, err
}

// An enrolled or retired name cannot be used through a bearer-only listener.
func (r *Binding) AcceptClient(name string, cert *x509.Certificate) bool {
	var allowed bool
	if cert == nil {
		return r.db.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM machines WHERE name=?)`, name).Scan(&allowed) == nil && allowed
	}
	return time.Now().Before(cert.NotAfter) && r.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM machines,vault WHERE name=? AND certificate=? AND revoked=0 AND needs_review=0)`, name, cert.Raw).Scan(&allowed) == nil && allowed
}
