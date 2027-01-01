package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

func compatible(value []byte, target string) bool {
	return len(value) > 0 && (target == credential.Disclosure || credential.ValidToken(string(value)))
}

// A fixed endpoint is an administrator ceiling, not a requester-supplied rule.
func fixedRule(target string) (string, error) {
	u, err := credential.HTTPS(target)
	if err != nil || strings.ContainsAny(target, "?#%") {
		return "", errors.New("expected a fixed HTTPS URL without user info, escapes, query or fragment")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if !scope.ValidCall("GET", u.Path) {
		return "", errors.New("invalid fixed GET path")
	}
	return "GET " + u.Path, nil
}

func (v *vault) bind(name, path, field, target string, api bool) error {
	return v.write(func(tx *sql.Tx) error { return v.bindTx(tx, name, path, field, target, api) })
}

func (v *vault) bindTx(tx *sql.Tx, name, path, field, target string, api bool) error {
	if !credential.ValidName(name) || !validPath(path) || !credential.ValidName(field) {
		return errors.New("invalid name, path or field")
	}
	if api {
		if !credential.ValidOrigin(target) {
			return errors.New("API origin must be https://host[:port] without a path")
		}
		target = "api+" + target
	} else if target != credential.Disclosure {
		if _, err := fixedRule(target); err != nil {
			return err
		}
	}
	var id string
	var n int
	if err := tx.QueryRow(`SELECT id,version FROM secrets WHERE path=? AND deleted=0`, path).Scan(&id, &n); err != nil {
		return err
	}
	values, err := v.readVersion(tx, id, n)
	if err != nil {
		return err
	}
	if !compatible(values[field], target) {
		return errors.New("missing or incompatible field; HTTPS requires a bearer token")
	}
	_, err = tx.Exec(`INSERT INTO resources(name,revision,secret,field,target) VALUES(?,?,?,?,?)`, name, rand.Text(), id, field, target)
	if err != nil {
		return err
	}
	return (auditDetail{SecretID: id}).record(tx, "bind", name, "operator")
}

func (v *vault) unbind(name string) error {
	return v.write(func(tx *sql.Tx) error {
		var id string
		// A joint envelope authenticates the binding revision. Deleting it would
		// destroy access to an active identity rather than merely stop serving it.
		var active bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM resources r JOIN managed_keys k ON k.secret=r.secret WHERE r.name=? AND r.field LIKE 'tuf:%' AND r.target='ed25519:'||k.version AND k.state='active')`, name).Scan(&active); err != nil {
			return err
		}
		if active {
			return errors.New("cannot remove an active custody binding; stop serving the resource to suspend access")
		}
		if err := tx.QueryRow(`DELETE FROM resources WHERE name=? RETURNING secret`, name).Scan(&id); err != nil {
			return err
		}
		if err := invalidateDelegations(tx, "", name, ""); err != nil {
			return err
		}
		return (auditDetail{SecretID: id}).record(tx, "unbind", name, "operator")
	})
}

// Binding pins one resource revision. Spend and Use return plaintext only after commit.
type Binding struct {
	*vault
	name, revision, secret, field, target, fixed string
	signVersion                                  int
}

func OpenBinding(name string) (*Binding, error) {
	v, err := openVault()
	if err != nil {
		return nil, err
	}
	r, err := v.binding(name)
	if err != nil {
		v.db.Close()
	}
	return r, err
}

func (v *vault) binding(name string) (*Binding, error) {
	r := &Binding{vault: v, name: name}
	err := v.db.QueryRow(`SELECT revision,secret,field,target FROM resources,vault WHERE name=? AND needs_review=0`, name).Scan(&r.revision, &r.secret, &r.field, &r.target)
	if err != nil {
		if err == sql.ErrNoRows {
			err = errors.New("resource unavailable; check the binding and restore review")
		}
		return nil, err
	}
	if version, ok := strings.CutPrefix(r.target, signTarget); ok {
		r.signVersion, err = strconv.Atoi(version)
		if err != nil || r.signVersion < 1 || strconv.Itoa(r.signVersion) != version || r.field != "" && r.field != "tuf" && !strings.HasPrefix(r.field, "tuf:") {
			return nil, errors.New("invalid signing binding")
		}
	} else if r.API() && !strings.HasPrefix(r.target, "api+") {
		r.fixed, err = fixedRule(r.target)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Sibling pins another named resource on the same vault connection. Only the
// owner closes the connection; routing and grant accounting share a transaction.
func (r *Binding) Sibling(name string) (*Binding, error) { return r.vault.binding(name) }
func (r *Binding) Name() string                          { return r.name }
func (r *Binding) Close() error                          { return r.db.Close() }
func (r *Binding) Field() string                         { return r.field }
func (r *Binding) Target() string                        { return strings.TrimPrefix(r.target, "api+") }
func (r *Binding) Signing() bool                         { return r.signVersion > 0 }
func (r *Binding) Keyless() bool                         { return r.box == nil }
func (r *Binding) API() bool                             { return !r.Signing() && r.target != credential.Disclosure }
func (r *Binding) FixedRule() string                     { return r.fixed }
func (r *Binding) Accepts(p scope.Proposal) bool {
	return r.API() && (r.fixed == "" || len(p.Rules) == 1 && p.Rules[0] == r.fixed && p.Uses == "1" && p.Duration != "permanent")
}

// HTTP and disclosure requests follow the current credential version.
// A signing request instead checks the version pinned in its binding.
func (r *Binding) Current() (string, int, error) {
	var path string
	var version int
	err := r.db.QueryRow(`SELECT s.path,s.version FROM resources r JOIN secrets s ON s.id=r.secret WHERE r.revision=? AND s.deleted=0`, r.revision).Scan(&path, &version)
	return path, version, err
}

func (r *Binding) proof(id, client, token string) []byte {
	// Reusing a client name with a different token must not transfer its grants.
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", r.revision, client, token, id)
	return h.Sum(nil)
}

func (r *Binding) AuthorizeDisclosure(id, client, token string, version int, expires time.Time) error {
	if r.target != credential.Disclosure {
		return errors.New("not a disclosure binding")
	}
	return r.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM grants WHERE expires<=?`, time.Now().UnixNano()); err != nil {
			return err
		}
		result, err := tx.Exec(`INSERT INTO grants(proof,revision,version,expires)
		 SELECT ?,r.revision,s.version,? FROM resources r JOIN secrets s ON s.id=r.secret
		 WHERE r.revision=? AND s.version=? AND s.deleted=0`, r.proof(id, client, token), expires.UnixNano(), r.revision, version)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.New("credential changed")
		}
		detail := auditDetail{Mode: "borrow", SecretID: r.secret, Version: version, Uses: 1, Expires: auditExpiry(expires)}
		return detail.record(tx, "authorize", r.name+"/"+id, client)
	})
}

func (r *Binding) Spend(id, client, token string, args []string) ([]byte, error) {
	if r.target != credential.Disclosure {
		return nil, errors.New("not a disclosure binding")
	}
	var value []byte
	err := r.write(func(tx *sql.Tx) error {
		var n int
		err := tx.QueryRow(`DELETE FROM grants WHERE proof=? AND revision=? AND expires>?
		 AND version=(SELECT version FROM secrets WHERE id=? AND deleted=0) RETURNING version`,
			r.proof(id, client, token), r.revision, time.Now().UnixNano(), r.secret).Scan(&n)
		if err != nil {
			return err
		}
		values, err := r.readVersion(tx, r.secret, n)
		if err != nil {
			return err
		}
		value = values[r.field]
		if !compatible(value, r.target) {
			return errors.New("credential unavailable")
		}
		command := credential.Command(args, map[string][]byte{"credential": value, "client": []byte(token)})
		detail := auditDetail{Mode: "borrow", SecretID: r.secret, Version: n, Reported: len(args) > 0, Exposure: credential.InCommand(args, value)}
		return r.recordCommand(tx, detail, "spend", r.name+"/"+id, client, command)
	})
	if err != nil {
		return nil, err
	}
	return value, nil
}
