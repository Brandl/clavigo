package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// A managed key is never a fields map. Even a copied ciphertext cannot be
// opened as a credential: the type, identity, version and public key are bound.
func managedLabel(id string, version int, public []byte) []byte {
	return fmt.Appendf(nil, "clavigo/v1/ed25519/%s/%d/%x", id, version, public)
}

func (v *vault) manageKey(action string, args []string) error {
	return v.writeKey(action, args, nil)
}

func (v *vault) writeKey(action string, args []string, setup *signerSetup) error {
	if len(args) == 0 || !validPath(args[0]) {
		return errors.New(Usage)
	}
	path := args[0]
	version := 0
	var policy tufPolicy
	if (action == "generate" || action == "rotate") && len(args) >= 3 && args[len(args)-2] == "--tuf" {
		var err error
		policy, err = readPolicy(args[len(args)-1])
		if err != nil {
			return err
		}
		args = args[:len(args)-2]
	}
	if setup != nil && (action != "generate" || policy.Role == "") {
		return ErrPermission
	}
	switch action {
	case "generate":
		if len(args) != 3 || args[1] != "--type" || args[2] != "ed25519" {
			return errors.New("usage: clavigo keys generate PATH --type ed25519 [--tuf POLICY]")
		}
	case "rotate":
		if len(args) != 1 {
			return errors.New("usage: clavigo keys rotate PATH [--tuf POLICY]")
		}
	case "retire", "revoke":
		if len(args) != 2 {
			return errors.New("expected a managed key path and version")
		}
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 1 {
			return errors.New("expected a positive key version")
		}
		version = n
	default:
		return errors.New(Usage)
	}
	return v.write(func(tx *sql.Tx) error {
		var ready int
		if err := tx.QueryRow(`SELECT 1 FROM vault WHERE needs_review=0`).Scan(&ready); err != nil {
			return errors.New("vault requires activation before key administration")
		}
		id := rand.Text()
		current := 0
		if action == "generate" {
			if _, err := tx.Exec(`INSERT INTO secrets(id,path,description,version,deleted) VALUES(?,?,'',0,0)`, id, path); err != nil {
				return fmt.Errorf("cannot create managed key; check for an existing or deleted path: %w", err)
			}
		} else {
			if err := tx.QueryRow(`SELECT s.id,s.version FROM secrets s JOIN managed_keys k ON k.secret=s.id AND k.version=s.version WHERE s.path=? AND s.deleted=0`, path).Scan(&id, &current); err != nil {
				return errors.New("expected an existing managed Ed25519 key")
			}
			if version > 0 {
				state := "retired"
				if action == "revoke" {
					state = "revoked"
				}
				result, err := tx.Exec(`UPDATE managed_keys SET state=? WHERE secret=? AND version=? AND state!='revoked' AND state!=?`, state, id, version, state)
				if err != nil {
					return err
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					return errors.New("version missing or transition not allowed")
				}
				return event(tx, action, fmt.Sprintf("%s@%d", id, version), "operator")
			}
			// Local rotation must not silently replace a joint signer with a
			// version whose seed is protected only by the vault key.
			var joint bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM resources WHERE secret=? AND target=? AND field LIKE 'tuf:%')`, id, signTarget+strconv.Itoa(current)).Scan(&joint); err != nil {
				return err
			}
			if joint {
				return errors.New("cannot rotate a requester-bound signer into local custody")
			}
			previous, err := policyFor(tx, id, current)
			if err != nil {
				return err
			}
			previous.Until = policy.Until
			if previous != policy {
				return errors.New("rotation must preserve signing purpose; supply the matching --tuf policy with a fresh deadline")
			}
			if _, err := tx.Exec(`UPDATE managed_keys SET state='retired' WHERE secret=? AND state='active'`, id); err != nil {
				return err
			}
		}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		defer clear(private)
		next := current + 1
		var sealed []byte
		if setup != nil {
			k, err := setup.bindNew(tx, id, policy, public)
			if err != nil {
				return err
			}
			sealed, err = k.Seal(private[:ed25519.SeedSize])
			if err != nil {
				return err
			}
		} else {
			sealed = v.box.Seal(nil, nil, private[:ed25519.SeedSize], policy.label(id, next, public))
		}
		if _, err := tx.Exec(`INSERT INTO versions(secret,version,fields,ciphertext) VALUES(?,?,'[]',?)`, id, next, sealed); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO managed_keys(secret,version,public,state) VALUES(?,?,?,'active')`, id, next, public); err != nil {
			return err
		}
		if policy.Role != "" {
			if _, err := tx.Exec(`INSERT INTO tuf_keys(secret,version,policy) VALUES(?,?,?)`, id, next, policy.encoded()); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE secrets SET version=? WHERE id=?`, next, id); err != nil {
			return err
		}
		if err := event(tx, action, fmt.Sprintf("%s@%d", id, next), "operator"); err != nil {
			return err
		}
		if setup != nil {
			return (auditDetail{Mode: "tuf", SecretID: id, Version: next, Subject: setup.worker}).record(tx, "bind", setup.resource, "operator")
		}
		return nil
	})
}

// Export the public half only, including historical versions for investigation.
func (v *vault) publicKey(out io.Writer, args []string) error {
	if len(args) < 1 || len(args) > 2 || !validPath(args[0]) {
		return errors.New("usage: clavigo keys public PATH [VERSION]")
	}
	n := 0
	if len(args) == 2 {
		var err error
		n, err = strconv.Atoi(args[1])
		if err != nil || n < 1 {
			return errors.New("expected a positive key version")
		}
	}
	var public []byte
	if err := v.db.QueryRow(`SELECT k.public FROM managed_keys k JOIN secrets s ON s.id=k.secret WHERE s.path=?1 AND k.version=coalesce(nullif(?2,0),s.version)`, args[0], n).Scan(&public); err != nil {
		return errors.New("managed key version not found")
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(public))
	if err != nil {
		return err
	}
	return pem.Encode(out, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
