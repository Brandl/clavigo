package migration

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/storage"
)

// SigningPlan describes two stopped databases. Source is a signing-only
// installation. Destination is a fresh, separately paired vault. Neither
// database is an authority for these pins: the owner signs the entire plan.
type SigningPlan struct {
	WorkerCertificate, ReviewerCertificate grant.Digest
	Source, Destination, Authority, Root   grant.Digest
	Worker, Reviewer                       string
	Repository                             string
	Roles                                  []Role
	Expires                                int64
}

type Role struct {
	Secret, Revision string
	Version          int
	Name, Resource   string
	Public           ed25519.PublicKey
	Policy           string
}

func (p SigningPlan) Digest() grant.Digest {
	b, _ := json.Marshal(p)
	return sha256.Sum256(append([]byte("clavigo/offline-signing-conversion/v2\x00"), b...))
}

var errCustody = errors.New("offline signing conversion refused; preserve both installations")

// Hold the file descriptor until after SQLite closes. Closing another handle
// to the same inode while SQLite is active can release process-scoped locks.
func stopped(path string, pin grant.Digest, fn func(*sql.DB) error) error {
	return inspectStopped(path, func(db *sql.DB, got grant.Digest) error {
		if got != pin {
			return errCustody
		}
		return fn(db)
	})
}

func inspectStopped(path string, fn func(*sql.DB, grant.Digest) error) error {
	if !filepath.IsAbs(path) {
		return errCustody
	}
	lock, err := storage.LockDatabase(path, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	db, err := storage.Connect(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = exclusive(db); err != nil {
		return err
	}
	h := sha256.New()
	if _, err = io.Copy(h, file); err != nil {
		return err
	}
	return fn(db, grant.Digest(h.Sum(nil)))
}

// ConvertSigning is not a general import. Reject mixed vaults, unaccounted
// histories and encrypted command records rather than silently losing data.
// The only raw key reader is here, after approval and both offline locks.
// No ordinary open, restore, pairing or registration calls this function.
func (p SigningPlan) ConvertSigning(source, keyFile string, anchor, signature []byte, contribute func(grant.SigningKey, []byte) ([]byte, error)) error {
	target := os.Getenv("CLAVIGO_VAULT")
	if !filepath.IsAbs(target) || os.Getenv("CLAVIGO_KEY_FILE") != "" || os.Getenv("CLAVIGO_PASSWORD_FD") != "" {
		return errCustody
	}
	op, err := grant.ReadOperator(os.Getenv("CLAVIGO_OPERATOR_FILE"))
	if err != nil {
		return err
	}
	defer clear(op.Executor)
	defer clear(op.ServerKey)
	identity := op.Authority.Identity
	if contribute == nil || !p.approved(identity, anchor, signature) {
		return errCustody
	}
	executor, err := grant.Private(op.Executor, identity.Executor)
	if err != nil {
		return err
	}
	return stopped(source, p.Source, func(src *sql.DB) error {
		if _, err := src.Exec(`PRAGMA query_only=ON`); err != nil {
			return err
		}
		if err := VerifySource(src, 9); err != nil {
			return err
		}
		return stopped(target, p.Destination, func(dst *sql.DB) error {
			if err := storage.VerifyLayout(dst, storage.Version, storage.Schema); err != nil {
				return err
			}
			// The owner authenticated this exact empty destination before signing.
			// The converter never receives its protected key or password.
			raw, err := credential.ReadPrivate(keyFile)
			if err != nil {
				return err
			}
			defer clear(raw)
			if len(raw) != 32 {
				return errCustody
			}
			box, err := credential.AES256(raw)
			if err != nil || storage.VerifyKey(src, box) != nil || storage.VerifyKey(dst, box) == nil {
				return errCustody
			}
			clear(raw)
			tx, err := dst.Begin()
			if err != nil {
				return err
			}
			defer tx.Rollback()
			client, field, err := p.participants(tx)
			if err != nil {
				return fmt.Errorf("destination participants: %w", err)
			}
			if err = p.history(src, tx); err != nil {
				return fmt.Errorf("signing history: %w", err)
			}
			for _, role := range p.Roles {
				if time.Now().Unix() >= p.Expires {
					return errCustody
				}
				k, outer, err := p.stage(src, tx, box, client, identity.Executor, field, role)
				if err != nil {
					return fmt.Errorf("stage %s: %w", role.Name, err)
				}
				inner, err := contribute(k, outer)
				if err == nil {
					err = k.VerifyStaged(executor, inner)
				}
				clear(inner)
				if err != nil {
					return fmt.Errorf("verify %s with both participants: %w", role.Name, errCustody)
				}
			}
			if _, _, err = p.participants(tx); err != nil {
				return err
			}
			if err = storage.VerifyLayout(tx, storage.Version, storage.Schema); err != nil {
				return err
			}
			if !p.approved(identity, anchor, signature) {
				return errCustody
			}
			return tx.Commit()
		})
	})
}

func (p SigningPlan) participants(tx *sql.Tx) (grant.Key, string, error) {
	var client grant.Key
	var workerTLS []byte
	var field string
	for _, name := range []string{p.Worker, p.Reviewer} {
		var der []byte
		var reviewer bool
		err := tx.QueryRow(`SELECT certificate,EXISTS(SELECT 1 FROM operator_devices WHERE operator='owner' AND machine=m.name) FROM machines m JOIN machine_authorities USING(name) JOIN machine_tokens USING(name) WHERE m.name=? AND pin=? AND revoked=0 AND management='' AND auditor=0`, name, p.Authority[:]).Scan(&der, &reviewer)
		expected := p.WorkerCertificate
		if name == p.Reviewer {
			expected = p.ReviewerCertificate
		}
		if err != nil || reviewer != (name == p.Reviewer) || sha256.Sum256(der) != expected {
			return grant.Key{}, "", errCustody
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.Subject.CommonName != name {
			return grant.Key{}, "", errCustody
		}
		key, err := grant.VerifyCertificate(cert)
		if err != nil || key == client || bytes.Equal(cert.RawSubjectPublicKeyInfo, workerTLS) {
			return grant.Key{}, "", errCustody
		}
		if !reviewer {
			client = key
			workerTLS = cert.RawSubjectPublicKeyInfo
			field = fmt.Sprintf("tuf:%s:%x", name, sha256.Sum256(der))
		}
	}
	return client, field, nil
}

func (p SigningPlan) stage(src *sql.DB, tx *sql.Tx, box cipher.AEAD, client, server grant.Key, field string, r Role) (grant.SigningKey, []byte, error) {
	var k grant.SigningKey
	var id, created, oldField string
	var n int
	var sealed []byte
	err := src.QueryRow(`SELECT s.id,s.version,v.created,v.ciphertext,b.field FROM secrets s
 JOIN versions v ON v.secret=s.id AND v.version=s.version
 JOIN managed_keys m ON m.secret=v.secret AND m.version=v.version
 JOIN tuf_keys t ON t.secret=v.secret AND t.version=v.version
 JOIN resources b ON b.secret=s.id AND b.target='ed25519:'||s.version
 WHERE s.deleted=0 AND m.state='active' AND m.public=? AND t.policy=?
 AND json_extract(t.policy,'$.repository')=? AND json_extract(t.policy,'$.role')=?
 AND v.fields='[]'`, []byte(r.Public), r.Policy, p.Repository, r.Name).Scan(&id, &n, &created, &sealed, &oldField)
	if err != nil || id != r.Secret || n != r.Version {
		return k, nil, errCustody
	}
	// Never turn a local-only or damaged requester restriction into a remote grant.
	parts := strings.Split(oldField, ":")
	var oldCert []byte
	if len(parts) != 3 || parts[0] != "tuf" || !credential.ValidMachineName(parts[1]) || src.QueryRow(`SELECT certificate FROM machines WHERE name=?`, parts[1]).Scan(&oldCert) != nil || parts[2] != fmt.Sprintf("%x", sha256.Sum256(oldCert)) {
		return k, nil, errCustody
	}
	label := storage.SigningLabel(id, n, r.Public, r.Policy)
	k = p.binding(r, client, server)
	seed, err := box.Open(nil, nil, sealed, label)
	if err != nil {
		return k, nil, errCustody
	}
	outer, err := k.Seal(seed)
	clear(seed)
	if err != nil {
		return k, nil, errCustody
	}
	if _, err = tx.Exec(`INSERT INTO versions VALUES(?,?,?,'[]',?)`, id, n, created, outer); err != nil {
		return k, nil, err
	}
	if _, err = tx.Exec(`INSERT INTO managed_keys VALUES(?,?,?,'active')`, id, n, []byte(r.Public)); err != nil {
		return k, nil, err
	}
	if _, err = tx.Exec(`INSERT INTO tuf_keys VALUES(?,?,?)`, id, n, r.Policy); err != nil {
		return k, nil, err
	}
	if _, err = tx.Exec(`INSERT INTO resources VALUES(?,?,?,?,?)`, r.Resource, k.Revision, id, field, fmt.Sprintf("ed25519:%d", n)); err != nil {
		return k, nil, err
	}
	var stored []byte
	if tx.QueryRow(`SELECT ciphertext FROM versions WHERE secret=? AND version=?`, id, n).Scan(&stored) != nil || !bytes.Equal(stored, outer) {
		return k, nil, errCustody
	}
	return k, stored, nil
}
