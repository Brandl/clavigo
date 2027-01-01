package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Brandl/clavigo/internal/grant"
)

// OpenExecutor has no credential cipher. It is not a fallback for an unlock
// failure. Its listener must not expose ordinary management or delivery.
func OpenExecutor() (*Binding, error) {
	path := os.Getenv("CLAVIGO_VAULT")
	if !filepath.IsAbs(path) {
		return nil, ErrPermission
	}
	v, err := connectDB(path, nil)
	if err != nil {
		return nil, err
	}
	if err = v.checkSchema(); err == nil {
		var active int
		err = v.db.QueryRow(`SELECT 1 FROM vault WHERE needs_review=0`).Scan(&active)
	}
	if err != nil {
		v.db.Close()
		return nil, err
	}
	return &Binding{vault: v}, nil
}

func (r *Binding) Cooperative() bool { return r.Signing() && strings.HasPrefix(r.field, "tuf:") }

// Derive the envelope context from live rows and independently supplied
// authority. No operation accepts public keys selected in a request body.
func (r *Binding) custody(db reader, identity grant.Identity, worker string, policy tufPolicy, public ed25519.PublicKey) (grant.SigningKey, error) {
	pin := identity.Pin()
	var der []byte
	if !r.Cooperative() || policy.Role == "" || db.QueryRow(`SELECT certificate FROM machines JOIN machine_authorities USING(name) WHERE name=? AND revoked=0 AND pin=?`, worker, pin[:]).Scan(&der) != nil {
		return grant.SigningKey{}, ErrPermission
	}
	peer, err := x509.ParseCertificate(der)
	if err != nil {
		return grant.SigningKey{}, ErrPermission
	}
	client, err := grant.MachineKey(peer)
	if err != nil {
		return grant.SigningKey{}, ErrPermission
	}
	return grant.SigningKey{Authority: pin, Label: sha256.Sum256(policy.label(r.secret, r.signVersion, public)), Resource: r.name, Revision: r.revision, Machine: worker, Client: client, Server: identity.Executor, Public: public}, nil
}

// Move a newly bound version into joint custody in the binding transaction.
// A second binding would make the recovery and revocation boundary ambiguous.
func (v *vault) sealSigner(tx *sql.Tx, r *Binding, worker string, authority grant.Identity) error {
	var sealed, public []byte
	err := tx.QueryRow(`SELECT ciphertext,public FROM versions JOIN managed_keys USING(secret,version) WHERE secret=? AND version=? AND state='active' AND NOT EXISTS(SELECT 1 FROM resources WHERE secret=? AND target=? AND revision!=?)`, r.secret, r.signVersion, r.secret, r.target, r.revision).Scan(&sealed, &public)
	if err != nil {
		return errors.New("expected one exclusive signing binding for the active version")
	}
	policy, err := policyFor(tx, r.secret, r.signVersion)
	if err != nil {
		return err
	}
	k, err := r.custody(tx, authority, worker, policy, public)
	if err != nil {
		return errors.New("requester not enrolled with this grant authority")
	}
	seed, err := v.box.Open(nil, nil, sealed, policy.label(r.secret, r.signVersion, public))
	defer clear(seed)
	if err != nil {
		return errors.New("cannot change custody of this key version")
	}
	outer, err := k.Seal(seed)
	if err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE versions SET ciphertext=? WHERE secret=? AND version=?`, outer, r.secret, r.signVersion)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrPermission
	}
	var stored []byte
	if tx.QueryRow(`SELECT ciphertext FROM versions WHERE secret=? AND version=?`, r.secret, r.signVersion).Scan(&stored) != nil || !bytes.Equal(outer, stored) {
		return ErrPermission
	}
	return nil
}

// Prepare pins the requester envelope before review. Signing rechecks the
// exact ciphertext under the same lock as version accounting and audit.
func (q *SignatureRequest) Prepare(identity grant.Identity) error {
	r := q.binding
	if r.box != nil || !r.Cooperative() {
		return ErrPermission
	}
	k, err := r.custody(r.db, identity, q.actor.Client, q.policy, q.public)
	if err != nil {
		return err
	}
	if err = r.db.QueryRow(`SELECT ciphertext FROM versions WHERE secret=? AND version=?`, r.secret, r.signVersion).Scan(&q.outer); err != nil || len(q.outer) != grant.SigningEnvelopeSize {
		return ErrPermission
	}
	q.custody = &k
	return nil
}

func (g *SignatureGrant) Envelope() []byte { return bytes.Clone(g.request.outer) }
