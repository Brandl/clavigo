package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/scope"
)

// A detached signer selects a version, not an ordinary secret field. Rotation
// never transfers a signing resource to the replacement key.
const signTarget = "ed25519:"

// Use the signing binding's field to pin a paired requester. Recovery removes
// machines, so pairing a different certificate under the same name must not
// resurrect the old binding. A bare "tuf" field is for local requests only.
func requesterField(db reader, name string) (string, error) {
	var der []byte
	if !credential.ValidName(name) || db.QueryRow(`SELECT certificate FROM machines JOIN machine_tokens USING(name) WHERE name=? AND revoked=0`, name).Scan(&der) != nil {
		return "", ErrPermission
	}
	peer, err := x509.ParseCertificate(der)
	if err != nil || time.Now().Before(peer.NotBefore) || !time.Now().Before(peer.NotAfter) {
		return "", ErrPermission
	}
	return fmt.Sprintf("tuf:%s:%x", name, sha256.Sum256(der)), nil
}

func (v *vault) bindSigner(name, path, version string, restricted bool, requester string) error {
	return v.registerSigner(name, path, version, restricted, requester, grant.Identity{})
}

func (v *vault) registerSigner(name, path, version string, restricted bool, requester string, identity grant.Identity) error {
	n, err := strconv.Atoi(version)
	if !credential.ValidName(name) || !validPath(path) || err != nil || n < 1 || strconv.Itoa(n) != version {
		return errors.New("usage: clavigo resources add NAME --key PATH --version VERSION (--sign | --tuf [--requester MACHINE --seal])")
	}
	return v.write(func(tx *sql.Tx) error {
		var secret, field string
		mode := "detached"
		if restricted {
			field, mode = "tuf", "tuf"
		}
		if requester != "" {
			if !restricted {
				return ErrPermission
			}
			pin, err := requesterField(tx, requester)
			if err != nil {
				return errors.New("expected an active paired requester")
			}
			field = pin
		}
		revision := rand.Text()
		err := tx.QueryRow(`INSERT INTO resources(name,revision,secret,field,target)
 SELECT ?,?,s.id,?,? FROM secrets s JOIN managed_keys k ON k.secret=s.id AND k.version=s.version, vault
 WHERE s.path=? AND s.deleted=0 AND s.version=? AND k.state='active' AND needs_review=0
 AND EXISTS(SELECT 1 FROM tuf_keys WHERE secret=s.id AND version=s.version)=?
 RETURNING secret`, name, revision, field, signTarget+version, path, n, restricted).Scan(&secret)
		if err == sql.ErrNoRows {
			return errors.New("expected an active managed Ed25519 key version in an activated vault; use --tuf for restricted keys only")
		}
		if err != nil {
			return err
		}
		if requester != "" {
			r := &Binding{vault: v, name: name, revision: revision, field: field, secret: secret, target: signTarget + version, signVersion: n}
			if err := v.sealSigner(tx, r, requester, identity); err != nil {
				return err
			}
		}
		return (auditDetail{Mode: mode, SecretID: secret, Version: n, Subject: requester}).record(tx, "bind", name, "operator")
	})
}

// The broker holds the original bytes until the request is consumed or expires.
// Neither the review interface nor the collecting client can replace them.
type SignatureRequest struct {
	binding  *Binding
	actor    scope.Context
	public   ed25519.PublicKey
	message  []byte
	path     string
	digest   string
	policy   tufPolicy
	document tufDocument
	custody  *grant.SigningKey
	outer    []byte
}

func (r *Binding) RequestSignature(c scope.Context, public, message []byte) (*SignatureRequest, error) {
	if !r.Signing() || !credential.ValidName(c.Client) || len(public) != ed25519.PublicKeySize || len(message) == 0 || len(message) > credential.MaxSignBytes {
		return nil, ErrPermission
	}
	q := &SignatureRequest{binding: r, actor: c, public: bytes.Clone(public), message: bytes.Clone(message)}
	q.digest = fmt.Sprintf("%x", sha256.Sum256(q.message))
	path, err := q.current(r.db)
	if err != nil {
		return nil, err
	}
	q.path = path
	q.policy, err = policyFor(r.db, r.secret, r.signVersion)
	if err != nil || (q.policy.Role != "") != (r.field != "") {
		return nil, ErrPermission
	}
	if q.policy.Role != "" {
		if !q.requesterAllowed(r.db) {
			return nil, ErrPermission
		}
		q.document, err = q.policy.validate(q.message)
		if err != nil || q.checkPolicy(r.db) != nil {
			return nil, ErrPermission
		}
	}
	return q, nil
}

func (q *SignatureRequest) requesterAllowed(db reader) bool {
	if q.policy.Role == "" {
		return true
	}
	if !q.actor.Enrolled {
		return q.binding.field == "tuf"
	}
	if q.actor.Session != "" || q.actor.Machine != q.actor.Client || !strings.HasPrefix(q.binding.field, "tuf:") {
		return false
	}
	pin, err := requesterField(db, q.actor.Client)
	return err == nil && pin == q.binding.field
}

func (q *SignatureRequest) Key() (string, int) { return q.path, q.binding.signVersion }

func (q *SignatureRequest) Review() grant.SignatureReview {
	der, _ := x509.MarshalPKIXPublicKey(q.public)
	var purpose string
	if q.policy.Role != "" {
		purpose = fmt.Sprintf("TUF %s · %s · metadata v%d · expires %s · signing deadline %s", q.policy.Repository, q.policy.Role, q.document.Version, q.document.Expires, q.policy.Until)
	}
	return grant.SignatureReview{Custody: q.custody, Envelope: sha256.Sum256(q.outer), Purpose: purpose, PublicKey: base64.StdEncoding.EncodeToString(der), SHA256: q.digest, Bytes: len(q.message)}
}

func (q *SignatureRequest) current(db reader) (string, error) {
	r := q.binding
	var path string
	err := db.QueryRow(`SELECT s.path FROM resources r JOIN secrets s ON s.id=r.secret
 JOIN managed_keys k ON k.secret=s.id AND k.version=s.version, vault
 WHERE r.name=? AND r.revision=? AND r.secret=? AND r.target=? AND r.field=? AND s.deleted=0 AND s.version=?
 AND k.state='active' AND k.public=? AND needs_review=0`, r.name, r.revision, r.secret, r.target, r.field, r.signVersion, []byte(q.public)).Scan(&path)
	return path, err
}

func (q *SignatureRequest) record(tx *sql.Tx, id, action string, until time.Time) error {
	d := auditDetail{Mode: "detached", Project: q.actor.Project, SecretID: q.binding.secret, Version: q.binding.signVersion, SHA256: q.digest, Expires: auditExpiry(until)}
	if q.policy.Role != "" {
		d.Mode = "tuf"
		d.Subject = fmt.Sprintf("%s/%s@%d", q.policy.Repository, q.policy.Role, q.document.Version)
	}
	return d.record(tx, action, q.binding.name+"/"+id, q.actor.Recipient())
}

func (q *SignatureRequest) check(tx *sql.Tx, until time.Time) error {
	path, err := q.current(tx)
	if err != nil || path != q.path || active(tx, q.actor) != nil || !time.Now().Before(until) {
		return ErrPermission
	}
	policy, err := policyFor(tx, q.binding.secret, q.binding.signVersion)
	if err != nil || policy != q.policy || !q.requesterAllowed(tx) {
		return ErrPermission
	}
	if k := q.custody; k != nil {
		var found int
		if tx.QueryRow(`SELECT 1 FROM machine_authorities WHERE name=? AND pin=?`, k.Machine, k.Authority[:]).Scan(&found) != nil {
			return ErrPermission
		}
	}
	return q.checkPolicy(tx)
}

// A grant exists only in the broker's pending queue. A restore or restart
// cannot reissue it from the audit trail.
type SignatureGrant struct {
	request  *SignatureRequest
	id       string
	until    time.Time
	used     atomic.Bool
	reviewer *Reviewer
}

func (q *SignatureRequest) Decide(reviewer *Reviewer, id string, allow bool, until time.Time) (*SignatureGrant, error) {
	err := q.binding.write(func(tx *sql.Tx) error {
		// A paired TUF requester needs a separately authenticated operator
		// device, not a local host confirmation or the requester's own login.
		if allow && q.policy.Role != "" && q.actor.Enrolled && (reviewer == nil || reviewer.Device == q.actor.Machine) {
			return ErrPermission
		}
		if err := reviewer.record(tx, q.binding.name+"/"+id); err != nil {
			return err
		}
		if !allow {
			return q.record(tx, id, "deny", until)
		}
		if err := q.check(tx, until); err != nil {
			return err
		}
		return q.record(tx, id, "authorize", until)
	})
	if err != nil || !allow {
		return nil, err
	}
	return &SignatureGrant{request: q, id: id, until: until, reviewer: reviewer}, nil
}

// Do not return even a valid signature if recording its use or committing fails.
func (g *SignatureGrant) Sign(ctx context.Context, actor scope.Context) ([]byte, error) {
	return g.SignWith(ctx, actor, nil, nil)
}

func (g *SignatureGrant) SignWith(ctx context.Context, actor scope.Context, executor hpke.PrivateKey, inner []byte) ([]byte, error) {
	if g == nil || g.request == nil || actor != g.request.actor || g.used.Swap(true) {
		return nil, ErrPermission
	}
	q, until := g.request, g.until
	r := q.binding
	var signature []byte
	err := r.write(func(tx *sql.Tx) error {
		if ctx.Err() != nil || q.check(tx, until) != nil {
			return ErrPermission
		}
		var sealed []byte
		if err := tx.QueryRow(`SELECT ciphertext FROM versions WHERE secret=? AND version=?`, r.secret, r.signVersion).Scan(&sealed); err != nil {
			return err
		}
		if err := q.advance(tx); err != nil {
			return err
		}
		if q.custody != nil {
			if r.box != nil || !bytes.Equal(q.outer, sealed) || !g.reviewer.eligible(tx) {
				return ErrPermission
			}
			var err error
			signature, err = q.custody.Sign(executor, inner, q.message)
			if err != nil {
				return ErrPermission
			}
		} else {
			if r.box == nil || executor != nil || inner != nil {
				return ErrPermission
			}
			seed, err := r.box.Open(nil, nil, sealed, q.policy.label(r.secret, r.signVersion, q.public))
			defer clear(seed)
			if err != nil || len(seed) != ed25519.SeedSize {
				return errors.New("managed key unavailable")
			}
			private := ed25519.NewKeyFromSeed(seed)
			defer clear(private)
			if !bytes.Equal(private[ed25519.SeedSize:], q.public) {
				return ErrPermission
			}
			signature = ed25519.Sign(private, q.message)
		}
		if ctx.Err() != nil || !time.Now().Before(until) || !q.withinPolicy(time.Now()) {
			return ErrPermission
		}
		return q.record(tx, g.id, "sign", until)
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}
