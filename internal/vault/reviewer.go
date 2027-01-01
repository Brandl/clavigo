package vault

import (
	"crypto/x509"
	"database/sql"
	"time"
)

// A nil reviewer denotes a decision on the separate host listener. Direct
// requests must supply the enrolled machine and its verified TLS leaf.
type Reviewer struct {
	Device string
	Peer   *x509.Certificate
}

func (r *Reviewer) eligible(db reader) bool {
	if r == nil || r.Device == "" || r.Peer == nil || time.Now().Before(r.Peer.NotBefore) || !time.Now().Before(r.Peer.NotAfter) {
		return false
	}
	var found int
	return db.QueryRow(`SELECT 1 FROM operator_devices d JOIN machines m ON m.name=d.machine, vault
 WHERE d.operator='owner' AND d.machine=? AND m.certificate=? AND m.revoked=0 AND needs_review=0`, r.Device, r.Peer.Raw).Scan(&found) == nil
}

func (b *Binding) CanReview(r *Reviewer) bool { return r.eligible(b.db) }

// An audit record is never sufficient to grant authority. Evidence of an
// earlier owner is an additional reason to refuse a legacy migration.
func noPriorOwner(db reader) bool {
	var prior bool
	return db.QueryRow(`SELECT EXISTS(SELECT 1 FROM events WHERE action='owner' OR (action='review' AND actor='owner'))`).Scan(&prior) == nil && !prior
}

// A legacy paired owner can add grant identities exactly once, with the
// original enrolled device, original certificate and a fresh login proof.
func ownerSource(db reader, name, prior string) bool {
	if prior == "" {
		return noPriorOwner(db)
	}
	if name == "" || len(prior) != 64 {
		return false
	}
	var matches bool
	return db.QueryRow(`SELECT count(*)=1 AND coalesce(sum(object='initial' AND actor='operator'
 AND json_extract(detail,'$.subject')=? AND json_extract(detail,'$.sha256')=?),0)=1
 FROM events WHERE action='owner'`, name, prior).Scan(&matches) == nil && matches
}

func (b *Binding) CanMigrateOwner(name, prior string) bool {
	var found int
	return ownerSource(b.db, name, prior) && b.db.QueryRow(`SELECT 1 FROM machines m JOIN machine_tokens USING(name) JOIN operator_devices d ON d.machine=m.name WHERE d.operator='owner' AND m.name=? AND m.revoked=0`, name).Scan(&found) == nil
}

// ProvisionOwner only publishes to a new file. Recheck the source under the
// same write lock as reviewer eligibility and the one-time audit marker.
func (b *Binding) ProvisionOwner(r *Reviewer, prior, digest string, publish func() error) error {
	return b.write(func(tx *sql.Tx) error {
		d := auditDetail{Mode: "operator", SHA256: digest}
		if r != nil {
			if !r.eligible(tx) {
				return ErrPermission
			}
			d.Subject = r.Device
		}
		if !ownerSource(tx, d.Subject, prior) {
			return ErrPermission
		}
		object := "initial"
		if prior != "" {
			object = "provision"
		}
		if err := d.record(tx, "owner", object, "operator"); err != nil {
			return err
		}
		return publish()
	})
}

// Repeat the check under the same write lock as the decision. Revocation
// between HTTP authentication and the grant must not leave new authority.
func (r *Reviewer) record(tx *sql.Tx, id string) error {
	if r == nil {
		return nil
	}
	if !r.eligible(tx) {
		return ErrPermission
	}
	return (auditDetail{Mode: "operator", Subject: r.Device}).record(tx, "review", id, "owner")
}
