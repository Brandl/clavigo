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

func (b *Binding) CanMigrateOwner(name string) bool {
	var found int
	return noPriorOwner(b.db) && b.db.QueryRow(`SELECT 1 FROM machines m JOIN machine_tokens USING(name) JOIN operator_devices d ON d.machine=m.name WHERE d.operator='owner' AND m.name=? AND m.revoked=0`, name).Scan(&found) == nil
}

// InitialOwner is a host-approved migration, never a permission granted by
// pairing. The exclusive file creation guards the configured identity; also
// reject a repeated ceremony after moving the operator file or restoring it.
func (b *Binding) InitialOwner(r *Reviewer, digest string, publish func() error) error {
	return b.write(func(tx *sql.Tx) error {
		if !noPriorOwner(tx) {
			return ErrPermission
		}
		d := auditDetail{Mode: "operator", SHA256: digest}
		if r != nil {
			if !r.eligible(tx) {
				return ErrPermission
			}
			d.Subject = r.Device
		}
		if err := d.record(tx, "owner", "initial", "operator"); err != nil {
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
