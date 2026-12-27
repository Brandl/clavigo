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
