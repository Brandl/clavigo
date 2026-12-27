package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

// The short code only selects a request for the local administrator. The
// initiating handler keeps the random ID and TLS peer; the client gets neither ID nor authority.
type Pairing struct {
	id      string
	peer    *x509.Certificate
	Code    string
	Expires time.Time
}

func (r *Binding) BeginPairing(peer *x509.Certificate) (*Pairing, error) {
	name := peer.Subject.CommonName
	fingerprint := sha256.Sum256(peer.Raw)
	p := &Pairing{id: rand.Text(), peer: peer, Expires: time.Now().Add(credential.PairingWindow)}
	err := r.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM pairings WHERE expires<=?`, time.Now().UnixNano()); err != nil {
			return err
		}
		var available bool
		if err := tx.QueryRow(`SELECT needs_review=0 AND (SELECT count(*) FROM pairings)<32
			AND NOT EXISTS(SELECT 1 FROM pairings WHERE name=? AND state!='closed')
			AND NOT EXISTS(SELECT 1 FROM machines WHERE name=? OR certificate=?) FROM vault`, name, name, peer.Raw).Scan(&available); err != nil || !available {
			return errors.New("pairing unavailable")
		}
		for {
			n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
			if err != nil {
				return err
			}
			p.Code = fmt.Sprintf("%03d-%03d", n.Int64()/1000, n.Int64()%1000)
			result, err := tx.Exec(`INSERT INTO pairings(id,code,name,fingerprint,expires,state) VALUES(?,?,?,?,?,'waiting') ON CONFLICT(code) DO NOTHING`, p.id, p.Code, name, fingerprint[:], p.Expires.UnixNano())
			if err != nil {
				return err
			}
			if count, err := result.RowsAffected(); err != nil || count == 1 {
				return err
			}
		}
	})
	return p, err
}

func (v *vault) approvePairing(code string) error {
	if !credential.ValidPairingCode(code) {
		return errors.New("expected a pairing code like 482-719")
	}
	var name string
	var fingerprint []byte
	err := v.write(func(tx *sql.Tx) error {
		err := tx.QueryRow(`UPDATE pairings SET state='approved' WHERE code=? AND state='waiting' AND expires>?
			AND EXISTS(SELECT 1 FROM vault WHERE needs_review=0) RETURNING name,fingerprint`, code, time.Now().UnixNano()).Scan(&name, &fingerprint)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("pairing code unavailable, already used or expired")
		}
		if err != nil {
			return err
		}
		return event(tx, "approve-pairing", name, "operator")
	})
	if err == nil {
		fmt.Printf("Approved pairing for %s. Certificate SHA-256: %x\nCheck completion on the requesting machine. No permissions granted.\n", name, fingerprint)
	}
	return err
}

func (r *Binding) PairingApproved(p *Pairing) (bool, error) {
	var approved bool
	err := r.db.QueryRow(`SELECT state='approved' FROM pairings WHERE id=? AND state!='closed' AND expires>?`, p.id, time.Now().UnixNano()).Scan(&approved)
	return approved, err
}

func (r *Binding) CancelPairing(p *Pairing) {
	_, _ = r.db.Exec(`UPDATE pairings SET state='closed' WHERE id=? AND state!='closed'`, p.id)
}

func (r *Binding) FinishPairing(p *Pairing, digest []byte) error {
	return r.write(func(tx *sql.Tx) error {
		now := time.Now()
		if now.Before(p.peer.NotBefore) || !now.Before(p.peer.NotAfter) {
			return errors.New("invalid machine certificate lifetime")
		}
		fingerprint := sha256.Sum256(p.peer.Raw)
		var name string
		if err := tx.QueryRow(`UPDATE pairings SET state='closed' WHERE id=? AND fingerprint=? AND state='approved' AND expires>?
			AND EXISTS(SELECT 1 FROM vault WHERE needs_review=0) RETURNING name`, p.id, fingerprint[:], now.UnixNano()).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO machines(name,certificate,management,auditor) VALUES(?,?,'',0)`, name, p.peer.Raw); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO machine_tokens(name,digest) VALUES(?,?)`, name, digest); err != nil {
			return err
		}
		return event(tx, "enroll", name, "operator")
	})
}
