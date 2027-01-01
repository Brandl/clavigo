package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
)

// ReserveGatewayNames serializes gateway startup with pairing completion.
// A name is a permanent audit identity even when the gateway is offline.
func (r *Binding) ReserveGatewayNames(clients map[string]string) error {
	return r.write(func(tx *sql.Tx) error {
		for name := range clients {
			var taken bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM machines WHERE name=?)`, name).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return fmt.Errorf("client %q is reserved for a machine; configure a distinct gateway identity", name)
			}
			if _, err := tx.Exec(`INSERT INTO gateway_names(name) VALUES(?) ON CONFLICT DO NOTHING`, name); err != nil {
				return err
			}
		}
		return nil
	})
}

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
		if err := tx.QueryRow(`SELECT needs_review=0 AND (SELECT count(*) FROM pairings WHERE state!='closed')<32
            AND (SELECT count(*) FROM pairings)<256
			AND NOT EXISTS(SELECT 1 FROM pairings WHERE name=? AND state!='closed')
			AND NOT EXISTS(SELECT 1 FROM gateway_names WHERE name=?)
 AND NOT EXISTS(SELECT 1 FROM machines WHERE name=? OR certificate=?) FROM vault`, name, name, name, peer.Raw).Scan(&available); err != nil || !available {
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

func reviewPairing(name string, fingerprint []byte) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("machine approval requires a trusted terminal")
	}
	defer tty.Close()
	if _, err := fmt.Fprintf(tty, "Machine: %s\nCertificate SHA-256: %x\nCompare both with the requesting workstation. No permissions will be granted.\nType pair or deny: ", name, fingerprint); err != nil {
		return err
	}
	var answer string
	if _, err := fmt.Fscanln(tty, &answer); err != nil || answer != "pair" {
		return errors.New("pairing not approved")
	}
	return nil
}

func (v *vault) approvePairing(code string, review func(string, []byte) error) error {
	if !credential.ValidPairingCode(code) {
		return errors.New("expected a pairing code like 482-719")
	}
	var name, id string
	var fingerprint []byte
	err := v.db.QueryRow(`SELECT id,name,fingerprint FROM pairings WHERE code=? AND state='waiting' AND expires>? AND EXISTS(SELECT 1 FROM vault WHERE needs_review=0)`, code, time.Now().UnixNano()).Scan(&id, &name, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("pairing code unavailable, already used or expired")
	}
	if err != nil {
		return err
	}
	if err := review(name, fingerprint); err != nil {
		return err
	}
	// Do not hold the write lock during review. A recycled code must never
	// approve another connection, even for an identical certificate.
	err = v.write(func(tx *sql.Tx) error {
		var approved string
		err := tx.QueryRow(`UPDATE pairings SET state='approved' WHERE id=? AND code=? AND name=? AND fingerprint=? AND state='waiting' AND expires>?
   AND EXISTS(SELECT 1 FROM vault WHERE needs_review=0) RETURNING name`, id, code, name, fingerprint, time.Now().UnixNano()).Scan(&approved)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("pairing code unavailable, already used or expired")
		}
		if err != nil {
			return err
		}
		return event(tx, "approve-pairing", name, "operator")
	})
	if err == nil {
		fmt.Printf("Approved pairing for %s. Check completion on the requesting machine. No permissions granted.\n", name)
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

func (r *Binding) FinishPairing(p *Pairing, digest []byte, pin grant.Digest) error {
	return r.write(func(tx *sql.Tx) error {
		now := time.Now()
		if now.Before(p.peer.NotBefore) || !now.Before(p.peer.NotAfter) {
			return errors.New("invalid machine certificate lifetime")
		}
		fingerprint := sha256.Sum256(p.peer.Raw)
		var name string
		if err := tx.QueryRow(`UPDATE pairings SET state='closed' WHERE id=? AND fingerprint=? AND state='approved' AND expires>?
			AND NOT EXISTS(SELECT 1 FROM gateway_names WHERE name=pairings.name)
 AND EXISTS(SELECT 1 FROM vault WHERE needs_review=0) RETURNING name`, p.id, fingerprint[:], now.UnixNano()).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO machines(name,certificate,management,auditor) VALUES(?,?,'',0)`, name, p.peer.Raw); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO machine_tokens(name,digest) VALUES(?,?)`, name, digest); err != nil {
			return err
		}
		if pin != (grant.Digest{}) {
			if _, err := grant.MachineKey(p.peer); err != nil {
				return ErrPermission
			}
			if _, err := tx.Exec(`INSERT INTO machine_authorities(name,pin) VALUES(?,?)`, name, pin[:]); err != nil {
				return err
			}
		}
		return event(tx, "enroll", name, "operator")
	})
}
