package grant

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/scope"
)

// Operation is the client's intended operation, not a route selected by the
// server. A new ID identifies a new attempt; never retry uncertain dispatch.
type Operation struct {
	ID, Grant                    string
	Entry                        Entry
	Action, Origin, Method, Path string
}

func (op Operation) matches(t Ticket) bool {
	p := t.Policy()
	q := p.Request
	return len(op.ID) <= 128 && credential.ValidName(op.ID) &&
		op.Grant == p.ID && op.Entry == t.Entry() && op.Action == q.Action &&
		op.Origin == q.Origin && op.Method == q.Method && op.Path == q.Path
}

// Client pins issuer and recipient independently of the offered ticket.
type Client struct {
	Issuer    ed25519.PublicKey
	Recipient Recipient
	Key       hpke.PrivateKey
}

func (c Client) accepts(op Operation, t Ticket) bool {
	return op.matches(t) && c.Recipient == t.Policy().Recipient && Public(c.Key) == c.Recipient.Client
}

func (c Client) Contribute(op Operation, t Ticket, now time.Time) ([]byte, error) {
	if op.Action != "broker" || !c.accepts(op, t) {
		return nil, errDenied
	}
	return t.Contribution(c.Issuer, c.Key, now)
}

type Delivery struct {
	Ticket Ticket
	Record Record
	Inner  []byte
}

func (c Client) Receive(op Operation, d Delivery, now time.Time) ([]byte, error) {
	if op.Action != "borrow" || !c.accepts(op, d.Ticket) {
		return nil, errDenied
	}
	return d.Ticket.Decrypt(c.Issuer, c.Key, d.Record, d.Inner, now)
}

// Resolve must recheck activation, authenticated peer, enrollment, resource
// binding and current approved inventory in this transaction. Never populate
// recipient or catalog pin from a client-supplied request. No default resolver.
type Resolve func(*sql.Tx, Entry) (Live, error)

type Live struct {
	Peer    Recipient
	Catalog Digest
	Record  Record
}

// Executor has no owner key or general vault cipher. Its DB must support
// immediate write transactions. Schema provisioning is separate from open.
type Executor struct {
	DB     *sql.DB
	Issuer ed25519.PublicKey
	Key    hpke.PrivateKey
	Audit  func(*sql.Tx, Operation) error
}

// Install stores one budget and one tombstone per grant, not per leaf. The
// issuer signs each leaf; installing a subset cannot increase authority.
func (s Executor) Install(ctx context.Context, tickets []Ticket) error {
	if len(tickets) == 0 {
		return errDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = InstallTx(tx, s.Issuer, Public(s.Key), tickets); err != nil {
		return err
	}
	return tx.Commit()
}

// InstallTx lets the owner publish the encrypted records, ticket and audit as one write.
func InstallTx(tx *sql.Tx, issuer ed25519.PublicKey, executor Key, tickets []Ticket) error {
	if len(tickets) == 0 {
		return errDenied
	}
	p := tickets[0].Policy()
	if p.Recipient.Server != executor || !tickets[0].Verify(issuer, time.Now()) {
		return errDenied
	}
	if _, err := tx.Exec(`INSERT INTO scoped_grants(id,remaining) VALUES(?,?)`, p.ID, p.Request.Uses); err != nil {
		return errDenied
	}
	for _, t := range tickets {
		if t.Policy() != p || !t.Verify(issuer, time.Now()) {
			return errDenied
		}
		data, err := json.Marshal(t)
		if err != nil {
			return errDenied
		}
		if _, err = tx.Exec(`INSERT INTO scoped_leaves(grant_id,secret,ticket) VALUES(?,?,?)`, p.ID, t.Entry().Ref.Secret, data); err != nil {
			return errDenied
		}
	}
	return nil
}

func (s Executor) Revoke(ctx context.Context, id string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = RevokeTx(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func RevokeTx(tx *sql.Tx, id string) error {
	res, err := tx.Exec(`UPDATE scoped_grants SET revoked=1 WHERE id=? AND revoked=0`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errDenied
	}
	if _, err = tx.Exec(`DELETE FROM scoped_leaves WHERE grant_id=?`, id); err != nil {
		return err
	}
	return nil
}

func (s Executor) lookup(tx *sql.Tx, op Operation, resolve Resolve) (Ticket, Record, error) {
	var data []byte
	var t Ticket
	var budget int
	err := tx.QueryRow(`SELECT ticket,g.remaining+(SELECT count(*) FROM scoped_uses u WHERE u.grant_id=g.id)
 FROM scoped_leaves l JOIN scoped_grants g ON g.id=l.grant_id WHERE g.id=? AND l.secret=? AND g.revoked=0 AND g.remaining>0`, op.Grant, op.Entry.Ref.Secret).Scan(&data, &budget)
	if err != nil || resolve == nil || json.Unmarshal(data, &t) != nil || !op.matches(t) ||
		!t.Verify(s.Issuer, time.Now()) || t.Policy().Request.Uses != budget || t.Policy().Recipient.Server != Public(s.Key) {
		return Ticket{}, Record{}, errDenied
	}
	live, err := resolve(tx, t.Entry())
	p := t.Policy()
	if err != nil || live.Peer != p.Recipient || live.Catalog != p.Catalog || live.Record.Ref != op.Entry.Ref || live.Record.Digest() != op.Entry.Hash {
		return Ticket{}, Record{}, errDenied
	}
	return t, live.Record, nil
}

// Offer releases only the outer requester envelope, never a borrowing contribution.
func (s Executor) Offer(ctx context.Context, op Operation, resolve Resolve) (Ticket, error) {
	if op.Action != "broker" {
		return Ticket{}, errDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Ticket{}, err
	}
	defer tx.Rollback()
	t, _, err := s.lookup(tx, op, resolve)
	return t, err
}

func (s Executor) spend(ctx context.Context, op Operation, resolve Resolve, inner []byte) (Delivery, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Delivery{}, err
	}
	defer tx.Rollback()
	t, r, err := s.lookup(tx, op, resolve)
	if err != nil {
		return Delivery{}, err
	}
	if op.Action == "broker" && sha256.Sum256(inner) != t.Statement.Inner {
		return Delivery{}, errDenied
	}
	now := time.Now()
	if !t.Verify(s.Issuer, now) {
		return Delivery{}, errDenied
	}
	res, err := tx.Exec(`UPDATE scoped_grants SET remaining=remaining-1 WHERE id=? AND revoked=0 AND remaining>0`, op.Grant)
	if err != nil {
		return Delivery{}, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return Delivery{}, errDenied
	}
	p := t.Policy()
	ref := r.Ref
	_, err = tx.Exec(`INSERT INTO scoped_uses(grant_id,attempt,committed,machine,project,action,secret,field,version) VALUES(?,?,?,?,?,?,?,?,?)`, p.ID, op.ID, now.UnixNano(), p.Recipient.Machine, p.Recipient.Project, op.Action, ref.Secret, ref.Field, ref.Version)
	if err != nil {
		return Delivery{}, errDenied
	}
	// Keep the spent grant ID and audit, not a reusable envelope.
	if _, err = tx.Exec(`DELETE FROM scoped_leaves WHERE grant_id=? AND EXISTS(SELECT 1 FROM scoped_grants WHERE id=? AND remaining=0)`, p.ID, p.ID); err != nil {
		return Delivery{}, err
	}
	if s.Audit == nil || s.Audit(tx, op) != nil {
		return Delivery{}, errDenied
	}
	if err = tx.Commit(); err != nil {
		return Delivery{}, err
	}
	return Delivery{Ticket: t, Record: r}, nil
}

func (s Executor) Borrow(ctx context.Context, op Operation, resolve Resolve) (Delivery, error) {
	if op.Action != "borrow" {
		return Delivery{}, errDenied
	}
	d, err := s.spend(ctx, op, resolve, nil)
	if err != nil {
		return Delivery{}, err
	}
	d.Inner, err = d.Ticket.Contribution(s.Issuer, s.Key, time.Now())
	if err != nil {
		return Delivery{}, err
	}
	return d, nil
}

// Execute deliberately has no plaintext-returning broker operation. Only the
// signed route is used. Payloads are not part of ordinary HTTP approval.
func (s Executor) Execute(ctx context.Context, op Operation, resolve Resolve, inner, body []byte) (relay.Response, error) {
	if op.Action != "broker" || !scope.ValidOperation(op.Method, op.Path, body) {
		return relay.Response{}, errDenied
	}
	d, err := s.spend(ctx, op, resolve, inner)
	if err != nil {
		return relay.Response{}, err
	}
	value, err := d.Ticket.Decrypt(s.Issuer, s.Key, d.Record, inner, time.Now())
	if err != nil {
		return relay.Response{}, errDenied
	}
	defer clear(value)
	q := d.Ticket.Policy().Request
	endpoint, err := credential.HTTPS(q.Origin + q.Path)
	if err != nil || !credential.ValidToken(string(value)) {
		return relay.Response{}, errDenied
	}
	return relay.API(ctx, endpoint, q.Method, string(value), body, false)
}
