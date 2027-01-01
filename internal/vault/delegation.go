package vault

import (
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/scope"
)

// A machine grant selects one bound field version. The host owner authenticates
// that version before sealing a grant-specific copy. The serving path has no
// vault cipher, and cannot issue a grant or follow a replacement version.
func (v *vault) delegate(name, machine string, args []string, a grant.Authority, password []byte) error {
	f := flag.NewFlagSet("access grant", flag.ContinueOnError)
	var limits scope.Proposal
	limits.LimitFlags(f)
	borrow := f.Bool("borrow", false, "")
	f.Func("allow", "METHOD /path", func(s string) error { limits.Rules = append(limits.Rules, s); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	d, n, err := limits.Limits()
	if err != nil {
		return err
	}
	if d == 0 || n == 0 || f.NArg() != 0 || (*borrow && len(limits.Rules) != 0) || (!*borrow && len(limits.Rules) != 1) {
		return errors.New("specify --borrow or one --allow 'METHOD /path' with finite duration and uses")
	}
	r, err := v.binding(name)
	if err != nil {
		return err
	}
	if r.Signing() || r.FixedRule() != "" || r.API() == *borrow {
		return errors.New("expected a matching borrow or HTTPS API binding")
	}
	q := grant.Request{Resource: name, Action: "borrow", Field: r.field, Uses: n}
	if !*borrow {
		q.Action, q.Origin = "broker", r.Target()
		q.Method, q.Path, _ = strings.Cut(limits.Rules[0], " ")
		if !scope.ValidCall(q.Method, q.Path) {
			return errors.New("expected one exact HTTP method and path")
		}
	}
	return v.write(func(tx *sql.Tx) error {
		cat, err := r.catalog(tx, machine, a.Identity)
		if err != nil {
			return err
		}
		entry := &cat.Entries[0]
		values, err := v.readVersion(tx, r.secret, entry.Ref.Version)
		if err != nil {
			return err
		}
		defer func() {
			for _, value := range values {
				clear(value)
			}
		}()
		if !compatible(values[r.field], r.target) {
			return ErrPermission
		}
		record, err := grant.Encrypt(cat.Owner, entry.Ref, values[r.field])
		if err != nil {
			return err
		}
		entry.Hash = record.Digest()
		q.Node = entry.Path
		now := time.Now()
		q.Until = now.Add(d).Unix()
		tickets, err := a.Delegate(a.Identity.Pin(), password, cat, cat.Pin(), q, map[grant.Ref]grant.Record{entry.Ref: record}, now)
		if err != nil {
			return err
		}
		if err = grant.InstallTx(tx, a.Identity.Issuer, a.Identity.Executor, tickets); err != nil {
			return err
		}
		id := tickets[0].Policy().ID
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE scoped_leaves SET record=? WHERE grant_id=? AND secret=?`, raw, id, r.secret); err != nil {
			return err
		}
		return (auditDetail{Mode: q.Action, SecretID: r.secret, Version: entry.Ref.Version, Subject: "machine:" + machine, Uses: n, Method: q.Method, Expires: auditExpiry(time.Unix(q.Until, 0))}).record(tx, "grant", name+"/"+id, "operator")
	})
}

// Destroy all leaves of an affected snapshot and retain its tombstone. A
// move back to an old name must not resurrect the previous grant.
func invalidateDelegations(tx *sql.Tx, secret, resource, machine string) error {
	if _, err := tx.Exec(`UPDATE scoped_grants SET revoked=1 WHERE id IN (
 SELECT grant_id FROM scoped_leaves WHERE secret=? OR
 json_extract(CAST(ticket AS TEXT),'$.Statement.Claim.Policy.Request.Resource')=? OR
 json_extract(CAST(ticket AS TEXT),'$.Statement.Claim.Policy.Recipient.Machine')=?)`, secret, resource, machine); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM scoped_leaves WHERE grant_id IN (SELECT id FROM scoped_grants WHERE revoked=1)`)
	return err
}

// Rebuild the catalog from live rows, never from an offer or request. Bind
// the certificate as well as the HPKE key, and invalidate on any rebind.
func (r *Binding) catalog(tx *sql.Tx, machine string, i grant.Identity) (grant.Catalog, error) {
	pin := i.Pin()
	var path string
	var version int
	var der, sealed []byte
	err := tx.QueryRow(`SELECT s.path,s.version,m.certificate,v.ciphertext FROM resources r
 JOIN secrets s ON s.id=r.secret JOIN versions v ON v.secret=s.id AND v.version=s.version
 JOIN machines m ON m.name=? JOIN machine_authorities a ON a.name=m.name JOIN machine_tokens t ON t.name=m.name,vault
 WHERE r.name=? AND r.revision=? AND r.secret=? AND r.field=? AND r.target=? AND s.deleted=0
 AND m.revoked=0 AND a.pin=? AND needs_review=0 AND NOT EXISTS(SELECT 1 FROM managed_keys WHERE secret=s.id)`, machine, r.name, r.revision, r.secret, r.field, r.target, pin[:]).Scan(&path, &version, &der, &sealed)
	if err != nil || r.Signing() {
		return grant.Catalog{}, ErrPermission
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.Subject.CommonName != machine {
		return grant.Catalog{}, ErrPermission
	}
	client, err := grant.VerifyCertificate(cert)
	if err != nil {
		return grant.Catalog{}, ErrPermission
	}
	vaultID := fmt.Sprintf("%x", pin)
	revision := fmt.Sprintf("%s_%x_%x", r.revision, sha256.Sum256(der), sha256.Sum256(sealed))
	ref := grant.Ref{Vault: vaultID, Secret: r.secret, Field: r.field, Version: version}
	return grant.Catalog{Vault: vaultID, Revision: revision, Owner: i.Recovery, Recipient: grant.Recipient{Machine: machine, Client: client, Server: i.Executor}, Entries: []grant.Entry{{Path: path, Ref: ref}}}, nil
}

func (r *Binding) ResolveGrant(actor scope.Context, i grant.Identity, id string) grant.Resolve {
	return func(tx *sql.Tx, e grant.Entry) (grant.Live, error) {
		if !r.Keyless() || !actor.Enrolled || actor.Session != "" || actor.Client != actor.Machine {
			return grant.Live{}, ErrPermission
		}
		cat, err := r.catalog(tx, actor.Client, i)
		if err != nil {
			return grant.Live{}, err
		}
		var raw []byte
		var record grant.Record
		if tx.QueryRow(`SELECT record FROM scoped_leaves WHERE grant_id=? AND secret=?`, id, r.secret).Scan(&raw) != nil || json.Unmarshal(raw, &record) != nil {
			return grant.Live{}, ErrPermission
		}
		cat.Entries[0].Hash = record.Digest()
		if cat.Entries[0] != e {
			return grant.Live{}, ErrPermission
		}
		return grant.Live{Peer: cat.Recipient, Catalog: cat.Pin(), Record: record}, nil
	}
}

func (r *Binding) Executor(i grant.Identity, k hpke.PrivateKey, actor scope.Context) grant.Executor {
	return grant.Executor{DB: r.db, Issuer: i.Issuer, Key: k, Audit: func(tx *sql.Tx, op grant.Operation) error {
		action := "use"
		if op.Action == "borrow" {
			action = "disclose"
		}
		return (auditDetail{Mode: op.Action, SecretID: r.secret, Version: op.Entry.Ref.Version, Method: op.Method}).record(tx, action, r.name+"/"+op.Grant, actor.Recipient())
	}}
}

// Select only complete signed tickets. Selection spends nothing; Executor
// repeats the lookup under the transaction that charges and records use.
func (r *Binding) scoped(tx *sql.Tx, c scope.Context, i grant.Identity, visit func(grant.Ticket, scope.Permission) bool) error {
	if !c.Enrolled || c.Client != c.Machine || c.Session != "" {
		return ErrPermission
	}
	rows, err := tx.Query(`SELECT g.id,g.remaining,l.ticket FROM scoped_leaves l JOIN scoped_grants g ON g.id=l.grant_id
 WHERE l.secret=? AND g.remaining>0 AND g.revoked=0
 AND g.remaining+(SELECT count(*) FROM scoped_uses u WHERE u.grant_id=g.id)=json_extract(CAST(ticket AS TEXT),'$.Statement.Claim.Policy.Request.Uses') AND json_extract(CAST(ticket AS TEXT),'$.Statement.Claim.Policy.Recipient.Machine')=?
 ORDER BY json_extract(CAST(ticket AS TEXT),'$.Statement.Claim.Policy.Request.Until'),g.id`, r.secret, c.Client)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var id string
		var n int
		var t grant.Ticket
		if err = rows.Scan(&id, &n, &data); err != nil {
			return err
		}
		if json.Unmarshal(data, &t) != nil || !t.Verify(i.Issuer, time.Now()) {
			continue
		}
		p := t.Policy()
		q := p.Request
		if p.ID != id || p.Recipient.Machine != c.Client || q.Resource != r.name || (r.API() && (q.Action != "broker" || q.Origin != r.Target())) || (!r.API() && q.Action != "borrow") {
			continue
		}
		live, err := r.ResolveGrant(c, i, id)(tx, t.Entry())
		if err != nil || live.Catalog != p.Catalog || live.Peer != p.Recipient {
			continue
		}
		rules := "borrow"
		if r.API() {
			rules = q.Method + " " + q.Path
		}
		if visit(t, scope.Permission{ID: id, Resource: r.name, Subject: "machine:" + c.Client, Rules: rules, Expires: time.Unix(q.Until, 0).UnixNano(), Remaining: n}) {
			break
		}
	}
	return rows.Err()
}

func (r *Binding) ScopedAccess(w io.Writer, bindings []*Binding, c scope.Context, i grant.Identity) error {
	access := scope.Access{Context: c, Grants: []scope.Permission{}}
	err := r.write(func(tx *sql.Tx) error {
		if err := active(tx, c); err != nil {
			return err
		}
		for _, b := range bindings {
			if err := b.scoped(tx, c, i, func(_ grant.Ticket, p scope.Permission) bool { access.Grants = append(access.Grants, p); return false }); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(access)
}

func (r *Binding) SelectGrant(c scope.Context, i grant.Identity, method, path string) (grant.Ticket, error) {
	var selected grant.Ticket
	err := r.write(func(tx *sql.Tx) error {
		return r.scoped(tx, c, i, func(t grant.Ticket, _ scope.Permission) bool {
			q := t.Policy().Request
			if q.Method != method || q.Path != path {
				return false
			}
			selected = t
			return true
		})
	})
	if err == nil && selected.Policy().ID == "" {
		err = sql.ErrNoRows
	}
	return selected, err
}
