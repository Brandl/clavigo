// Package grant stages the scoped-key format for review. Not wired to the
// serving vault: neither ledger state nor device trust comes from this package.
package grant

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"time"
	"unicode"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

var errDenied = errors.New("invalid or unauthorized delegation")
var kem = hpke.DHKEM(ecdh.X25519())

type Key [32]byte
type Digest [32]byte

// The signing and encryption keys have separate purposes. No signing key is
// converted to a decryption key, including for the owner.
func Generate() (hpke.PrivateKey, error) { return kem.GenerateKey() }
func Public(k hpke.PrivateKey) Key {
	if k == nil || k.KEM().ID() != kem.ID() {
		return Key{}
	}
	return Key(k.PublicKey().Bytes())
}

// Only closed structs without maps, floats or optional fields enter this
// encoding. The version and purpose separate signatures from other protocols.
func message(purpose string, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append([]byte("clavigo/scoped/v1/"+purpose+"\x00"), b...)
}
func seal(to Key, info, plain []byte) ([]byte, error) {
	k, err := kem.NewPublicKey(to[:])
	if err != nil {
		return nil, err
	}
	return hpke.Seal(k, hpke.HKDFSHA256(), hpke.AES256GCM(), info, plain)
}
func open(k hpke.PrivateKey, info, data []byte) ([]byte, error) {
	if Public(k) == (Key{}) {
		return nil, errDenied
	}
	return hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), info, data)
}
func box(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errDenied
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// Encrypt fields separately: authority over a token is not authority over a
// second field on the same version. Paths belong to the reviewed catalog, not
// the ciphertext label, so renaming does not require reencrypting a value.
type Ref struct {
	Vault, Secret, Field string
	Version              int
}
type Record struct {
	Ref            Ref
	Data, OwnerBox []byte
}

func (r Record) Digest() Digest { return sha256.Sum256(message("record", r)) }
func Encrypt(owner Key, ref Ref, value []byte) (Record, error) {
	if ref.Version < 1 || !credential.ValidName(ref.Vault) || !credential.ValidName(ref.Secret) || !credential.ValidName(ref.Field) || len(value) == 0 {
		return Record{}, errDenied
	}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	a, err := box(key)
	if err != nil {
		return Record{}, err
	}
	wrapped, err := seal(owner, message("owner", ref), key)
	if err != nil {
		return Record{}, err
	}
	return Record{ref, a.Seal(nil, nil, value, message("value", ref)), wrapped}, nil
}
func (r Record) decrypt(key []byte) ([]byte, error) {
	a, err := box(key)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, nil, r.Data, message("value", r.Ref))
}
func (r Record) Recover(owner hpke.PrivateKey) ([]byte, error) {
	key, err := open(owner, message("owner", r.Ref), r.OwnerBox)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return r.decrypt(key)
}

// Pin must be kept independently by the owner. Never accept a server-supplied
// catalog as its own pin. Compare before displaying or signing the selection.
type Recipient struct {
	Machine, Project string
	Client, Server   Key
}
type Entry struct {
	Path string
	Ref  Ref
	Hash Digest
}
type Catalog struct {
	// Revision changes on resource rebinding, even if the new URL is identical.
	Vault, Revision string
	Owner           Key
	Recipient       Recipient
	Entries         []Entry
}

func (c Catalog) Pin() Digest { return sha256.Sum256(message("catalog", c)) }

type Request struct {
	Node, Field, Action, Origin, Method, Path string
	Until                                     int64
	Uses                                      int
}
type Policy struct {
	ID        string
	Catalog   Digest
	Request   Request
	Recipient Recipient
}
type claim struct {
	Policy Policy
	Entry  Entry
}
type statement struct {
	Claim        claim
	Inner, Outer Digest
}
type Ticket struct {
	Statement           statement
	Signature, Envelope []byte
}

func (t Ticket) Policy() Policy { return t.Statement.Claim.Policy }
func (t Ticket) Entry() Entry   { return t.Statement.Claim.Entry }
func validNode(p string) bool {
	return fs.ValidPath(p) && p != "." && !strings.ContainsFunc(p, unicode.IsControl)
}
func (q Request) valid(now time.Time) bool {
	if !validNode(q.Node) || !credential.ValidName(q.Field) || q.Uses < 1 || q.Until <= now.Unix() {
		return false
	}
	switch q.Action {
	case "borrow":
		return q.Origin == "" && q.Method == "" && q.Path == ""
	case "broker":
		return credential.ValidOrigin(q.Origin) && scope.ValidCall(q.Method, q.Path)
	}
	return false
}
func (p Policy) endpoints() (Key, Key) {
	if p.Request.Action == "borrow" {
		return p.Recipient.Server, p.Recipient.Client
	}
	return p.Recipient.Client, p.Recipient.Server
}

// Issue runs locally at the owner. The pinned inventory determines exactly
// which versions must be present. Reject incomplete or duplicate selections.
func (c Catalog) Issue(pin Digest, owner hpke.PrivateKey, sign ed25519.PrivateKey, q Request, records map[Ref]Record, now time.Time) ([]Ticket, error) {
	r := c.Recipient
	if !credential.ValidName(c.Revision) || c.Pin() != pin || c.Owner == (Key{}) || c.Owner != Public(owner) || len(sign) != ed25519.PrivateKeySize || !q.valid(now) || !credential.ValidMachineName(r.Machine) || !credential.ValidName(r.Project) || r.Client == r.Server || r.Client == c.Owner || r.Server == c.Owner {
		return nil, errDenied
	}
	p := Policy{rand.Text(), pin, q, r}
	first, last := p.endpoints()
	var out []Ticket
	seen := map[string]bool{}
	paths := map[string]bool{}
	for _, e := range c.Entries {
		if e.Ref.Vault != c.Vault || !validNode(e.Path) {
			return nil, errDenied
		}
		if e.Ref.Field != q.Field || e.Path != q.Node && !strings.HasPrefix(e.Path, q.Node+"/") {
			continue
		}
		v, ok := records[e.Ref]
		if !ok || v.Ref != e.Ref || v.Digest() != e.Hash || seen[e.Ref.Secret] || paths[e.Path] {
			return nil, errDenied
		}
		seen[e.Ref.Secret] = true
		paths[e.Path] = true
		key, err := open(owner, message("owner", e.Ref), v.OwnerBox)
		if err != nil {
			return nil, errDenied
		}
		a := claim{p, e}
		inner, err := seal(last, message("inner", a), key)
		clear(key)
		if err != nil {
			return nil, err
		}
		outer, err := seal(first, message("outer", a), inner)
		if err != nil {
			clear(inner)
			return nil, err
		}
		st := statement{a, sha256.Sum256(inner), sha256.Sum256(outer)}
		clear(inner)
		out = append(out, Ticket{st, ed25519.Sign(sign, message("grant", st)), outer})
	}
	if len(out) == 0 {
		return nil, errDenied
	}
	return out, nil
}

// Verify covers cryptographic integrity only. The broker must also check live
// identity, resource revision, inventory, revocation and budget transactionally.
func (t Ticket) Verify(root ed25519.PublicKey, now time.Time) bool {
	return len(root) == ed25519.PublicKeySize && t.Policy().Request.valid(now) && sha256.Sum256(t.Envelope) == t.Statement.Outer && ed25519.Verify(root, message("grant", t.Statement), t.Signature)
}
func (t Ticket) Contribution(root ed25519.PublicKey, k hpke.PrivateKey, now time.Time) ([]byte, error) {
	first, _ := t.Policy().endpoints()
	if !t.Verify(root, now) || first != Public(k) {
		return nil, errDenied
	}
	inner, err := open(k, message("outer", t.Statement.Claim), t.Envelope)
	if err != nil || sha256.Sum256(inner) != t.Statement.Inner {
		clear(inner)
		return nil, errDenied
	}
	return inner, nil
}
func (t Ticket) Decrypt(root ed25519.PublicKey, k hpke.PrivateKey, v Record, inner []byte, now time.Time) ([]byte, error) {
	_, last := t.Policy().endpoints()
	if !t.Verify(root, now) || last != Public(k) || v.Ref != t.Entry().Ref || v.Digest() != t.Entry().Hash || sha256.Sum256(inner) != t.Statement.Inner {
		return nil, errDenied
	}
	key, err := open(k, message("inner", t.Statement.Claim), inner)
	if err != nil {
		return nil, errDenied
	}
	defer clear(key)
	return v.decrypt(key)
}
