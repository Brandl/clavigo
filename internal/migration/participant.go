package migration

import (
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/storage"
)

func (p SigningPlan) approved(i grant.Identity, anchor, signature []byte) bool {
	return p.valid(i, anchor) && i.VerifyReview(p.Digest(), signature)
}

func (p SigningPlan) valid(i grant.Identity, anchor []byte) bool {
	now := time.Now()
	if p.Expires <= now.Unix() || p.Expires > now.Add(10*time.Minute).Unix() {
		return false
	}
	if p.Worker == p.Reviewer || !credential.ValidMachineName(p.Worker) || !credential.ValidMachineName(p.Reviewer) {
		return false
	}
	if p.WorkerCertificate == p.ReviewerCertificate || p.WorkerCertificate == (grant.Digest{}) || p.ReviewerCertificate == (grant.Digest{}) {
		return false
	}
	if p.Authority != i.Pin() || !p.matchesRoot(anchor) {
		return false
	}
	for j, r := range p.Roles {
		policy, err := credential.ParseTUFPolicy([]byte(r.Policy))
		if err != nil || policy.Repository != p.Repository || policy.Role != r.Name {
			return false
		}
		encoded, err := json.Marshal(policy)
		if err != nil || string(encoded) != r.Policy {
			return false
		}
		if r.Secret == "" || r.Version < 1 || !credential.ValidName(r.Resource) || !credential.ValidName(r.Revision) {
			return false
		}
		for _, prior := range p.Roles[:j] {
			if prior.Revision == r.Revision || prior.Resource == r.Resource || prior.Secret == r.Secret || prior.Public.Equal(r.Public) {
				return false
			}
		}
	}
	return true
}

// ApproveSigning runs only on the owner terminal. The file hash transfers
// the result of local key verification, not the key, to the converter.
func (p SigningPlan) ApproveSigning(a grant.Authority, password, anchor []byte, confirm func() bool) ([]byte, error) {
	db, key, err := storage.Paths()
	if err != nil {
		return nil, err
	}
	if len(password) == 0 || confirm == nil || !p.valid(a.Identity, anchor) {
		return nil, errCustody
	}
	box, err := storage.UnlockKey(key, password)
	if err != nil {
		return nil, err
	}
	var signature []byte
	err = stopped(db, p.Destination, func(dst *sql.DB) error {
		if err := storage.VerifyLayout(dst, storage.Version, storage.Schema); err != nil {
			return err
		}
		if err := storage.VerifyKey(dst, box); err != nil {
			return err
		}
		tx, err := dst.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = emptyDestination(tx); err != nil {
			return err
		}
		if _, _, err = p.participants(tx); err != nil {
			return err
		}
		digest := p.Digest()
		if !confirm() || p.Digest() != digest || !p.valid(a.Identity, anchor) {
			return errCustody
		}
		signature, err = a.SignReview(password, digest)
		return err
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}

func (p SigningPlan) binding(r Role, client, server grant.Key) grant.SigningKey {
	label := storage.SigningLabel(r.Secret, r.Version, r.Public, r.Policy)
	return grant.SigningKey{Authority: p.Authority, Label: sha256.Sum256(label), Resource: r.Resource, Revision: r.Revision, Machine: p.Worker, Client: client, Server: server, Public: r.Public}
}

// StagedOffer carries no caller-supplied decryption context. Reconstruct it
// from the signed plan and local enrollment. The returned inner envelope is
// sensitive and must only be sent over an authenticated confidential channel.
type StagedOffer struct {
	Plan      SigningPlan
	Identity  grant.Identity
	Signature []byte
	Resource  string
	Outer     []byte
}

func (o StagedOffer) Contribute(pin grant.Digest, cert *x509.Certificate, worker hpke.PrivateKey, anchor []byte) ([]byte, error) {
	p := o.Plan
	if len(o.Outer) != grant.SigningEnvelopeSize || pin != p.Authority || !p.approved(o.Identity, anchor, o.Signature) {
		return nil, errCustody
	}
	if cert == nil || worker == nil || sha256.Sum256(cert.Raw) != p.WorkerCertificate || cert.Subject.CommonName != p.Worker {
		return nil, errCustody
	}
	client, err := grant.VerifyCertificate(cert)
	if err != nil || client != grant.Public(worker) || client == o.Identity.Executor {
		return nil, errCustody
	}
	for _, r := range p.Roles {
		if r.Resource != o.Resource {
			continue
		}
		k := p.binding(r, client, o.Identity.Executor)
		inner, err := hpke.Open(worker, hpke.HKDFSHA256(), hpke.AES256GCM(), k.RequesterContext(), o.Outer)
		if err != nil || len(inner) != grant.SigningContributionSize || time.Now().Unix() >= p.Expires {
			clear(inner)
			return nil, errCustody
		}
		return inner, nil
	}
	return nil, errCustody
}
