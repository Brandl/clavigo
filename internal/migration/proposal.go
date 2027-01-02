package migration

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/storage"
)

// ProposeSigning reads the public inventory, never the source key or seed.
// New bindings use the role names. A collision with history is a refusal.
func ProposeSigning(source, worker, reviewer string, anchor []byte) (SigningProposal, error) {
	op, err := grant.ReadOperator(os.Getenv("CLAVIGO_OPERATOR_FILE"))
	if err != nil {
		return SigningProposal{}, err
	}
	clear(op.ServerKey)
	clear(op.Executor)
	p, err := inventory(source, worker, reviewer, anchor, op.Authority.Identity)
	if err != nil {
		return SigningProposal{}, err
	}
	return SigningProposal{SigningPlan: p, AuthorityKeys: op.Authority}, nil
}

func inventory(source, worker, reviewer string, anchor []byte, i grant.Identity) (SigningPlan, error) {
	p := SigningPlan{Worker: worker, Reviewer: reviewer, Root: sha256.Sum256(anchor), Authority: i.Pin()}
	err := inspectStopped(source, func(src *sql.DB, pin grant.Digest) error {
		if err := VerifySource(src, 9); err != nil {
			return err
		}
		p.Source = pin
		for _, name := range []string{"targets", "snapshot", "timestamp"} {
			r := Role{Name: name, Resource: name, Revision: "r" + rand.Text()}
			if err := src.QueryRow(`SELECT t.secret,t.version,t.policy,m.public FROM tuf_keys t JOIN managed_keys m USING(secret,version) WHERE m.state='active' AND json_extract(t.policy,'$.role')=? AND NOT EXISTS(SELECT 1 FROM resources WHERE name=?)`, name, name).Scan(&r.Secret, &r.Version, &r.Policy, &r.Public); err != nil {
				return errCustody
			}
			var policy struct{ Repository string }
			if json.Unmarshal([]byte(r.Policy), &policy) != nil || policy.Repository == "" || (p.Repository != "" && p.Repository != policy.Repository) {
				return errCustody
			}
			p.Repository = policy.Repository
			p.Roles = append(p.Roles, r)
		}
		return nil
	})
	if err != nil {
		return SigningPlan{}, err
	}
	err = inspectStopped(os.Getenv("CLAVIGO_VAULT"), func(dst *sql.DB, pin grant.Digest) error {
		if err := storage.VerifyLayout(dst, storage.Version, storage.Schema); err != nil {
			return err
		}
		p.Destination = pin
		tx, err := dst.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = emptyDestination(tx); err != nil {
			return err
		}
		for name, field := range map[string]*grant.Digest{worker: &p.WorkerCertificate, reviewer: &p.ReviewerCertificate} {
			var der []byte
			if err = tx.QueryRow(`SELECT certificate FROM machines WHERE name=?`, name).Scan(&der); err != nil {
				return errCustody
			}
			*field = sha256.Sum256(der)
		}
		_, _, err = p.participants(tx)
		return err
	})
	if err != nil {
		return SigningPlan{}, err
	}
	p.Expires = time.Now().Add(10 * time.Minute).Unix()
	if !p.valid(i, anchor) {
		return SigningPlan{}, errCustody
	}
	return p, nil
}
