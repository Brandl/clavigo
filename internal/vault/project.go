package vault

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

const Manifest = "clavigo.toml"

// A project launch is personal administration, never an unattended key open.
func openProjectVault() (*vault, error) {
	password, err := credential.ReadMaster(false)
	if err != nil {
		return nil, err
	}
	defer clear(password)
	return openForUnlock(password)
}

// ImportProject never rotates an existing secret, even one marked deleted.
func ImportProject(values map[string][]byte, publish func() error) error {
	v, err := openProjectVault()
	if err != nil {
		return err
	}
	defer v.db.Close()
	published := false
	err = v.write(func(tx *sql.Tx) error {
		var ready int
		if err := tx.QueryRow(`SELECT 1 FROM vault WHERE needs_review=0`).Scan(&ready); err != nil {
			return errors.New("vault requires activation before import")
		}
		if err := v.importValues(tx, values, "operator"); err != nil {
			return err
		}
		// Publish complete references without replacing a concurrent import. SQLite
		// and the filesystem cannot commit atomically; never delete a user's file.
		if err := publish(); err != nil {
			return err
		}
		published = true
		return nil
	})
	if err != nil && published {
		return fmt.Errorf("clavigo.toml published but vault commit failed; inspect secrets list before retrying: %w", err)
	}
	return err
}

func (v *vault) importValues(tx *sql.Tx, values map[string][]byte, actor string) error {
	if len(values) == 0 {
		return errors.New("invalid import")
	}
	size := 0
	for _, path := range slices.Sorted(maps.Keys(values)) {
		value := values[path]
		size += len(value)
		if !validPath(path) || len(value) == 0 || bytes.IndexByte(value, 0) >= 0 || size > 65536 {
			return errors.New("invalid import values")
		}
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM secrets WHERE path=?)`, path).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("secret %+q already exists; choose a different prefix", path)
		}
		if err := v.putVersion(tx, path, fields{"value": value}, nil, 0, actor); err != nil {
			return err
		}
	}
	return nil
}

type ProjectSecret struct {
	Name, Path string
	Version    int
	id         string
}

// Personal disclosure uses master authentication, not a requester token. Do not
// hold a write lock at the prompt or silently follow a change during review.
func DiscloseProject(refs map[string]string, args []string, confirm func([]ProjectSecret, time.Time) (bool, error)) (map[string][]byte, error) {
	v, err := openProjectVault()
	if err != nil {
		return nil, err
	}
	defer v.db.Close()
	return v.discloseProject(refs, args, confirm)
}

func (v *vault) discloseProject(refs map[string]string, args []string, confirm func([]ProjectSecret, time.Time) (bool, error)) (map[string][]byte, error) {
	mode, err := CommandPolicy()
	if err != nil {
		return nil, err
	}
	const current = `SELECT secrets.id,secrets.version FROM secrets,vault WHERE path=? AND deleted=0 AND needs_review=0 AND NOT EXISTS(SELECT 1 FROM managed_keys WHERE secret=secrets.id)`
	var review []ProjectSecret
	for _, name := range slices.Sorted(maps.Keys(refs)) {
		s := ProjectSecret{Name: name, Path: refs[name]}
		if !credential.ValidVariable(name) || !validPath(s.Path) {
			return nil, errors.New("invalid environment name or vault path in clavigo.toml")
		}
		if err := v.db.QueryRow(current, s.Path).Scan(&s.id, &s.Version); err != nil {
			return nil, fmt.Errorf("secret %+q unavailable; check secrets list and vault activation", s.Path)
		}
		review = append(review, s)
	}
	until := time.Now().Add(credential.DisclosureReviewWindow)
	approved, err := confirm(slices.Clone(review), until)
	if err != nil && time.Now().Before(until) {
		return nil, err
	}
	detail := auditDetail{Mode: "borrow", Launch: rand.Text(), ReviewUntil: auditExpiry(until)}
	out := make(map[string][]byte)
	var rejected error
	err = v.write(func(tx *sql.Tx) error {
		if !time.Now().Before(until) {
			rejected = errors.New("disclosure review expired; run again")
			return detail.record(tx, "expired", "launch", "operator")
		}
		if !approved {
			rejected = errors.New("disclosure cancelled")
			return detail.record(tx, "deny", "launch", "operator")
		}
		for _, s := range review {
			var id string
			var n int
			if err := tx.QueryRow(current, s.Path).Scan(&id, &n); err != nil || id != s.id || n != s.Version {
				return errors.New("secret changed during review; review again")
			}
			values, err := v.readVersion(tx, id, n)
			if err != nil {
				return err
			}
			value := values["value"]
			if len(value) == 0 || bytes.IndexByte(value, 0) >= 0 {
				return fmt.Errorf("%s requires a nonempty value field without NUL", s.Name)
			}
			out[s.Name] = value
		}
		command := credential.Command(credential.CommandArgs(mode, args), out)
		for _, s := range review {
			detail.Version = s.Version
			detail.Exposure = mode != "off" && credential.InCommand(args, out[s.Name])
			if err := v.recordCommand(tx, detail, "disclose", fmt.Sprintf("%s@%d", s.id, s.Version), "operator", command); err != nil {
				return err
			}
			command = "" // Contiguous rows share one encrypted command per launch.
		}
		return nil
	})
	if err != nil {
		for _, b := range out {
			clear(b)
		}
		return nil, err
	}
	if rejected != nil {
		return nil, rejected
	}
	return out, nil
}
