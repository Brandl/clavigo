package vault

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

// Directory and profile describe the client's requested mapping. They do not
// attest to a process. Only enroll recipients trusted to retain every value.
type projectRef struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Version int    `json:"version"`
}

func projectSnapshot(db reader, refs map[string]string) (map[string]projectRef, error) {
	if len(refs) == 0 || len(refs) > 256 {
		return nil, errors.New("expected 1 to 256 project variables")
	}
	snapshot := make(map[string]projectRef, len(refs))
	for name, path := range refs {
		if !credential.ValidVariable(name) || !validPath(path) {
			return nil, errors.New("invalid project mapping")
		}
		ref := projectRef{Path: path}
		if err := db.QueryRow(`SELECT secrets.id,version FROM secrets,vault WHERE path=? AND deleted=0 AND needs_review=0`, path).Scan(&ref.ID, &ref.Version); err != nil {
			return nil, err
		}
		snapshot[name] = ref
	}
	return snapshot, nil
}

func (v *vault) approveProject(args []string) error {
	name, dir := args[0], args[1]
	f := flag.NewFlagSet("borrow", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	profile := f.String("profile", "", "")
	session := f.String("session", "", "")
	follow := f.Bool("follow-rotation", false, "")
	limits := scope.Proposal{}
	f.StringVar(&limits.Duration, "duration", "5m", "")
	f.StringVar(&limits.Uses, "uses", "1", "")
	if f.Parse(args[2:]) != nil || !credential.ValidName(name) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsFunc(dir, unicode.IsControl) || *profile != "" && !credential.ValidName(*profile) {
		return errors.New(Usage)
	}
	duration, uses, err := limits.Limits()
	if err != nil {
		return err
	}
	if uses == 0 {
		uses = -1
	}
	refs := map[string]string{}
	for _, mapping := range f.Args() {
		k, path, ok := strings.Cut(mapping, "=")
		if !ok || refs[k] != "" || !validPath(path) {
			return errors.New("expected distinct VARIABLE=PATH mappings")
		}
		refs[k] = path
	}
	var registered int
	if err := v.db.QueryRow(`SELECT 1 FROM machines WHERE name=? AND revoked=0`, name).Scan(&registered); err != nil {
		return errors.New("machine not enrolled")
	}
	subject := "machine:" + name
	var deadline int64
	if *session != "" {
		if err := v.db.QueryRow(`SELECT expires FROM sessions WHERE id=? AND client=? AND expires>?`, *session, name, time.Now().UnixNano()).Scan(&deadline); err != nil {
			return errors.New("expected an active session of this machine")
		}
		subject = "session:" + *session
	}
	snapshot, err := projectSnapshot(v.db, refs)
	if err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("project disclosure requires an operator terminal")
	}
	defer tty.Close()
	fmt.Fprintf(tty, "DISCLOSE PLAINTEXT to %s for %q profile %q. The machine can claim this directory and keep every value.\n", name, dir, *profile)
	if deadline != 0 {
		fmt.Fprintf(tty, "Only %s until %s at the latest.\n", subject, auditExpiry(time.Unix(0, deadline)))
	}
	for _, k := range slices.Sorted(maps.Keys(snapshot)) {
		r := snapshot[k]
		fmt.Fprintf(tty, "  %s <- %q (value, version %d)\n", k, r.Path, r.Version)
	}
	fmt.Fprintf(tty, "Duration: %s  Launches: %s  Follow replacements and rollbacks: %t\n", limits.Duration, limits.Uses, *follow)
	until := time.Now().Add(credential.DisclosureReviewWindow)
	yes, err := credential.ConfirmDisclosure(tty, until)
	if err != nil {
		return err
	}
	id := rand.Text()
	err = v.write(func(tx *sql.Tx) error {
		if !yes {
			return event(tx, "deny", id, name)
		}
		current, err := projectSnapshot(tx, refs)
		if err != nil || !maps.Equal(current, snapshot) || !time.Now().Before(until) {
			return errors.New("review expired or credentials changed; review again")
		}
		if err := active(tx, scope.Context{Client: name, Enrolled: true, Session: *session}); err != nil {
			return err
		}
		var expiry int64
		detail := auditDetail{Mode: "borrow", Subject: subject, Uses: uses, Follow: *follow, ReviewUntil: auditExpiry(until)}
		if duration != 0 {
			expiry = time.Now().Add(duration).UnixNano()
		}
		if deadline != 0 && (expiry == 0 || expiry > deadline) {
			expiry = deadline
		}
		if expiry != 0 {
			detail.Expires = auditExpiry(time.Unix(0, expiry))
		}
		data, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO project_grants(id,machine,session,directory,profile,mappings,follow,expires,remaining) VALUES(?,?,nullif(?,''),?,?,?,?,?,?)`, id, name, *session, dir, *profile, string(data), *follow, expiry, uses); err != nil {
			return err
		}
		return detail.record(tx, "grant", "project/"+id, "operator")
	})
	if err != nil {
		return err
	}
	if !yes {
		return errors.New("disclosure denied")
	}
	fmt.Println("Approved project grant:", id)
	return nil
}

// A single live grant must cover the exact set. Check the stable IDs and
// versions before decrypting anything; prefer the earliest finite deadline.
const projectQuery = `SELECT id,machine,directory,profile,mappings,follow,expires,remaining FROM project_grants p
 WHERE machine=?1 AND coalesce(session,'')=?3 AND (expires=0 OR expires>?2) AND remaining!=0
 AND NOT EXISTS(SELECT 1 FROM json_each(p.mappings) j LEFT JOIN secrets s ON s.id=json_extract(j.value,'$.id')
 WHERE s.id IS NULL OR s.deleted!=0 OR s.path!=json_extract(j.value,'$.path') OR (p.follow=0 AND s.version!=json_extract(j.value,'$.version')))
 ORDER BY expires=0,expires,rowid`

type projectPermission struct {
	scope.Permission
	Directory, Profile string
	Refs               map[string]projectRef
}

func projectPermissions(db reader, c scope.Context) ([]projectPermission, error) {
	return collect(db, projectQuery, func(rows *sql.Rows, p *projectPermission) error {
		var data []byte
		var recipient string
		if err := rows.Scan(&p.ID, &recipient, &p.Directory, &p.Profile, &data, &p.Follow, &p.Expires, &p.Remaining); err != nil {
			return err
		}
		if err := json.Unmarshal(data, &p.Refs); err != nil {
			return err
		}
		p.Subject = "machine:" + recipient
		if c.Session != "" {
			p.Subject = c.Recipient()
		}
		p.Resource = fmt.Sprintf("DISCLOSE %q profile %q", p.Directory, p.Profile)
		var rules []string
		for _, k := range slices.Sorted(maps.Keys(p.Refs)) {
			ref := p.Refs[k]
			line := fmt.Sprintf("%s <- %q", k, ref.Path)
			if !p.Follow {
				line += fmt.Sprintf(" v%d", ref.Version)
			}
			rules = append(rules, line)
		}
		p.Rules = strings.Join(rules, "\n")
		return nil
	}, c.Client, time.Now().UnixNano(), c.Session)
}

func (v *vault) borrowProject(tx *sql.Tx, c scope.Context, q Request, w io.Writer) error {
	if err := active(tx, c); err != nil {
		return ErrPermission
	}
	grants, err := projectPermissions(tx, c)
	if err != nil {
		return err
	}
	for _, p := range grants {
		if p.Directory != q.Directory || p.Profile != q.Profile || !maps.EqualFunc(p.Refs, q.Refs, func(a projectRef, b string) bool { return a.Path == b }) {
			continue
		}
		current, err := projectSnapshot(tx, q.Refs)
		if err != nil {
			return err
		}
		values := make(map[string][]byte)
		defer func() {
			for _, value := range values {
				clear(value)
			}
		}()
		size := 0
		for k, ref := range current {
			if ref.ID != p.Refs[k].ID || !p.Follow && ref.Version != p.Refs[k].Version {
				return ErrPermission
			}
			fields, err := v.readVersion(tx, ref.ID, ref.Version)
			if err != nil {
				return err
			}
			value := fields["value"]
			size += len(value)
			if len(value) == 0 || bytes.IndexByte(value, 0) >= 0 || size > 65536 {
				return errors.New("invalid environment values")
			}
			values[k] = value
		}
		res, err := tx.Exec(`UPDATE project_grants SET remaining=CASE WHEN remaining>0 THEN remaining-1 ELSE remaining END WHERE id=? AND remaining!=0 AND (expires=0 OR expires>?)`, p.ID, time.Now().UnixNano())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrPermission
		}
		mode, err := CommandPolicy()
		if err != nil {
			return err
		}
		cmd := credential.Command(credential.CommandArgs(mode, []string{q.Executable}), values)
		detail := auditDetail{Mode: "borrow", Launch: rand.Text(), Subject: "project/" + p.ID, Reported: cmd != ""}
		for _, k := range slices.Sorted(maps.Keys(current)) {
			ref := current[k]
			detail.Version = ref.Version
			detail.Exposure = mode != "off" && credential.InCommand([]string{q.Executable}, values[k])
			if err := v.recordCommand(tx, detail, "disclose", fmt.Sprintf("%s@%d", ref.ID, ref.Version), c.Recipient(), cmd); err != nil {
				return err
			}
			cmd = ""
		}
		return json.NewEncoder(w).Encode(values)
	}
	return ErrPermission
}
