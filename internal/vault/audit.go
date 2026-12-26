package vault

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

// CommandPolicy reads operator policy beside the vault, never from the checkout.
func CommandPolicy() (string, error) {
	db, _, err := vaultPaths()
	if err != nil {
		return "", err
	}
	path := filepath.Join(filepath.Dir(db), "audit.toml")
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "executable", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return "", errors.New("audit.toml must be an owner-only regular file of at most 4 KiB")
	}
	var cfg struct {
		Commands string `toml:"commands"`
	}
	if toml.NewDecoder(io.LimitReader(f, 4096)).DisallowUnknownFields().Decode(&cfg) == nil {
		switch cfg.Commands {
		case "off", "executable", "redacted":
			return cfg.Commands, nil
		}
	}
	return "", errors.New(`invalid audit.toml: expected commands = "executable", "redacted" or "off"`)
}

// Only persist selected metadata. Never serialize requests, argv, credentials,
// reasons, raw HTTP paths or provider responses into the readable event log.
type auditDetail struct {
	Mode        string `json:"mode,omitempty"`
	Command     string `json:"command,omitempty"` // populated only when reading
	sealed      []byte
	Reported    bool   `json:"client_reported,omitempty"`
	Exposure    bool   `json:"credential_in_argv,omitempty"`
	Version     int    `json:"version,omitempty"`
	Method      string `json:"method,omitempty"`
	Launch      string `json:"launch,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Uses        int    `json:"uses,omitempty"`
	Expires     string `json:"expires,omitempty"`
	ReviewUntil string `json:"review_until,omitempty"`
	Follow      bool   `json:"follow_rotation,omitempty"`
}

func event(tx *sql.Tx, action, object, actor string) error {
	return (auditDetail{}).record(tx, action, object, actor)
}

func (d auditDetail) commandLabel(action, object, actor string) []byte {
	return fmt.Appendf(nil, "clavigo/v1/audit-command/%q/%q/%q/%q/%d", action, object, actor, d.Launch, d.Version)
}

func (v *vault) recordCommand(tx *sql.Tx, d auditDetail, action, object, actor, command string) error {
	if command != "" {
		plain := []byte(command)
		defer clear(plain)
		d.sealed = v.box.Seal(nil, nil, plain, d.commandLabel(action, object, actor))
	}
	return d.record(tx, action, object, actor)
}

func (d auditDetail) record(tx *sql.Tx, action, object, actor string) error {
	if d.Command != "" {
		return errors.New("cannot store plaintext audit command")
	}
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO events(action,object,actor,detail,command) VALUES(?,?,?,?,?)`, action, object, actor, string(data), d.sealed)
	return err
}

func (r *Binding) Deny(id, recipient string, version int) error {
	mode := "borrow"
	if r.API() {
		mode = "broker"
	}
	return r.write(func(tx *sql.Tx) error {
		return (auditDetail{Mode: mode, Version: version}).record(tx, "deny", r.name+"/"+id, recipient)
	})
}

func auditExpiry(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func (d auditDetail) String() string {
	parts := []string{d.Mode}
	if d.Command != "" {
		label := d.Command
		if d.Reported {
			label += " (client-reported)"
		}
		parts = append(parts, label)
	}
	if d.Exposure {
		parts = append(parts, "possible credential exposure in arguments")
	}
	if d.Method != "" {
		parts = append(parts, d.Method)
	}
	if d.Version > 0 && d.Launch == "" {
		parts = append(parts, fmt.Sprintf("v%d", d.Version))
	}
	if d.Launch != "" {
		parts = append(parts, "launch "+d.Launch, "review until "+d.ReviewUntil)
	}
	if d.Subject != "" {
		parts = append(parts, "for "+d.Subject)
	}
	if d.Uses < 0 {
		parts = append(parts, "unlimited")
	} else if d.Uses > 0 {
		parts = append(parts, fmt.Sprintf("uses: %d", d.Uses))
	}
	if d.Expires != "" {
		parts = append(parts, "until "+d.Expires)
	} else if d.Uses != 0 {
		parts = append(parts, "permanent")
	}
	if d.Follow {
		parts = append(parts, "follows rotation")
	}
	return strings.Join(parts, " · ")
}

func audit(args []string) error {
	asJSON := len(args) > 0 && args[len(args)-1] == "--json"
	if asJSON {
		args = args[:len(args)-1]
	}
	action := ""
	if len(args) == 2 && args[0] == "--action" && credential.ValidName(args[1]) {
		action = args[1]
	} else if len(args) != 0 {
		return errors.New("usage: clavigo vault audit [--action ACTION] [--json]")
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	defer v.db.Close()
	return v.showAudit(os.Stdout, action, asJSON)
}

func (v *vault) showAudit(w io.Writer, action string, asJSON bool) error {
	rows, err := v.db.Query(`SELECT seq,at,action,actor,object,detail,command FROM events WHERE (?='' OR action=?) ORDER BY seq`, action, action)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !asJSON {
		fmt.Fprintln(w, "SEQ  TIME (UTC)                ACTION      ACTOR  OBJECT  DETAILS")
	}
	enc := json.NewEncoder(w)
	var launch, command string
	for rows.Next() {
		var e struct {
			Seq    int64       `json:"seq"`
			At     string      `json:"at"`
			Action string      `json:"action"`
			Actor  string      `json:"actor"`
			Object string      `json:"object"`
			Detail auditDetail `json:"detail"`
		}
		var detail, sealed []byte
		if err := rows.Scan(&e.Seq, &e.At, &e.Action, &e.Actor, &e.Object, &detail, &sealed); err != nil {
			return err
		}
		d := &e.Detail
		if json.Unmarshal(detail, d) != nil || d.Command != "" {
			return errors.New("invalid audit metadata")
		}
		if len(sealed) > 0 {
			plain, err := v.box.Open(nil, nil, sealed, d.commandLabel(e.Action, e.Object, e.Actor))
			if err != nil {
				return fmt.Errorf("cannot authenticate command at audit event %d", e.Seq)
			}
			d.Command = string(plain)
			clear(plain)
		} else if e.Action == "disclose" && d.Launch != "" && d.Launch == launch {
			d.Command = command
		}
		launch, command = d.Launch, d.Command
		if asJSON {
			if err := enc.Encode(e); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(w, "%3d  %s  %-10s  %s  %s  %s\n", e.Seq, e.At, e.Action, e.Actor, e.Object, d); err != nil {
			return err
		}
	}
	return rows.Err()
}
