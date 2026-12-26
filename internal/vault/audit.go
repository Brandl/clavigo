package vault

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

// Only persist selected metadata. Never serialize requests, argv, credentials,
// reasons, raw HTTP paths or provider responses into the readable event log.
type auditDetail struct {
	Mode        string `json:"mode,omitempty"`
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

func (d auditDetail) record(tx *sql.Tx, action, object, actor string) error {
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO events(action,object,actor,detail) VALUES(?,?,?,?)`, action, object, actor, string(data))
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
	const filter = ` FROM events WHERE (?='' OR action=?) ORDER BY seq`
	if asJSON {
		return v.printRows(`SELECT json_object('seq',seq,'at',at,'action',action,'object',object,'actor',actor,'detail',json(detail))`+filter, action, action)
	}
	rows, err := v.db.Query(`SELECT seq,at,action,actor,object,detail`+filter, action, action)
	if err != nil {
		return err
	}
	defer rows.Close()
	fmt.Println("SEQ  TIME (UTC)                ACTION      ACTOR  OBJECT  DETAILS")
	for rows.Next() {
		var seq int64
		var at, verb, actor, object, detail string
		if err := rows.Scan(&seq, &at, &verb, &actor, &object, &detail); err != nil {
			return err
		}
		var d auditDetail
		if err := json.Unmarshal([]byte(detail), &d); err != nil {
			return err
		}
		if _, err := fmt.Printf("%3d  %s  %-10s  %s  %s  %s\n", seq, at, verb, actor, object, d); err != nil {
			return err
		}
	}
	return rows.Err()
}
