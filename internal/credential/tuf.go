package credential

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

// TUFPolicy is the immutable purpose stored in the key's associated data.
type TUFPolicy struct {
	Repository string `json:"repository"`
	Role       string `json:"role"`
	Prefix     string `json:"prefix,omitempty"`
	Until      string `json:"until"`
}

var targetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)

func ValidTargetName(s string) bool { return targetName.MatchString(s) }

func (p TUFPolicy) Lifetime() time.Duration {
	switch p.Role {
	case "targets":
		return 90 * 24 * time.Hour
	case "snapshot":
		return 14 * 24 * time.Hour
	case "timestamp":
		return 48 * time.Hour
	}
	return 0
}

func Deadline(text string) time.Time {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil || t.UTC().Format(time.RFC3339) != text {
		return time.Time{}
	}
	return t
}

// ParseTUFPolicy validates new or transferred custody. Historical public
// records can still be inspected after the signing deadline.
func ParseTUFPolicy(data []byte) (TUFPolicy, error) {
	var p TUFPolicy
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return p, errors.New("expected one TUF policy object")
	}
	owner, repo, ok := strings.Cut(p.Repository, "/")
	if !ok || !ValidTargetName(owner) || !ValidTargetName(repo) || p.Lifetime() == 0 || p.Role == "targets" && !ValidTargetName(p.Prefix) || p.Role != "targets" && p.Prefix != "" {
		return p, errors.New("expected repository OWNER/NAME and role targets (with prefix), snapshot or timestamp")
	}
	until, now := Deadline(p.Until), time.Now()
	if !until.After(now) || until.After(now.Add(90*24*time.Hour)) {
		return p, errors.New("TUF signing deadline must be UTC, within the next 90 days")
	}
	return p, nil
}
