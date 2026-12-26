package scope

import (
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
)

// Context is assembled by the broker, never deserialized from a client request.
type Context struct {
	Client   string `json:"identity"`
	Enrolled bool   `json:"enrolled,omitempty"`
	Machine  string `json:"machine,omitempty"`
	Workload string `json:"workload,omitempty"`
	Project  string `json:"project,omitempty"`
	Session  string `json:"session,omitempty"`
	Isolated bool   `json:"isolated,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
}

func (c Context) Recipient() string {
	if c.Session != "" {
		return "session:" + c.Session
	}
	return c.Client
}

// Administrative subjects are conjunctions, not lists of alternatives.
func ValidSubject(subject string) bool {
	if subject == "global" {
		return true
	}
	seen := map[string]bool{}
	for term := range strings.SplitSeq(subject, ",") {
		kind, name, _ := strings.Cut(term, ":")
		switch kind {
		case "machine", "project", "workload", "identity":
		default:
			return false
		}
		if !credential.ValidName(name) || seen[kind] {
			return false
		}
		seen[kind] = true
	}
	return len(seen) > 0
}

func (c Context) Matches(subject string) bool {
	if c.Isolated {
		return false
	}
	if subject == "global" {
		return true
	}
	if !ValidSubject(subject) {
		return false
	}
	for term := range strings.SplitSeq(subject, ",") {
		kind, name, _ := strings.Cut(term, ":")
		switch kind {
		case "machine":
			if c.Machine != name {
				return false
			}
		case "project":
			if c.Project != name {
				return false
			}
		case "workload":
			if c.Workload != name {
				return false
			}
		case "identity":
			if c.Client != name {
				return false
			}
		}
	}
	return true
}
