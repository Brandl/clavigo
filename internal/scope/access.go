package scope

// Access is a snapshot, not an authorization decision. A receipt contains
// just the new grant, never other grants that might also match its rules.
type Access struct {
	Context Context      `json:"context"`
	Grants  []Permission `json:"grants"`
	Removed []string     `json:"removed,omitempty"`
}

type Permission struct {
	Resource  string `json:"resource"`
	ID        string `json:"id"`
	Subject   string `json:"subject"`
	Rules     string `json:"scope"`
	Remaining int    `json:"remaining"`
	Expires   int64  `json:"expires"`
	Follow    bool   `json:"follow_rotation"`
}
