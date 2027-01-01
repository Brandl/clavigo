package client

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
)

func deadline(ns int64) string {
	if ns == 0 {
		return "never"
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05 UTC")
}

func contextLine(c scope.Context) string {
	line := "Identity: " + c.Client
	if c.Machine != "" {
		line += "  Machine: " + c.Machine
	}
	if c.Workload != "" {
		line += "  Workload: " + c.Workload
	}
	if c.Session != "" {
		project := c.Project
		if project == "" {
			project = "none"
		}
		if c.Isolated {
			project = "none (isolated)"
		}
		line += "  Project: " + project + "  Session expires: " + deadline(c.Expires)
	} else {
		line += "  No active session"
	}
	return line
}

// Check uses the broker's filtered snapshot in spend order. The real call
// always rechecks authorization. A preview is not a reservation.
func (e Endpoint) Check(name, method, path string, asJSON bool) error {
	data, err := e.permissions()
	if err != nil {
		return err
	}
	var a scope.Access
	if err = json.Unmarshal(data, &a); err != nil {
		return err
	}
	result := struct {
		Allowed  bool              `json:"allowed"`
		Context  scope.Context     `json:"context"`
		Resource string            `json:"resource"`
		Method   string            `json:"method"`
		Path     string            `json:"path"`
		Grant    *scope.Permission `json:"grant,omitempty"`
		Reason   string            `json:"reason,omitempty"`
	}{Context: a.Context, Resource: name, Method: method, Path: path, Reason: "no active grant for this resource"}
	for _, g := range a.Grants {
		if g.Resource != name {
			continue
		}
		if !scope.Allows(g.Rules, method, path) {
			result.Reason = "no active rule covers this method and path"
			continue
		}
		result.Allowed = true
		result.Grant = &g
		result.Reason = ""
		break
	}
	if asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			return err
		}
	} else if result.Allowed {
		fmt.Println(contextLine(a.Context))
		fmt.Printf("Allowed: %s %s on %s\n", method, path, name)
		printGrant(os.Stdout, *result.Grant, name)
	}
	if !result.Allowed {
		return fmt.Errorf("denied: %s", result.Reason)
	}
	return nil
}

func printGrant(out io.Writer, g scope.Permission, label string) {
	budget := "unlimited"
	if g.Remaining >= 0 {
		budget = fmt.Sprint(g.Remaining)
	}
	fmt.Fprintf(out, "\n%s  Remaining: %s  Expires: %s\n", label, budget, deadline(g.Expires))
	if g.Follow {
		fmt.Fprintln(out, "  Follows credential rotation")
	}
	for rule := range strings.SplitSeq(g.Rules, "\n") {
		fmt.Fprintln(out, " ", rule)
	}
}

func showAccess(body io.Reader, asJSON, receipt bool) error {
	if asJSON {
		return printResponse(body)
	}
	var a scope.Access
	if err := json.NewDecoder(body).Decode(&a); err != nil {
		return err
	}
	var out strings.Builder
	fmt.Fprintln(&out, contextLine(a.Context))
	if len(a.Grants) == 0 {
		fmt.Fprintln(&out, "No matching grants.")
	}
	for _, g := range a.Grants {
		label := g.Resource
		if receipt {
			label = "Access granted to " + label
		}
		printGrant(&out, g, label)
	}
	for _, rule := range a.Removed {
		fmt.Fprintln(&out, "Not granted by this approval:", rule)
	}
	_, err := io.WriteString(os.Stdout, out.String())
	return err
}
