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
		budget := "unlimited"
		if g.Remaining >= 0 {
			budget = fmt.Sprint(g.Remaining)
		}
		fmt.Fprintf(&out, "\n%s  Remaining: %s  Expires: %s\n", label, budget, deadline(g.Expires))
		if g.Follow {
			fmt.Fprintln(&out, "  Follows credential rotation")
		}
		for rule := range strings.SplitSeq(g.Rules, "\n") {
			fmt.Fprintln(&out, " ", rule)
		}
	}
	for _, rule := range a.Removed {
		fmt.Fprintln(&out, "Not granted by this approval:", rule)
	}
	_, err := io.WriteString(os.Stdout, out.String())
	return err
}
