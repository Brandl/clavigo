package broker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"golang.org/x/term"
)

// Review reads both the password and decision from the controlling terminal,
// never from a requesting program's pipeline. Each invocation authenticates anew.
func Review(path, id string) error {
	if path == "" || !credential.ValidName(id) {
		return errors.New("use clavigo review ID on the operator host with a local operator file")
	}
	user, err := readOperator(path)
	if err != nil {
		return err
	}
	clear(user.ServerKey)
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("operator review requires a controlling terminal")
	}
	defer tty.Close()
	fmt.Fprint(tty, "Operator password: ")
	password, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return err
	}
	key := operatorKey(password, user.Salt)
	clear(password)
	defer clear(key)
	cfg, err := reviewTLS(user.Operator, key, user.Server, false)
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: cfg, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path+".sock")
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const origin = "https://" + reviewHost
	resp, err := client.Get(origin + "/review/" + id)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("review unavailable or expired: %s", resp.Status)
	}
	var view reviewDetails
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil || json.Unmarshal(data, &view) != nil || view.ID != id || view.Proof == "" {
		return errors.New("invalid review response")
	}
	fields, err := terminalDecision(tty, view)
	if err != nil {
		return err
	}
	result, err := client.PostForm(origin+"/decide/"+id, fields)
	if err != nil {
		return errors.New("decision not confirmed; check access before retrying")
	}
	defer result.Body.Close()
	if result.StatusCode == http.StatusForbidden {
		return fmt.Errorf("review invalid or expired; if still pending, run clavigo review %s again", id)
	}
	if result.StatusCode != 200 {
		return fmt.Errorf("decision rejected: %s", result.Status)
	}
	fmt.Fprintln(tty, "Decision recorded:", fields.Get("decision"))
	return nil
}

func terminalDecision(tty io.ReadWriter, v reviewDetails) (url.Values, error) {
	// Quote untrusted text, including control characters and bidirectional marks.
	fmt.Fprintf(tty, "\nRequest %s · %s\nClient: %s\nCredential: %q · %s · version %d\nDecide before: %s\nRequest expires: %s\n", v.ID, v.Name, v.Client, v.Path, v.Field, v.Version, v.DecideBy, v.Expires)
	if v.Actor.Machine != "" {
		fmt.Fprintln(tty, "Machine:", v.Actor.Machine)
	}
	if v.Actor.Workload != "" {
		fmt.Fprintln(tty, "Workload:", v.Actor.Workload)
	}
	if v.Actor.Project != "" {
		fmt.Fprintln(tty, "Project:", v.Actor.Project)
	}
	if v.Actor.Session != "" {
		label := "Session"
		if v.Actor.Isolated {
			label = "Isolated session"
		}
		fmt.Fprintln(tty, label+":", v.Actor.Session, "only, expires", time.Unix(0, v.Actor.Expires).UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(tty, "Reason (unverified): %q\n", v.Reason)
	input := bufio.NewScanner(tty)
	ask := func(prompt, def string) string {
		fmt.Fprint(tty, prompt)
		if !input.Scan() {
			return ""
		}
		s := strings.TrimSpace(input.Text())
		if s == "" {
			return def
		}
		return s
	}
	fields := url.Values{"proof": {v.Proof}}
	action := "approve"
	if p := v.Proposal; p != nil {
		action = "grant"
		fmt.Fprintf(tty, "Grant API access at %q\n", v.Endpoint)
		if v.Actor.Session == "" {
			fmt.Fprintln(tty, "This client and its non-isolated sessions.")
		}
		fmt.Fprintln(tty, "Writes permit any valid JSON body. Requests can incur costs.")
		for i, rule := range p.Rules {
			fmt.Fprintf(tty, "  %d. %s\n", i+1, rule)
		}
		fmt.Fprintf(tty, "Requested duration: %s  Total calls: %s\n", p.Duration, p.Uses)
		selected := ask("Rule numbers, comma separated [all], or deny: ", "all")
		if selected == "deny" {
			fields.Set("decision", "deny")
			return fields, nil
		}
		var indices []string
		if selected == "all" {
			for i := range p.Rules {
				indices = append(indices, strconv.Itoa(i))
			}
		} else {
			seen := map[int]bool{}
			for _, s := range strings.Split(selected, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(s))
				if err != nil || n < 1 || n > len(p.Rules) || seen[n] {
					return nil, errors.New("invalid rule selection; no decision sent")
				}
				seen[n] = true
				indices = append(indices, strconv.Itoa(n-1))
			}
		}
		duration := ask("Duration ["+p.Duration+"]: ", p.Duration)
		uses := ask("Total calls ["+p.Uses+"]: ", p.Uses)
		approved, err := p.Narrow(duration, uses, indices)
		if err != nil {
			return nil, err
		}
		fields["rule"] = indices
		fields.Set("duration", duration)
		fields.Set("uses", uses)
		follow := ask("Follow future credentials, including rollbacks? [y/N]: ", "n")
		if follow == "y" {
			fields.Set("follow", "yes")
		} else if follow != "n" {
			return nil, errors.New("expected y or n; no decision sent")
		}
		fmt.Fprintf(tty, "Grant %s for %s. Total calls: %s. Follow rotation: %s\n", strings.Join(approved.Rules, ", "), duration, uses, follow)
	} else if v.Endpoint != "" {
		fmt.Fprintf(tty, "Allow one GET %q for this recipient only.\n", v.Endpoint)
	} else {
		action = "disclose"
		fmt.Fprintln(tty, "Release the plaintext credential? The recipient can retain and reuse it after expiry.")
	}
	choice := ask("Type "+action+" or deny: ", "")
	if choice != action && choice != "deny" {
		return nil, errors.New("no decision sent")
	}
	fields.Set("decision", choice)
	return fields, nil
}
