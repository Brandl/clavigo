package broker

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"golang.org/x/term"
)

// Review reads both the password and decision from the controlling terminal,
// never from a requesting program's pipeline. Each invocation authenticates anew.
func Review(endpoint client.Endpoint, path, id string) error {
	if (path == "") == (endpoint.Broker == "") || id != "" && !credential.ValidName(id) {
		return errors.New("use clavigo access review [ID] with either a local operator file or a paired operator machine")
	}
	var user grant.Operator
	var remote *client.ReviewTransport
	var err error
	if endpoint.Broker != "" {
		remote, user.Salt, err = endpoint.Operator()
	} else {
		user, err = grant.ReadOperator(path)
		clear(user.ServerKey)
		clear(user.Executor)
	}
	if err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("operator review requires a controlling terminal")
	}
	defer tty.Close()
	if remote != nil {
		fmt.Fprintf(tty, "Operator at %s\n", endpoint.Broker)
	}
	fmt.Fprint(tty, "Operator password: ")
	password, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return err
	}
	key := operatorKey(password, user.Salt)
	defer clear(key)
	if remote != nil {
		defer clear(password)
		remote.Key = key
		return reviewTerminal(tty, remote, endpoint.Broker+"/operator", id, password)
	}
	clear(password)
	cfg, err := reviewTLS(user.Operator, key, user.Server, false)
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: cfg, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path+".sock")
	}}
	defer transport.CloseIdleConnections()
	return reviewTerminal(tty, transport, "https://"+reviewHost, id, nil)
}

func reviewTerminal(tty io.ReadWriter, transport http.RoundTripper, origin, id string, password []byte) error {
	httpClient := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var err error
	if id == "" {
		var pending []pendingReview
		if err := getReview(httpClient, origin+"/review", &pending); err != nil {
			return err
		}
		if len(pending) == 0 {
			fmt.Fprintln(tty, "No pending requests.")
			return nil
		}
		id, err = chooseReview(tty, pending)
		if err != nil {
			return err
		}
	}
	var view reviewDetails
	if err := getReview(httpClient, origin+"/review/"+id, &view); err != nil {
		return err
	}
	if view.ID != id || view.Proof == "" {
		return errors.New("invalid review response")
	}
	var authority grant.Authority
	if password != nil {
		if view.ReviewDevice == "" {
			return errors.New("missing paired review device")
		}
		if err := getReview(httpClient, origin+"/authority", &authority); err != nil {
			return err
		}
		pin, err := client.AuthorityPin()
		if err != nil || pin != authority.Identity.Pin() {
			return errors.New("operator authority differs from pairing; decision not submitted")
		}
		if view.Signing != nil && view.Signing.Custody != nil {
			k := view.Signing.Custody
			if k.Authority != pin || k.Server != authority.Identity.Executor || k.Machine != view.Client || k.Resource != view.Name || view.ReviewDevice == view.Client {
				return errors.New("invalid signing participants")
			}
		}
	}
	fields, err := terminalDecision(tty, view)
	if err != nil {
		return err
	}
	if password != nil {
		sig, err := authority.SignReview(password, view.digest(selection(fields)))
		if err != nil {
			return errors.New("cannot authenticate grant authority; decision not submitted")
		}
		fields.Set("signature", hex.EncodeToString(sig))
	}
	return submitDecision(httpClient, tty, origin+"/decide/"+id, fields)
}

func chooseReview(tty io.ReadWriter, pending []pendingReview) (string, error) {
	if len(pending) == 1 {
		return pending[0].ID, nil
	}
	for i, r := range pending {
		summary := r.FirstRule
		if summary == "" {
			summary = "DISCLOSE PLAINTEXT"
		} else if r.Additional > 0 {
			summary += fmt.Sprintf(" (+%d more)", r.Additional)
		}
		fmt.Fprintf(tty, "  %d. %s · %s · %s\n     Expires %s · %s\n", i+1, r.Client, r.Resource, summary, r.Expires.Format(time.RFC3339), r.ID)
	}
	fmt.Fprint(tty, "Review request number (Enter cancels): ")
	s := bufio.NewScanner(tty)
	if s.Scan() {
		n, err := strconv.Atoi(strings.TrimSpace(s.Text()))
		if err == nil && n > 0 && n <= len(pending) {
			return pending[n-1].ID, nil
		}
	}
	return "", errors.New("no request selected; no decision sent")
}

func getReview(client *http.Client, endpoint string, dest any) error {
	resp, err := client.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return errors.New("operator authentication refused; check the password and machine permission")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("review unavailable or expired: %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil || json.Unmarshal(data, dest) != nil {
		return errors.New("invalid review response")
	}
	return nil
}

func submitDecision(client *http.Client, tty io.Writer, endpoint string, fields url.Values) error {
	result, err := client.PostForm(endpoint, fields)
	if err != nil {
		return errors.New("decision not confirmed; check access before retrying")
	}
	defer result.Body.Close()
	if result.StatusCode == http.StatusForbidden {
		return errors.New("review invalid or expired; run clavigo access review to check pending requests")
	}
	if result.StatusCode != 200 {
		return fmt.Errorf("decision rejected: %s", result.Status)
	}
	switch fields.Get("decision") {
	case "deny":
		fmt.Fprintln(tty, "Request denied.")
	case "disclose":
		fmt.Fprintln(tty, "Plaintext disclosure approved.")
	case "sign":
		fmt.Fprintln(tty, "One detached signature approved. Check the audit for use.")
	default:
		fmt.Fprintln(tty, "Access granted. No upstream call was made by this approval.")
	}
	return nil
}

func terminalDecision(tty io.ReadWriter, v reviewDetails) (url.Values, error) {
	// Quote untrusted text, including control characters and bidirectional marks.
	fmt.Fprintf(tty, "\nRequest %s · %s\nClient: %s\n", v.ID, v.Name, v.Client)
	if v.ReviewDevice != "" {
		fmt.Fprintf(tty, "Operator: owner on %s\n", v.ReviewDevice)
		if v.ReviewDevice == v.Actor.Machine {
			fmt.Fprintln(tty, "Same machine as requester; this is self-confirmation.")
		}
	}
	if s := v.Signing; s != nil {
		if s.Purpose != "" {
			fmt.Fprintln(tty, s.Purpose)
		}
		fmt.Fprintf(tty, "Detached Ed25519 signature · %q · version %d\nPublic key (PEM body): %s\nMessage: %d bytes · SHA-256 %s\n", v.Path, v.Version, s.PublicKey, s.Bytes, s.SHA256)
	} else {
		fmt.Fprintf(tty, "Credential: %q · %s · version %d\n", v.Path, v.Field, v.Version)
	}
	fmt.Fprintf(tty, "Decide before: %s\nRequest expires: %s\n", v.DecideBy, v.Expires)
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
	if v.Reason != "" {
		fmt.Fprintf(tty, "Reason (unverified): %q\n", v.Reason)
	}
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
	if s := v.Signing; s != nil {
		fmt.Fprintln(tty, "The signature is reusable. No release or file format policy is enforced.")
		path := ask("Absolute path to an independently reviewed copy or deny: ", "")
		if path == "deny" {
			fields.Set("decision", "deny")
			return fields, nil
		}
		if !filepath.IsAbs(path) {
			return nil, errors.New("expected an absolute path; no decision sent")
		}
		data, err := credential.ReadFile(path)
		defer clear(data)
		if err != nil || len(data) != s.Bytes || fmt.Sprintf("%x", sha256.Sum256(data)) != s.SHA256 {
			return nil, errors.New("cannot confirm identical bytes; no decision sent")
		}
		fmt.Fprintln(tty, "File matches. Authorize one signature for this recipient only.")
		action = "sign"
	} else if p := v.Proposal; p != nil {
		action = "grant"
		fmt.Fprintf(tty, "Broker API access at %q (no credential disclosure)\n", v.Endpoint)
		if v.Actor.Session == "" {
			fmt.Fprintln(tty, "Applies to this client and its non-isolated sessions.")
		}
		if duration, uses, err := p.Limits(); err == nil && duration > 0 && duration <= 5*time.Minute && uses == 1 && len(p.Rules) == 1 && strings.HasPrefix(p.Rules[0], "GET ") && !strings.Contains(p.Rules[0], "*") {
			fmt.Fprintf(tty, "One %s within %s, pinned to version %d. May incur costs.\n", p.Rules[0], p.Duration, v.Version)
			switch ask("Type grant, edit or deny: ", "") {
			case "grant":
				fields.Set("decision", "grant")
				fields.Set("duration", p.Duration)
				fields.Set("uses", "1")
				fields.Set("rule", "0")
				return fields, nil
			case "deny":
				fields.Set("decision", "deny")
				return fields, nil
			case "edit":
			default:
				return nil, errors.New("no decision sent")
			}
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
		fmt.Fprintf(tty, "Broker one GET %q for this recipient only.\n", v.Endpoint)
	} else {
		until, err := time.Parse(time.RFC3339, v.DecideBy)
		if err != nil {
			return nil, err
		}
		allow, err := credential.ConfirmDisclosure(tty, until)
		if err != nil {
			return nil, err
		}
		if allow {
			fields.Set("decision", "disclose")
		} else {
			fields.Set("decision", "deny")
		}
		return fields, nil
	}
	choice := ask("Type "+action+" or deny: ", "")
	if choice != action && choice != "deny" {
		return nil, errors.New("no decision sent")
	}
	fields.Set("decision", choice)
	return fields, nil
}
