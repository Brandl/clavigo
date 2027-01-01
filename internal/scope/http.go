// Package scope defines the HTTP permissions shown to an operator and checked at dispatch.
package scope

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxProposal = 16 << 10
const MaxBody = 1 << 20

// ValidOperation checks framing, not application-specific payload contents.
func ValidOperation(method, path string, body []byte) bool {
	if !ValidCall(method, path) || len(body) > MaxBody {
		return false
	}
	if method == "GET" || method == "DELETE" {
		return len(body) == 0
	}
	return json.Valid(body)
}

type Proposal struct {
	Duration, Uses, Reason string
	Rules                  []string
}

func (p *Proposal) LimitFlags(f *flag.FlagSet) {
	f.SetOutput(io.Discard)
	f.StringVar(&p.Duration, "duration", "5m", "grant lifetime or permanent")
	f.StringVar(&p.Uses, "uses", "1", "total uses or unlimited")
}

// Requesters and operators use the same permission syntax and limits.
func Options(f *flag.FlagSet, args []string, reason *string) (*Proposal, string, error) {
	var p Proposal
	p.LimitFlags(f)
	f.Func("allow", "METHOD /path", func(rule string) error { p.Rules = append(p.Rules, rule); return nil })
	if err := f.Parse(args); err != nil {
		return nil, "", err
	}
	if f.NArg() != 0 || len(p.Rules) == 0 {
		return nil, "", errors.New("specify each permission with --allow 'METHOD /path'")
	}
	lines := append([]string{p.Duration, p.Uses, *reason}, p.Rules...)
	for _, line := range lines {
		if strings.Contains(line, "\n") {
			return nil, "", errors.New("expected one line per argument")
		}
	}
	text := strings.Join(lines, "\n")
	parsed, err := Parse(text)
	return parsed, text, err
}

// A line protocol keeps the scope displayed at review identical to the one stored.
func Parse(text string) (*Proposal, error) {
	lines := strings.Split(text, "\n")
	if len(text) > MaxProposal || len(lines) < 4 || len(lines) > 35 || !utf8.ValidString(text) || strings.ContainsAny(text, "\r\x00") || len(lines[2]) > 512 {
		return nil, errors.New("expected duration, uses, reason and 1–32 permission lines")
	}
	p := &Proposal{lines[0], lines[1], lines[2], lines[3:]}
	if _, _, err := p.Limits(); err != nil {
		return nil, err
	}
	for _, rule := range p.Rules {
		method, path, _ := strings.Cut(rule, " ")
		if !valid(method, path, true) {
			return nil, errors.New("invalid permission: expected METHOD /path with optional * segments or final **")
		}
	}
	return p, nil
}

// Zero means no limit, and must be requested explicitly.
func (p Proposal) Limits() (time.Duration, int, error) {
	var d time.Duration
	var n int
	var err error
	if p.Duration != "permanent" {
		d, err = time.ParseDuration(p.Duration)
		if err != nil || len(p.Duration) > 16 || d < time.Second || d > 10*365*24*time.Hour {
			return 0, 0, errors.New("expected duration from 1s to 87600h or permanent")
		}
	}
	if p.Uses != "unlimited" {
		n, err = strconv.Atoi(p.Uses)
		if err != nil || n < 1 || n > 1000000000 || strconv.Itoa(n) != p.Uses {
			return 0, 0, errors.New("expected a positive request count up to 1000000000 or unlimited")
		}
	}
	return d, n, nil
}

func (p Proposal) Narrow(duration, uses string, selected []string) (Proposal, error) {
	q := Proposal{duration, uses, p.Reason, nil}
	d, n, err := q.Limits()
	if err != nil {
		return q, err
	}
	maxD, maxN, _ := p.Limits()
	if maxD != 0 && (d == 0 || d > maxD) || maxN != 0 && (n == 0 || n > maxN) {
		return q, errors.New("limits can only be reduced")
	}
	for _, index := range selected {
		i, err := strconv.Atoi(index)
		if err != nil || i < 0 || i >= len(p.Rules) || len(q.Rules) >= len(p.Rules) {
			return q, errors.New("invalid permission selection")
		}
		q.Rules = append(q.Rules, p.Rules[i])
	}
	if len(q.Rules) == 0 {
		return q, errors.New("select a permission or deny the request")
	}
	return q, nil
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_~-][A-Za-z0-9_.~-]*$`)

func valid(method, path string, pattern bool) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return false
	}
	if path == "/" {
		return true
	}
	if len(path) > 384 || !strings.HasPrefix(path, "/") {
		return false
	}
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		if pattern && (part == "*" || part == "**" && i == len(parts)-1) {
			continue
		}
		if !segment.MatchString(part) || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

func ValidCall(method, path string) bool { return valid(method, path, false) }

// A subtree matches descendants only. /** includes every non-root path.
func Allows(rules, method, path string) bool {
	if !ValidCall(method, path) {
		return false
	}
	parts := strings.Split(path[1:], "/")
next:
	for rule := range strings.SplitSeq(rules, "\n") {
		m, pattern, _ := strings.Cut(rule, " ")
		if m != method || !valid(m, pattern, true) {
			continue
		}
		if path == "/" || pattern == "/" {
			if path == pattern {
				return true
			}
			continue
		}
		want := strings.Split(pattern[1:], "/")
		for i, s := range want {
			if i >= len(parts) {
				continue next
			}
			if s == "**" {
				return true
			}
			if s != "*" && s != parts[i] {
				continue next
			}
		}
		if len(want) == len(parts) {
			return true
		}
	}
	return false
}
