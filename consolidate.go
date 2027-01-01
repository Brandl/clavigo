package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Brandl/clavigo/internal/vault"
)

// A duplicate is only a candidate, never authority to combine applications.
// This helper chooses inputs; the ordinary import path validates and publishes.
type sourceSelection struct {
	args     []string
	expected []byte
	tty      *os.File
	input    *bufio.Scanner
}

func (s *sourceSelection) ask(prompt string) (string, error) {
	if _, err := io.WriteString(s.tty, prompt); err != nil {
		return "", err
	}
	if !s.input.Scan() {
		return "", errors.New("selection cancelled")
	}
	return strings.TrimSpace(s.input.Text()), nil
}
func (s *sourceSelection) choose(path string, r inventory) error {
	groups := map[int][]int{}
	var order []int
	for i, f := range r.Findings {
		if f.Group == 0 {
			continue
		}
		if len(groups[f.Group]) == 0 {
			order = append(order, f.Group)
		}
		groups[f.Group] = append(groups[f.Group], i)
	}
	if len(order) == 0 {
		return errors.New("no duplicate dotenv assignments in this scan")
	}
	for n, id := range order {
		fmt.Fprintf(s.tty, "%d. Matching values:\n", n+1)
		for _, i := range groups[id] {
			f := r.Findings[i]
			fmt.Fprintf(s.tty, "   %q  %s\n", f.File, f.Name)
		}
	}
	line, err := s.ask("Choose a group number or deny: ")
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(line)
	if err != nil || n < 1 || n > len(order) {
		return errors.New("no duplicate group selected")
	}
	s.args = []string{path}
	fmt.Fprintln(s.tty, "Each selected file imports all its variables. Enter a prefix for the other values, or leave blank to skip that file.")
	for _, i := range groups[order[n-1]] {
		f := r.Findings[i]
		prefix, err := s.ask(fmt.Sprintf("%q (%s) prefix: ", f.File, f.Name))
		if err != nil {
			return err
		}
		if prefix == "" {
			continue
		}
		if !vault.ValidPath(prefix) {
			return errors.New("invalid prefix")
		}
		s.args = append(s.args, prefix, f.File, f.Name)
		s.expected = r.values[i]
	}
	if len(s.args) < 7 {
		return errors.New("select at least two applications")
	}
	return nil
}
func (s *sourceSelection) confirm() error {
	answer, err := s.ask("Type apply to import the displayed mappings or deny: ")
	if err != nil || answer != "apply" {
		return errors.New("import cancelled; nothing changed")
	}
	return nil
}
