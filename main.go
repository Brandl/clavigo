package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

//go:embed docs/AGENT-GUIDE.md
var agentGuide string

const usage = `usage: clavigo help agents
       clavigo init [OPERATOR_FILE]
       ` + importUsage + `
       clavigo run [--profile NAME] -- COMMAND [ARG...]   (personal plaintext delivery)
       clavigo unlock [NAME ...]       (select resources, 30 minutes)
       clavigo status [--json]
       clavigo lock
       clavigo review [ID]             (list pending requests or review one)
       clavigo server NAME [NAME ...]   (explicit deployment)
       clavigo shell [--project NAME | --isolated] [--duration 1h]
       clavigo session run [--project NAME | --isolated] [--duration 1h] -- COMMAND [ARG...]
       ` + client.CurlUsage + `
       clavigo access list [--json]
       clavigo access request NAME [--json] --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]
       clavigo run --secret NAME:VARIABLE -- COMMAND [ARG...]
       clavigo materialize NAME PATH
` + vault.Usage

// Use the same command lines for global and focused help. Never inspect a
// child program's arguments for --help.
func commandHelp(command string) error {
	if command == "import" {
		fmt.Println(importHelp)
		return nil
	}
	var lines []string
	for line := range strings.SplitSeq(usage, "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "usage: ")
		prefix := "clavigo " + command
		if line == prefix || strings.HasPrefix(line, prefix+" ") {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return errors.New("unknown command; see clavigo --help")
	}
	fmt.Println(strings.Join(lines, "\n"))
	switch command {
	case "secrets":
		fmt.Println("\nList, inspect and history show metadata only. Use --json for automation.")
	case "run":
		fmt.Println("\nPersonal runs read clavigo.toml and require your master password and disclosure confirmation.\n--secret requests one credential from a broker instead.")
	case "status":
		fmt.Println("\nShows broker availability, not permission to read a secret or call an API.")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if len(os.Args) > 1 && os.Args[1] == "_serve" {
			fmt.Fprintln(os.Stdout, "Error:", err)
			os.Exit(1)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() >= 0 {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, client.AgentHint)
		os.Exit(1)
	}
}

// Reject unknown commands and malformed routes before selecting a vault or
// suggesting an unlock. Command-specific flags stay with their parsers.
func checkCommand(args []string) error {
	switch args[0] {
	case "import":
		if len(args) != 3 || strings.HasPrefix(args[1], "-") || strings.HasPrefix(args[2], "-") || args[1] == "" || args[2] == "" {
			return errors.New(importHelp)
		}
	case "access":
		if len(args) >= 3 && args[1] == "request" {
			if !credential.ValidName(args[2]) {
				return errors.New("expected a registered resource name, not a URL; clavigo curl reports the name on an eligible denied call")
			}
			return nil
		}
		if len(args) < 2 || args[1] != "list" || len(args) > 3 || len(args) == 3 && args[2] != "--json" {
			return errors.New("use clavigo access list or clavigo access request NAME; see clavigo access --help")
		}
	case "session":
		if len(args) < 4 || args[1] != "run" {
			return errors.New("use clavigo session run -- COMMAND")
		}
	case "run":
		if len(args) < 3 || args[1] == "--secret" && (len(args) < 5 || args[3] != "--") {
			return errors.New("expected a program to run; see clavigo run --help")
		}
	case "materialize":
		if len(args) != 3 || !credential.ValidName(args[1]) {
			return errors.New("use clavigo materialize NAME PATH")
		}
	case "review":
		if len(args) > 2 || len(args) == 2 && args[1] == "" {
			return errors.New("use clavigo review [ID]")
		}
	case "shell", "status", "lock", "unlock":
	case "curl", "server", "_serve":
		if len(args) < 2 {
			return errors.New(usage)
		}
	default:
		if !isAdmin(args[0]) {
			return errors.New("unknown command; see clavigo --help")
		}
		if len(args) < 2 {
			return fmt.Errorf("missing subcommand; see clavigo %s --help", args[0])
		}
	}
	return nil
}

func run(args []string) error {
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		fmt.Println(usage)
		return nil
	}
	if len(args) == 2 && args[1] == "--help" {
		return commandHelp(args[0])
	}
	if len(args) == 3 && args[0] == "secrets" && args[2] == "--help" {
		return commandHelp("secrets " + args[1])
	}
	if len(args) == 2 && args[0] == "help" && args[1] == "agents" {
		_, err := fmt.Print(agentGuide)
		return err
	}
	if len(args) == 1 && args[0] == "init" {
		return standalone(args[0])
	}
	if len(args) >= 2 && args[0] == "init" {
		if len(args) != 2 {
			return errors.New(usage)
		}
		return broker.InitOperator(args[1])
	}
	if len(args) == 5 && args[0] == "resources" && args[1] == "api" && args[4] == "--unlock" {
		if err := standalone("unlock"); err != nil {
			return err
		}
		if args[3] == "" {
			return errors.New(usage)
		}
		return unlockLocal(filepath.Dir(os.Getenv("CLAVIGO_SOCKET")), args[2:3], args[3])
	}
	if len(args) == 0 {
		return errors.New(usage)
	}
	if err := checkCommand(args); err != nil {
		return err
	}
	if args[0] == "import" || args[0] == "run" && args[1] != "--secret" {
		if _, supplied := os.LookupEnv("CLAVIGO_PASSWORD_FD"); supplied {
			return errors.New("project commands require a trusted terminal, not CLAVIGO_PASSWORD_FD")
		}
		if err := standalone("project"); err != nil {
			return err
		}
		if args[0] == "import" {
			return importProject(args[1], args[2])
		}
		return runProject(args[1:])
	}
	local := explicitSetting() == ""
	if err := standalone(args[0]); err != nil {
		return err
	}
	if isAdmin(args[0]) {
		return vault.Manage(args)
	}
	if _, supplied := os.LookupEnv("CLAVIGO_PASSWORD_FD"); supplied && args[0] != "server" && args[0] != "unlock" && args[0] != "_serve" {
		return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	if socket == "" && args[0] != "review" {
		return errors.New("set CLAVIGO_SOCKET inside a private directory")
	}
	dir := filepath.Dir(socket)
	switch args[0] {
	case "unlock":
		return unlockLocal(dir, args[1:], "")
	case "_serve":
		return serveLocal(socket, args[1:])
	case "lock":
		if len(args) != 1 {
			return errors.New(usage)
		}
		return lockLocal(dir)
	case "status":
		if len(args) > 2 || len(args) == 2 && args[1] != "--json" {
			return errors.New(usage)
		}
		if local {
			return localStatus(dir, len(args) == 2)
		}
		return client.Status(socket, len(args) == 2)
	}
	if local {
		active, err := running(dir)
		if err != nil {
			return err
		}
		if !active {
			return errors.New("standalone broker locked; run clavigo unlock NAME [NAME ...]")
		}
	}
	if args[0] == "review" {
		var id string
		if len(args) == 2 {
			id = args[1]
		}
		return broker.Review(os.Getenv("CLAVIGO_OPERATOR_FILE"), id)
	}
	if args[0] == "shell" {
		return client.Session(socket, args[1:], true)
	}
	if args[0] == "server" {
		return broker.Serve(context.Background(), socket, args[1:], nil)
	}
	if args[0] == "curl" {
		return client.Curl(socket, args[1:])
	}
	switch args[0] {
	case "run":
		return client.Run(socket, args[2], args[4:])
	case "materialize":
		return client.Materialize(socket, args[1], args[2])
	case "session":
		return client.Session(socket, args[2:], false)
	case "access":
		if args[1] == "list" {
			return client.List(socket, len(args) == 3)
		}
		return client.Access(socket, args[2], args[3:])
	default:
		return errors.New(usage)
	}
}
