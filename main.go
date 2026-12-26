package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

//go:embed docs/AGENT-GUIDE.md
var agentGuide string

const usage = `usage: clavigo --version
       clavigo help agents
       ` + updateUsage + `
       clavigo init [OPERATOR_FILE]
       clavigo connect HTTPS_ORIGIN TOKEN_FILE [MACHINE_PEM [SERVER_CERT]]
       ` + importUsage + `
       ` + consolidateUsage + `
       clavigo secrets scan DIRECTORY [--json]
       clavigo secrets check DIRECTORY [--json]
       clavigo run [--profile NAME] -- COMMAND [ARG...]   (personal plaintext delivery)
       clavigo unlock [NAME ...]       (select resources, 30 minutes)
       clavigo status [--json]
       clavigo lock
       clavigo review [ID]             (list pending requests or review one)
       clavigo server [NAME ...]   (omit names only for a direct project vault)
       clavigo shell [--project NAME | --isolated] [--duration 1h]
       clavigo session run [--project NAME | --isolated] [--duration 1h] -- COMMAND [ARG...]
       ` + client.CurlUsage + `
       clavigo access list [--json]
       clavigo access request NAME [--json] --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]
       clavigo run --secret NAME:VARIABLE [--report-command] -- COMMAND [ARG...]
       clavigo materialize NAME PATH
` + vault.Usage + `
API clients: set either CLAVIGO_SOCKET or CLAVIGO_BROKER=https://broker.example.com
and a client token file (CLAVIGO_CLIENT_TOKEN_FILE)`

var errUnknownCommand = errors.New("unknown command; see clavigo --help")

func commandHelp(command string) error {
	if command == "secrets import" {
		fmt.Println(importHelp)
		return nil
	}
	var lines []string
	prefix := "clavigo " + command
	for line := range strings.SplitSeq(usage, "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "usage: ")
		if line == prefix || strings.HasPrefix(line, prefix+" ") {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return errUnknownCommand
	}
	fmt.Println(strings.Join(lines, "\n"))
	switch command {
	case "update":
		fmt.Println("\nCheck or install a signed release. --database applies only the installed binary's local vault migrations. Stop the broker first. --check makes no changes.")
	case "connect":
		fmt.Println("\nUse an HTTPS broker and absolute paths to owner-only files. MACHINE_PEM contains the enrolled certificate and private key. For direct vault access, pin the broker's public leaf with SERVER_CERT. Saves references only. Never replaces an existing setup.")
	case "secrets":
		fmt.Println("\nList, inspect and history show metadata only. Use --json for automation.")
	case "run":
		fmt.Println("\nPersonal runs read clavigo.toml and require your master password and disclosure confirmation. Direct vault runs require an operator-approved mapping.\n--profile selects only that table and a minimal shell environment, not the default mappings.\n--secret requests one credential from a broker instead.\n--report-command permits sending arguments to that broker for redaction and audit. Unrelated secrets may be visible.")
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

func run(argv []string) error {
	if len(argv) == 0 {
		return errors.New(usage)
	}
	cmd, args := argv[0], argv[1:]
	n := len(args)
	var first string
	if n > 0 {
		first = args[0]
	}
	// Handle help before setup, without intercepting a child program's flags.
	switch {
	case n == 0 && cmd == "--version":
		version := "(devel)"
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
			version = info.Main.Version
		}
		fmt.Println("clavigo", version)
		return nil
	case n == 0 && (cmd == "help" || cmd == "--help"):
		fmt.Println(usage)
		return nil
	case n == 1 && cmd == "help" && first == "agents":
		_, err := fmt.Print(agentGuide)
		return err
	case n == 1 && first == "--help":
		return commandHelp(cmd)
	case cmd == "secrets" && n == 2 && args[1] == "--help":
		return commandHelp("secrets " + first)
	}

	if cmd == "import" {
		return errUnknownCommand
	}
	if cmd == "secrets" {
		switch first {
		case "scan", "check":
			return inventoryCommand(first, args[1:])
		case "import", "consolidate":
			return importProjects(first, args[1:])
		case "inspect":
			if n >= 3 && args[2] == "--within" {
				return inspectWithin(args[1:])
			}
		}
	}
	if cmd == "connect" {
		if n < 2 || n > 4 {
			return errors.New("usage: clavigo connect HTTPS_ORIGIN TOKEN_FILE [MACHINE_PEM [SERVER_CERT]]")
		}
		return connect(args)
	}
	if explicitSetting() == "" {
		if err := loadConnection(); err != nil {
			return err
		}
	}
	if cmd == "update" {
		return update(args)
	}
	remote, configured := os.LookupEnv("CLAVIGO_BROKER")
	if file, ok := os.LookupEnv("CLAVIGO_MACHINE_FILE"); ok && (!configured || !filepath.IsAbs(file) || filepath.Clean(file) != file) {
		return errors.New("CLAVIGO_MACHINE_FILE requires an absolute PEM file path and CLAVIGO_BROKER")
	}
	pin, direct := os.LookupEnv("CLAVIGO_SERVER_CERT")
	if direct && (!configured || !filepath.IsAbs(pin) || os.Getenv("CLAVIGO_MACHINE_FILE") == "") {
		return errors.New("direct mode requires an absolute server certificate, machine PEM and broker")
	}
	if configured {
		if _, ok := os.LookupEnv("CLAVIGO_SOCKET"); ok {
			return errors.New("choose either CLAVIGO_BROKER or CLAVIGO_SOCKET")
		}
		if !credential.ValidOrigin(remote) {
			return errors.New("CLAVIGO_BROKER must be an HTTPS origin without a path, user info, query or fragment")
		}
		switch {
		case direct && (cmd == "secrets" || cmd == "vault" && first == "audit"):
			if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
				return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
			}
			q, err := vault.Management(argv)
			if err != nil {
				return err
			}
			return (client.Endpoint{Broker: remote}).Vault(q, os.Stdout)
		case direct && cmd == "run" && first != "--secret":
		case cmd == "status" || cmd == "access" || cmd == "curl" || cmd == "session" || cmd == "shell":
		default:
			return errors.New("this connection supports API clients only; project access requires direct enrollment and review stays on the broker host")
		}
	}
	_, passwordFD := os.LookupEnv("CLAVIGO_PASSWORD_FD")
	switch {
	case cmd == "init" && n == 0:
		return standalone(cmd)
	case cmd == "init" && n == 1:
		return broker.InitOperator(first)
	case cmd == "init" || cmd == "run" && n < 2:
		return errors.New(usage)
	case cmd == "run" && first != "--secret":
		if passwordFD {
			return errors.New("project commands require a trusted terminal, not CLAVIGO_PASSWORD_FD")
		}
		if direct {
			return runProject(args, remote)
		}
		if err := standalone("project"); err != nil {
			return err
		}
		return runProject(args, "")
	case cmd == "resources" && n == 4 && first == "api" && args[3] == "--unlock":
		if args[2] == "" {
			return errors.New(usage)
		}
		if err := standalone("unlock"); err != nil {
			return err
		}
		return unlockLocal(filepath.Dir(os.Getenv("CLAVIGO_SOCKET")), args[1:2], args[2])
	case isAdmin(cmd):
		if n == 0 {
			return fmt.Errorf("missing subcommand; see clavigo %s --help", cmd)
		}
		if err := standalone(cmd); err != nil {
			return err
		}
		return vault.Manage(argv)
	}

	// Bind arguments before checking for a live broker. A typo must not
	// prompt the caller to unlock anything.
	var invoke func(client.Endpoint) error
	switch cmd {
	case "access":
		switch {
		case first == "request" && n >= 2:
			if !credential.ValidName(args[1]) {
				return errors.New("expected a registered resource name, not a URL; clavigo curl reports the name on an eligible denied call")
			}
			invoke = func(e client.Endpoint) error { return e.Access(args[1], args[2:]) }
		case first == "list" && (n == 1 || n == 2 && args[1] == "--json"):
			invoke = func(e client.Endpoint) error { return e.List(n == 2) }
		}
	case "session":
		if first == "run" && n >= 3 {
			invoke = func(e client.Endpoint) error { return e.Session(args[1:], false) }
		}
	case "shell":
		invoke = func(e client.Endpoint) error { return e.Session(args, true) }
	case "run":
		sep := 2
		report := n > 2 && args[2] == "--report-command"
		if report {
			sep++
		}
		if n > sep+1 && args[sep] == "--" {
			invoke = func(e client.Endpoint) error { return client.Run(e.Socket, args[1], args[sep+1:], report) }
		}
	case "materialize":
		if n == 2 && credential.ValidName(first) {
			invoke = func(e client.Endpoint) error { return client.Materialize(e.Socket, first, args[1]) }
		}
	case "review":
		if n == 0 || n == 1 && first != "" {
			invoke = func(client.Endpoint) error { return broker.Review(os.Getenv("CLAVIGO_OPERATOR_FILE"), first) }
		}
	case "curl":
		if n > 0 {
			invoke = func(e client.Endpoint) error { return e.Curl(args) }
		}
	case "server", "_serve", "lock", "unlock", "status":
		// Lifecycle commands do not require a live broker.
	default:
		return errUnknownCommand
	}
	if passwordFD && cmd != "server" && cmd != "unlock" && cmd != "_serve" {
		return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
	}
	local := explicitSetting() == ""
	if err := standalone(cmd); err != nil {
		return err
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	endpoint := client.Endpoint{Socket: socket, Broker: remote}
	if cmd == "server" && os.Getenv("CLAVIGO_TLS_LISTEN") != "" {
		return broker.Serve(context.Background(), socket, args, nil)
	}
	if socket == "" && !configured && cmd != "review" {
		return errors.New("set CLAVIGO_SOCKET inside a private directory or configure CLAVIGO_BROKER for HTTPS API access")
	}
	dir := filepath.Dir(socket)
	switch {
	case cmd == "server" && n > 0:
		return broker.Serve(context.Background(), socket, args, nil)
	case cmd == "_serve" && n > 0:
		return serveLocal(socket, args)
	case cmd == "unlock":
		return unlockLocal(dir, args, "")
	case cmd == "lock" && n == 0:
		return lockLocal(dir)
	case cmd == "status" && (n == 0 || n == 1 && first == "--json"):
		if local {
			return localStatus(dir, n == 1)
		}
		return endpoint.Status(n == 1)
	}
	if invoke == nil {
		return fmt.Errorf("invalid arguments; see clavigo %s --help", cmd)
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
	return invoke(endpoint)
}
