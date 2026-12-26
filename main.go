package main

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

//go:embed docs/AGENT-GUIDE.md
var agentGuide string

const usage = `usage: clavigo help agents
       clavigo init [OPERATOR_FILE]
       clavigo review ID
       clavigo server NAME [NAME ...]
       clavigo shell [--project NAME | --isolated] [--duration 1h]
       clavigo session run [--project NAME | --isolated] [--duration 1h] -- COMMAND [ARG...]
       ` + client.CurlUsage + `
       clavigo access list [--json]
       clavigo access request NAME [--json] --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]
       clavigo run --secret NAME:VARIABLE -- COMMAND [ARG...]
       clavigo materialize NAME PATH
` + vault.Usage

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() >= 0 {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, client.AgentHint)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		fmt.Println(usage)
		return nil
	}
	if len(args) == 2 && args[0] == "curl" && args[1] == "--help" {
		fmt.Println(client.CurlUsage)
		return nil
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
	if len(args) == 0 || len(args) == 1 && args[0] != "shell" {
		return errors.New(usage)
	}
	if err := standalone(args[0]); err != nil {
		return err
	}
	if isAdmin(args[0]) {
		return vault.Manage(args)
	}
	if _, supplied := os.LookupEnv("CLAVIGO_PASSWORD_FD"); supplied && args[0] != "server" {
		return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
	}
	if args[0] == "review" && len(args) == 2 {
		return broker.Review(os.Getenv("CLAVIGO_OPERATOR_FILE"), args[1])
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	if socket == "" {
		return errors.New("set CLAVIGO_SOCKET inside a private directory")
	}
	if args[0] == "shell" {
		return client.Session(socket, args[1:], true)
	}
	if args[0] == "server" {
		return broker.Serve(socket, args[1:])
	}
	if args[0] == "curl" {
		return client.Curl(socket, args[1:])
	}
	if args[0] != "run" && !credential.ValidName(args[1]) {
		return errors.New(usage)
	}
	switch {
	case args[0] == "run" && len(args) >= 5 && args[1] == "--secret" && args[3] == "--":
		return client.Run(socket, args[2], args[4:])
	case args[0] == "materialize" && len(args) == 3:
		return client.Materialize(socket, args[1], args[2])
	case args[0] == "session" && args[1] == "run":
		return client.Session(socket, args[2:], false)
	case args[0] == "access" && args[1] == "list" && (len(args) == 2 || len(args) == 3 && args[2] == "--json"):
		return client.List(socket, len(args) == 3)
	case args[0] == "access" && args[1] == "request" && len(args) >= 3:
		if !credential.ValidName(args[2]) {
			return errors.New("expected a registered resource name, not a URL; clavigo curl reports the name on an eligible denied call")
		}
		return client.Access(socket, args[2], args[3:])
	default:
		return errors.New(usage)
	}
}
