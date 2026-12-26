package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

const usage = `usage: clavigo init OPERATOR_FILE
       clavigo server NAME --vault
       clavigo server --vault API [API ...]
       clavigo server NAME HTTPS_URL
       clavigo server NAME --disclose-file PATH
       clavigo request NAME [--reason TEXT]
       clavigo session run [--project NAME | --isolated] [--duration 1h] -- COMMAND [ARG...]
       clavigo access list
       clavigo access request NAME --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]
       clavigo call NAME METHOD /path
       clavigo resume APPROVAL_ID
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
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && (args[0] == "vault" || args[0] == "secrets" || args[0] == "resources" || args[0] == "grants" || args[0] == "sessions") {
		return vault.Manage(args)
	}
	if len(args) == 2 && args[0] == "init" {
		return broker.InitOperator(args[1])
	}
	if len(args) >= 3 && args[0] == "server" && args[1] == "--vault" {
		args[1], args[2] = args[2], args[1]
	}
	if len(args) < 2 || (args[0] != "run" && !credential.ValidName(args[1])) {
		return errors.New(usage)
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	if socket == "" {
		return errors.New("set CLAVIGO_SOCKET inside a private directory")
	}
	switch {
	case args[0] == "server":
		return broker.Serve(socket, args[1], args[2:])
	case args[0] == "run" && len(args) >= 5 && args[1] == "--secret" && args[3] == "--":
		return client.Run(socket, args[2], args[4:])
	case args[0] == "materialize" && len(args) == 3:
		return client.Materialize(socket, args[1], args[2])
	case args[0] == "session" && args[1] == "run":
		return client.Session(socket, args[2:])
	case args[0] == "access" && args[1] == "list" && len(args) == 2:
		return client.List(socket)
	case args[0] == "access" && args[1] == "request" && len(args) >= 4 && credential.ValidName(args[2]):
		return client.Access(socket, args[2], args[3:])
	case args[0] == "call" && len(args) == 4:
		return client.Call(socket, args[1], args[2], args[3])
	case args[0] == "resume" && len(args) == 2:
		return client.Resume(socket, args[1])
	case args[0] == "request" && len(args) == 2:
		return client.Request(socket, args[1], "")
	case args[0] == "request" && len(args) == 4 && args[2] == "--reason":
		return client.Request(socket, args[1], args[3])
	default:
		return errors.New(usage)
	}
}
