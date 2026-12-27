package main

import (
	"errors"
	"fmt"
)

const overview = `Clavigo — secrets manager and access broker

Usage: clavigo <command> [options]

Getting started
  init       Create a personal vault
  connect    Pair a machine or connect to an API gateway
  status     Show identity and connection
  unlock     Start the local broker
  lock       Stop the local broker

Everyday use
  run        Launch an application or a bounded session
  shell      Start an interactive session
  curl       Make an authorized HTTP request

Management
  secrets    Discover, organize and rotate credentials
  crypto     Request and verify signatures, export public keys
  access     Request, review and manage permissions
  vault      Back up, recover and audit the vault
  server     Configure and operate a broker
  update     Check releases and upgrade a local vault

Examples
  clavigo init
  clavigo secrets import machineA/backup .env
  clavigo run -- npm start

Use clavigo <command> --help for details, clavigo help agents for automation,
or clavigo --version for the installed version.`

// Resolve the authority boundary before loading credentials. Only client
// operations can reach a remote endpoint; a group name never implies admin.
func operation(cmd string, args []string) (string, []string, error) {
	first := ""
	if len(args) > 0 {
		first = args[0]
	}
	switch cmd {
	case "init", "connect", "status", "unlock", "lock", "shell", "curl", "update", "_serve":
		return cmd, args, nil
	case "run":
		if first == "--session" {
			return "session", args[1:], nil
		}
		return cmd, args, nil
	case "secrets":
		if first == "materialize" {
			return "materialize", args[1:], nil
		}
		return cmd, args, nil
	case "crypto":
		if first == "public-key" {
			return cmd, args, nil
		}
		if (first == "sign" || first == "verify") && len(args) == 3 {
			return first, args[1:], nil
		}
	case "vault":
		if first != "init" {
			return cmd, args, nil
		}
	case "server":
		switch first {
		case "init":
			if len(args) == 1 {
				return "vault", args, nil
			}
			if len(args) == 3 && args[1] == "--operator" {
				return "operator", args[2:], nil
			}
		case "start":
			return "server", args[1:], nil
		case "resources", "machines":
			if len(args) > 1 {
				return first, args[1:], nil
			}
		}
	case "access":
		switch first {
		case "request":
			return cmd, args, nil
		case "list":
			if len(args) == 2 && args[1] == "--all" {
				return "grants", args[:1], nil
			}
			return cmd, args, nil
		case "review":
			return "review", args[1:], nil
		case "sessions":
			if len(args) > 1 {
				return "sessions", args[1:], nil
			}
		case "grant", "revoke":
			return "grants", args, nil
		}
	default:
		return "", nil, errUnknownCommand
	}
	return "", nil, fmt.Errorf("invalid arguments; see clavigo %s --help", cmd)
}

var errUnknownCommand = errors.New("unknown command; see clavigo --help")
