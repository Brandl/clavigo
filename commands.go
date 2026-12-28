package main

import (
	"errors"
	"fmt"
)

const overview = `Clavigo — secrets manager and access broker

Usage: clavigo <command> [options]

Get started
  init          Create a vault
  connect       Pair with a vault or connect to a gateway
  scan          Find scattered credentials offline
  import        Import a dotenv file under a vault path

Everyday use
  run           Launch a project or a scoped session
  shell         Start an interactive session
  curl          Make a brokered HTTP request
  borrow        Deliver one secret to a process or a tmpfs file
  status        Show identity and connection
  unlock        Start the local broker
  lock          Stop the local broker

Manage
  secrets       Organize and version secrets
  keys          Manage signing keys and signatures
  access        Request, review and grant access
  sessions      List or end sessions
  audit         Investigate past activity

Configure
  resources     Bind credentials to operations
  machines      Manage paired machines
  serve         Run a broker in the foreground

Maintain
  vault         Check, back up and recover a vault
  update        Update Clavigo or migrate a local vault

Examples
  clavigo scan ~/projects
  clavigo import machineA/backup .env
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
	case "init", "connect", "status", "unlock", "lock", "shell", "curl", "update", "_serve", "scan", "import", "borrow", "resources", "machines", "sessions":
		return cmd, args, nil
	case "serve":
		return "server", args, nil
	case "audit":
		return "vault", append([]string{"audit"}, args...), nil
	case "run":
		if first == "--session" {
			return "session", args[1:], nil
		}
		if first != "--secret" {
			return cmd, args, nil
		}
	case "secrets":
		switch first {
		case "list", "inspect", "history", "set", "move", "rollback", "delete", "restore", "consolidate":
			return cmd, args, nil
		}
	case "keys":
		switch first {
		case "generate", "rotate", "retire", "revoke", "public":
			return cmd, args, nil
		case "sign", "verify":
			if len(args) == 3 {
				return first, args[1:], nil
			}
		}
	case "vault":
		switch first {
		case "backup", "restore", "activate", "check":
			return cmd, args, nil
		}
	case "server":
		if first == "init" {
			if len(args) == 1 {
				return "vault", args, nil
			}
			if len(args) == 3 && args[1] == "--operator" {
				return "operator", args[2:], nil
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
		case "grant", "revoke":
			return "grants", args, nil
		}
	default:
		return "", nil, errUnknownCommand
	}
	return "", nil, fmt.Errorf("invalid arguments; see clavigo %s --help", cmd)
}

var errUnknownCommand = errors.New("unknown command; see clavigo --help")
