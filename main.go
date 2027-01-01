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
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

//go:embed docs/AGENT-GUIDE.md
var agentGuide string

const usage = `usage: clavigo --version
       clavigo help agents
       ` + updateUsage + `
       clavigo init   (create a password-protected vault and operator)
       clavigo passwd
       clavigo vault unattended (enable | disable) ABSOLUTE_KEY_FILE
       clavigo connect HTTPS_ORIGIN [--name NAME]   (direct pairing)
       clavigo connect HTTPS_ORIGIN TOKEN_FILE [MACHINE_PEM]   (API gateway)
       ` + importUsage + `
       ` + consolidateUsage + `
       clavigo scan DIRECTORY [--field KEY] [--compare] [--json]
       clavigo run [--profile NAME] -- COMMAND [ARG...]   (personal plaintext delivery)
       clavigo unlock [NAME ...]       (select resources, 30 minutes)
       clavigo status [--json]
       clavigo lock
       clavigo access review [ID]             (list pending requests or review one)
       clavigo keys sign NAME PUBLIC_KEY < MESSAGE > SIGNATURE
       clavigo keys verify PUBLIC_KEY SIGNATURE < MESSAGE
       clavigo serve [NAME ...]   (omit names only for a direct project vault)
       clavigo shell [--project NAME | --isolated] [--duration 1h]
       clavigo run --session [--project NAME | --isolated] [--duration 1h] -- COMMAND [ARG...]
       ` + client.CurlUsage + `
       clavigo access list [--json]
       clavigo access check NAME METHOD /path [--json]
       clavigo access request NAME [--json] --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]
       clavigo borrow NAME --env VARIABLE [--report-command] -- COMMAND [ARG...]
       clavigo borrow NAME --file PATH
` + vault.Usage + `
API clients: set either CLAVIGO_SOCKET or CLAVIGO_BROKER=https://broker.example.com
and a client token file (CLAVIGO_CLIENT_TOKEN_FILE)`

func commandHelp(command string) error {
	if command == "import" {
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
		fmt.Println("\nCheck or install a signed release. --database applies only the installed binary's local vault migrations. Stop the broker before migration. --database --owner MACHINE opens a temporary listener for first registration or one-time grant key provisioning by the original paired operator. --backup-vault defaults to true for local installs and migrations. --backup-vault=false skips the recovery snapshot. --check never backs up, installs or migrates, but retains verified update metadata.")
	case "connect":
		fmt.Println("\nPair with a trusted direct broker. Show the code to a vault administrator for clavigo machines approve CODE. Defaults to the short hostname. Generates a private machine key and bearer locally; pairing grants no permissions. Never replaces an existing setup.\nFor a separate API gateway, supply absolute paths to existing owner-only credentials instead.")
	case "machines", "machines approve":
		fmt.Println("\nOn the vault host, approve only a code verified with the requesting person. It is valid once for five minutes. Approval grants no permissions. Check the machine and certificate fingerprint before granting access.")
	case "machines permissions":
		fmt.Println("\nReplace all machine permissions on the vault host. Omit all flags to clear them.\n--operator    Allow operator authentication from this machine. The flag alone grants no administrative access.")
	case "secrets":
		fmt.Println("\nList, inspect and history show metadata only. Set creates a secret or writes a new version. Use keys for managed signing keys.")
	case "keys", "keys sign", "keys verify":
		fmt.Println("\nUse a trusted Ed25519 PUBLIC KEY PEM and 1 to 65536 exact bytes on stdin. Sign requests one detached signature via access review; stdout is 64 raw bytes. Verify works offline and does not check revocation, release policy or TUF roles.")
	case "keys public":
		fmt.Println("\nPrint a public key in PEM format on the vault host. Check the version state with secrets history.")
	case "resources add":
		fmt.Println("\nRegister a new token with an origin, or select an existing --secret or --key. --borrow delivers plaintext. --sign binds a general-purpose Ed25519 version. Direct --tuf requests require --requester and a separate paired operator. Registration grants no access.")
	case "serve":
		fmt.Println("\nRun in the foreground with explicit vault and transport settings. Use unlock for a temporary local broker. For persistent setup see docs/README.md#broker-settings.")
	case "sessions":
		fmt.Println("\nList or end sessions on the vault host. Start one with shell or run --session.")
	case "access check":
		fmt.Println("\nCheck the current identity’s grants for one named HTTP resource. No request is sent upstream and no use is consumed. Denial returns a nonzero exit status.")
	case "access review":
		fmt.Println("\nAuthenticate on the host or a paired terminal with --operator permission. For a signature, compare the key and supply the absolute path of an independently reviewed file before typing sign.")
	case "keys generate", "keys rotate", "keys retire", "keys revoke":
		fmt.Println("\nHost administration only. Rotation generates a new key and retires the previous version. Retirement and revocation cannot be undone. Private keys cannot be borrowed. For a restricted TUF role use --tuf POLICY on generation and rotation; see docs/VAULT.md.")
	case "scan":
		fmt.Println("\nReport duplicate values, conflicting names and skipped files offline without showing values. --field shipping.token also checks that exact string field in JSON, YAML and TOML. --compare additionally reads your local vault with your master password.")
	case "borrow":
		fmt.Println("\nRequest plaintext over a local socket. --file requires Linux tmpfs and a new file. --report-command sends arguments for redacted auditing; unrelated secrets may be visible.")
	case "audit":
		fmt.Println("\nCombine filters to investigate decisions and deliveries. --secret follows a current path across versions and moves. --project matches a recorded session project, not a directory. --exposures shows possible credential exposure in arguments. --summary groups deliveries and operations by identity and credential version without revealing commands.")
	case "secrets consolidate":
		fmt.Println("\nChoose a new shared path. Use --within DIRECTORY to pick matching assignments interactively, or supply one prefix, dotenv file and variable per application. Preview only unless --apply is given.\nExample: clavigo secrets consolidate shared/shipping store store/.env SHIPPING_KEY inventory inventory/.env TOKEN")
	case "init":
		fmt.Println("\nCreate a new vault and its operator with one password. Defaults to ~/.clavigo. For custom paths set CLAVIGO_VAULT, CLAVIGO_KEY_FILE and CLAVIGO_OPERATOR_FILE together. Never replaces existing files.")
	case "passwd":
		fmt.Println("\nStop the broker. Enter the current password and confirm a new one on the vault host. This rewraps the same vault key and replaces the operator identity. Old key copies and unattended keys are not revoked. During explicit paired migration, propose the first operator or authenticate the existing owner to stage grant keys. This never resets a remote password.")
	case "vault unattended":
		fmt.Println("\nLegacy full-vault access, not scoped delegation. Enable writes an unwrapped key. Anyone with that file and the database can read every credential. Prefer foreground password entry. Disable removes only that matching file. Stop the service first. Both operations require the protected key and master password.")
	case "access":
		fmt.Println("\nList shows your permissions. List --all, grant, revoke and session administration require local vault administration. Review uses the independent operator identity.")
	case "run":
		fmt.Println("\nPersonal runs read clavigo.toml and require your master password and disclosure confirmation. Direct vault runs require an operator-approved mapping.\n--profile selects only that table and a minimal shell environment, not the default mappings.\nFor one credential from a local broker use clavigo borrow --help.")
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
		_, err := fmt.Println(overview)
		return err
	}
	cmd, args := argv[0], argv[1:]
	n := len(args)
	first := ""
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
		fmt.Println(overview)
		return nil
	case n == 1 && cmd == "help" && first == "agents":
		_, err := fmt.Print(agentGuide)
		return err
	case n == 1 && first == "--help":
		return commandHelp(cmd)
	case (cmd == "secrets" || cmd == "access" || cmd == "vault" || cmd == "keys" || cmd == "resources" || cmd == "sessions" || cmd == "machines") && n == 2 && args[1] == "--help":
		return commandHelp(strings.Join(argv[:n], " "))
	}
	cmd, args, err := operation(cmd, args)
	if err != nil {
		return err
	}
	n = len(args)
	first = ""
	if n > 0 {
		first = args[0]
	}
	argv = append([]string{cmd}, args...)
	if cmd == "verify" {
		return client.Verify(first, args[1])
	}
	if cmd == "scan" {
		return inventoryCommand(args)
	}
	if cmd == "import" {
		return importProjects(cmd, args)
	}
	if cmd == "secrets" {
		switch first {
		case "consolidate":
			return importProjects(first, args[1:])
		case "inspect":
			if n >= 3 && args[2] == "--within" {
				return inspectWithin(args[1:])
			}
		}
	}
	if cmd == "connect" {
		if n < 1 || n > 3 || n == 2 && args[1] == "--name" {
			return errors.New("invalid arguments; see clavigo connect --help")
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
		case direct && cmd == "passwd" && n == 0:
			if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
				return errors.New("operator enrollment requires a trusted terminal")
			}
			return broker.ProposeOwner(client.Endpoint{Broker: remote})
		case direct && (cmd == "secrets" || cmd == "vault" && first == "audit"):
			if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
				return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
			}
			q, err := vault.Management(argv)
			if err != nil {
				return err
			}
			return (client.Endpoint{Broker: remote}).Vault(q, os.Stdout)
		case cmd == "sign":
			if !direct {
				return errors.New("remote signing requires a paired direct connection, not an API gateway")
			}
		case direct && cmd == "review":
		case direct && cmd == "run":
		case cmd == "status" || cmd == "access" || cmd == "curl" || cmd == "session" || cmd == "shell":
		default:
			return errors.New("this connection supports API clients only; project access requires direct enrollment and operator review requires a paired machine")
		}
	}
	_, passwordFD := os.LookupEnv("CLAVIGO_PASSWORD_FD")
	switch {
	case cmd == "init" && n == 0:
		return standalone(cmd)
	case cmd == "passwd" || cmd == "vault" && first == "unattended":
		return ownerCommand(cmd, args)
	case cmd == "init" || cmd == "run" && n < 2:
		return errors.New(usage)
	case cmd == "run":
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
	case cmd == "resources" && n == 4 && first == "add" && args[3] == "--unlock":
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
	case "sign":
		if !credential.ValidName(first) {
			return errors.New("expected a registered signing resource name")
		}
		invoke = func(e client.Endpoint) error { return e.Sign(first, args[1]) }
	case "access":
		switch {
		case first == "check" && (n == 4 || n == 5 && args[4] == "--json"):
			if !credential.ValidName(args[1]) || !scope.ValidCall(args[2], args[3]) {
				return errors.New("expected a resource name, HTTP method and concrete path; see clavigo access check --help")
			}
			invoke = func(e client.Endpoint) error { return e.Check(args[1], args[2], args[3], n == 5) }
		case first == "request" && n >= 2:
			if !credential.ValidName(args[1]) {
				return errors.New("expected a registered resource name, not a URL; clavigo curl reports the name on an eligible denied call")
			}
			invoke = func(e client.Endpoint) error { return e.Access(args[1], args[2:]) }
		case first == "list" && (n == 1 || n == 2 && args[1] == "--json"):
			invoke = func(e client.Endpoint) error { return e.List(n == 2) }
		}
	case "session":
		if n >= 2 {
			invoke = func(e client.Endpoint) error { return e.Session(args, false) }
		}
	case "shell":
		invoke = func(e client.Endpoint) error { return e.Session(args, true) }
	case "borrow":
		if n < 3 || !credential.ValidName(first) {
			return errors.New("expected a resource and --env or --file; see clavigo borrow --help")
		}
		sep := 3
		report := n > 3 && args[3] == "--report-command"
		if report {
			sep++
		}
		switch {
		case args[1] == "--env" && credential.ValidVariable(args[2]) && n > sep+1 && args[sep] == "--":
			invoke = func(e client.Endpoint) error { return client.Run(e.Socket, first, args[2], args[sep+1:], report) }
		case args[1] == "--file" && n == 3 && args[2] != "":
			invoke = func(e client.Endpoint) error { return client.Materialize(e.Socket, first, args[2]) }
		default:
			return errors.New("invalid delivery; see clavigo borrow --help")
		}
	case "review":
		if n == 0 || n == 1 && first != "" {
			invoke = func(e client.Endpoint) error { return broker.Review(e, os.Getenv("CLAVIGO_OPERATOR_FILE"), first) }
		}
	case "curl":
		if n > 0 {
			invoke = func(e client.Endpoint) error { return e.Curl(args) }
		}
	case "serve", "_serve", "lock", "unlock", "status":
		// Lifecycle commands do not require a live broker.
	default:
		return errUnknownCommand
	}
	if passwordFD && cmd != "serve" && cmd != "unlock" && cmd != "_serve" {
		return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
	}
	local := explicitSetting() == ""
	if err := standalone(cmd); err != nil {
		return err
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	endpoint := client.Endpoint{Socket: socket, Broker: remote}
	if cmd == "serve" && os.Getenv("CLAVIGO_TLS_LISTEN") != "" {
		return broker.Serve(context.Background(), socket, args, nil)
	}
	if socket == "" && !configured && cmd != "review" {
		return errors.New("set CLAVIGO_SOCKET inside a private directory or configure CLAVIGO_BROKER for HTTPS API access")
	}
	dir := filepath.Dir(socket)
	switch {
	case cmd == "serve" && n > 0:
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
		return errors.New("invalid arguments; see clavigo --help")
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
