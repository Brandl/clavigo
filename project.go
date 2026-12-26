package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

func projectFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular project file")
	}
	return credential.Read(f)
}

const importUsage = "clavigo import PREFIX FILE"
const importHelp = `usage: ` + importUsage + `

PREFIX is a vault path. Each assignment becomes PREFIX/VARIABLE_NAME.
Example: clavigo import machineA/backup .env
         POSTGRES_Password becomes machineA/backup/POSTGRES_Password.

Creates clavigo.toml in the current directory. Leaves the source file unchanged.
Refuses to overwrite a manifest or an existing secret.`

// Dotenv dialects disagree about expansion and escapes. Accept only literals;
// never interpret a file as shell code or echo an invalid line into diagnostics.
func dotenv(data []byte) (map[string][]byte, error) {
	values := map[string][]byte{}
	for i, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		key, v, ok := bytes.Cut(line, []byte("="))
		name := string(bytes.TrimSpace(key))
		v = bytes.TrimSpace(v)
		invalid := func(reason string) error { return fmt.Errorf("line %d: %s", i+1, reason) }
		switch {
		case !ok:
			return nil, invalid("expected NAME=value")
		case !credential.ValidVariable(name):
			return nil, invalid("use a variable name with letters, digits and underscores, not a leading digit or CLAVIGO_ prefix")
		case values[name] != nil:
			return nil, invalid("duplicate variable name")
		case !utf8.Valid(v) || bytes.ContainsAny(v, "\x00\r"):
			return nil, invalid("expected a single line of UTF-8 text without NUL")
		}
		if len(v) > 0 && (v[0] == '\'' || v[0] == '"') {
			quote := v[0]
			end := bytes.IndexByte(v[1:], quote) + 1
			if end == 0 {
				return nil, invalid("missing closing quote on this line")
			}
			tail := v[end+1:]
			if len(tail) != 0 && !dotenvComment(tail) {
				return nil, invalid("unexpected text after quoted value")
			}
			v = v[1:end]
			if quote == '"' && bytes.ContainsAny(v, "$\\`") {
				return nil, invalid("expansion and escapes are unsupported; use single quotes for literal text")
			}
		} else {
			if hash := bytes.IndexByte(v, '#'); hash >= 0 {
				if hash == 0 || !dotenvComment(v[hash-1:]) {
					return nil, invalid("quote a literal # or separate a comment with whitespace")
				}
				v = bytes.TrimSpace(v[:hash])
			}
			if bytes.ContainsAny(v, "'\"`$\\") {
				return nil, invalid("use a quoted literal; expansion and escapes are unsupported")
			}
		}
		if len(v) == 0 {
			return nil, invalid("empty value; supply a value or leave this variable out of the import")
		}
		values[name] = v
	}
	if len(values) == 0 {
		return nil, errors.New("no assignments to import")
	}
	return values, nil
}

func dotenvComment(tail []byte) bool {
	trimmed := bytes.TrimLeft(tail, " \t")
	return len(trimmed) < len(tail) && bytes.HasPrefix(trimmed, []byte("#"))
}

func importProject(prefix, file string, remote func(vault.Request) error) error {
	if _, err := os.Lstat(vault.Manifest); !os.IsNotExist(err) {
		return errors.New("cannot create clavigo.toml here; import never replaces a manifest. Add secrets with clavigo secrets put PATH and edit the existing mappings")
	}
	data, err := projectFile(file)
	if err != nil {
		return err
	}
	defer clear(data)
	values, err := dotenv(data)
	if err != nil {
		return fmt.Errorf("%+q: %w", file, err)
	}
	if err := vault.ImportProject(prefix, values, remote); err != nil {
		return err
	}
	fmt.Printf("Imported %d secrets under %+q. Created clavigo.toml. The original file is unchanged.\n", len(values), prefix)
	return nil
}

type project struct {
	path    string
	refs    map[string]string
	managed map[string]bool
	named   bool
}

// A production mapping omitted from the selected profile must not reappear
// through the parent shell. Named profiles also exclude undeclared app settings.
func (p project) inherit(name string) bool {
	if p.managed[name] {
		return false
	}
	if !p.named {
		return true
	}
	switch name {
	case "HOME", "PATH", "LANG", "TERM", "TMPDIR", "USER", "SHELL", "TZ":
		return true
	}
	return false
}

func projectRefs(profile string) (*project, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	for {
		path := filepath.Join(dir, vault.Manifest)
		data, err := projectFile(path)
		if os.IsNotExist(err) {
			parent := filepath.Dir(dir)
			if parent == dir {
				return nil, errors.New("no clavigo.toml found; run clavigo import PREFIX .env in the project directory")
			}
			dir = parent
			continue
		}
		if err != nil {
			return nil, err
		}
		var config struct {
			Env      map[string]string            `toml:"env"`
			Profiles map[string]map[string]string `toml:"profiles"`
		}
		if toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&config) != nil {
			return nil, fmt.Errorf("invalid %+q; expected [env] or [profiles.NAME] with variable-to-path mappings", path)
		}
		refs := config.Env
		if profile != "" {
			refs = config.Profiles[profile]
		}
		if len(refs) == 0 {
			return nil, errors.New("missing or empty environment in clavigo.toml; check [env] or the selected profile")
		}
		managed := make(map[string]bool)
		for name := range config.Env {
			managed[name] = true
		}
		for _, mappings := range config.Profiles {
			for name := range mappings {
				managed[name] = true
			}
		}
		return &project{path, refs, managed, profile != ""}, nil
	}
}

func runProject(args []string, remote string) error {
	profile := ""
	if len(args) >= 2 && args[0] == "--profile" && credential.ValidName(args[1]) {
		profile = args[1]
		args = args[2:]
	}
	if len(args) < 2 || args[0] != "--" {
		return errors.New("usage: clavigo run [--profile NAME] -- COMMAND [ARG...]")
	}
	args = args[1:]
	binary, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	p, err := projectRefs(profile)
	if err != nil {
		return err
	}
	if remote != "" {
		var buf bytes.Buffer
		defer func() { clear(buf.Bytes()) }()
		q := vault.Request{Action: "borrow", Directory: filepath.Dir(p.path), Profile: profile, Refs: p.refs, Executable: filepath.Base(binary)}
		if err := (client.Endpoint{Broker: remote}).Vault(q, &buf); err != nil {
			return err
		}
		var values map[string][]byte
		invalid := errors.New("invalid committed disclosure; check audit before retrying")
		if json.Unmarshal(buf.Bytes(), &values) != nil || len(values) != len(p.refs) {
			return invalid
		}
		for key := range p.refs {
			if len(values[key]) == 0 || bytes.IndexByte(values[key], 0) >= 0 {
				return invalid
			}
		}
		return client.Exec(binary, args, values, p.inherit)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("personal disclosure requires a trusted terminal")
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Project: %+q\nExecutable: %+q\n", p.path, binary)
	if p.named {
		fmt.Fprintln(tty, "Profile:", profile, "(minimal shell environment; no inherited application variables)")
	} else {
		fmt.Fprintln(tty, "Default environment: inherits shell variables not managed by this manifest.")
	}
	values, err := vault.DiscloseProject(p.refs, args, func(review []vault.ProjectSecret, until time.Time) (bool, error) {
		fmt.Fprintf(tty, "One launch. Decide before: %s\n", until.UTC().Format(time.RFC3339))
		for _, s := range review {
			fmt.Fprintf(tty, "  %s <- %+q (version %d)\n", s.Name, s.Path, s.Version)
		}
		return credential.ConfirmDisclosure(tty, until)
	})
	if err != nil {
		return err
	}
	return client.Exec(binary, args, values, p.inherit)
}
