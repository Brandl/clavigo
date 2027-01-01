package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

const consolidateUsage = `clavigo secrets consolidate PATH --within DIRECTORY [--apply]
       clavigo secrets consolidate PATH PREFIX FILE VARIABLE PREFIX FILE VARIABLE [...] [--apply]`

type manifestEdit struct {
	path             string
	before, addition []byte
}

func planManifest(dir, profile string, refs map[string]string) (manifestEdit, error) {
	e := manifestEdit{path: filepath.Join(dir, vault.Manifest)}
	original, err := projectFile(e.path)
	if err != nil && !os.IsNotExist(err) {
		return e, err
	}
	table := map[string]any{"env": refs}
	if profile != "" {
		table = map[string]any{"profiles": map[string]any{profile: refs}}
	}
	e.addition, err = toml.Marshal(table)
	if err != nil {
		return e, err
	}
	if original != nil {
		if profile == "" {
			return e, errors.New("import never replaces a manifest; choose a new --profile or edit the existing mappings")
		}
		m, err := parseManifest(original)
		if err != nil {
			return e, err
		}
		if _, exists := m.Profiles[profile]; exists {
			return e, errors.New("profile already exists; choose a new name")
		}
		e.before = original
		// Marshal emits a parent [profiles] table, which may already exist.
		fields, err := toml.Marshal(refs)
		if err != nil {
			return e, err
		}
		e.addition = append([]byte("\n[profiles."+profile+"]\n"), fields...)
	}
	if len(original)+len(e.addition) > 65536 {
		return e, errors.New("generated clavigo.toml exceeds 64 KiB")
	}
	_, err = parseManifest(bytes.Join([][]byte{original, e.addition}, nil))
	return e, err
}

func (e manifestEdit) publish() error {
	if e.before == nil {
		dir, err := os.MkdirTemp(filepath.Dir(e.path), ".clavigo-import-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		stage := filepath.Join(dir, vault.Manifest)
		if err := credential.WriteNew(stage, e.addition); err != nil {
			return err
		}
		return os.Link(stage, e.path)
	}
	// Append only: never replace an edited file or follow a substituted link.
	f, err := os.OpenFile(e.path, os.O_RDWR|os.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var stat unix.Stat_t
	if unix.Fstat(int(f.Fd()), &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 || int(stat.Uid) != os.Getuid() {
		return errors.New("expected a regular manifest owned by this user with no other hard links")
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	current, err := credential.Read(f)
	if err != nil || !bytes.Equal(current, e.before) {
		return errors.New("manifest changed; preview again")
	}
	if _, err = f.Write(e.addition); err != nil {
		return err
	}
	return f.Sync()
}

func importProjects(action string, args []string) error {
	var selection sourceSelection
	var preview io.Writer = os.Stdout
	apply := action == "import"
	profile, shared := "", ""
	if apply {
		if len(args) > 0 && args[len(args)-1] == "--preview" {
			apply = false
			args = args[:len(args)-1]
		}
		if len(args) == 4 && args[2] == "--profile" && credential.ValidName(args[3]) {
			profile = args[3]
			args = args[:2]
		}
		if len(args) != 2 || args[0] == "" || args[1] == "" || strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[1], "-") {
			return errors.New("usage: " + importUsage + "; see clavigo import --help")
		}
		args = append(args, "")
	} else {
		if len(args) > 0 && args[len(args)-1] == "--apply" {
			apply = true
			args = args[:len(args)-1]
		}
		if len(args) == 3 && args[1] == "--within" && vault.ValidPath(args[0]) {
			r, err := discover(args[2], "", "")
			defer r.clear()
			if err != nil {
				return err
			}
			tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
			if err != nil {
				return errors.New("interactive selection requires a trusted terminal; supply explicit source files instead")
			}
			defer tty.Close()
			selection.tty = tty
			selection.input = bufio.NewScanner(tty)
			if err = selection.choose(args[0], r); err != nil {
				return err
			}
			args = selection.args
			preview = tty
		}
		if len(args) < 7 || len(args)%3 != 1 || !vault.ValidPath(args[0]) {
			return errors.New("usage: " + consolidateUsage)
		}
		shared, args = args[0], args[1:]
	}
	values := map[string][]byte{}
	var edits []manifestEdit
	sources := map[string][]byte{}
	seen := map[string]bool{}
	for len(args) > 0 {
		prefix, file, key := args[0], args[1], args[2]
		args = args[3:]
		if !vault.ValidPath(prefix) {
			return errors.New("PREFIX must be a vault path without empty, . or .. segments; for example, machineA/backup")
		}
		dir := "."
		if shared != "" {
			dir = filepath.Dir(file)
		}
		canonical, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return err
		}
		canonical, err = filepath.Abs(canonical)
		if err != nil {
			return err
		}
		if seen[canonical] {
			return errors.New("choose one source per application directory")
		}
		seen[canonical] = true
		data, err := projectFile(file)
		if err != nil {
			return err
		}
		defer clear(data)
		sources[file] = data
		vars, err := dotenv(data)
		if err != nil {
			return fmt.Errorf("%+q: %w", file, err)
		}
		if shared != "" && vars[key] == nil {
			return fmt.Errorf("selected variable missing from %q", file)
		}
		if selection.expected != nil && !bytes.Equal(selection.expected, vars[key]) {
			return errors.New("selected value changed; scan again")
		}
		refs := map[string]string{}
		for _, name := range slices.Sorted(maps.Keys(vars)) {
			path := prefix + "/" + name
			if name == key {
				path = shared
				if prev := values[path]; prev != nil && !bytes.Equal(prev, vars[name]) {
					return errors.New("selected values differ; keep them separate")
				}
			} else if path == shared || values[path] != nil {
				return fmt.Errorf("duplicate destination %q; choose distinct prefixes", path)
			}
			refs[name] = path
			values[path] = vars[name]
		}
		edit, err := planManifest(canonical, profile, refs)
		if err != nil {
			return fmt.Errorf("%q: %w", canonical, err)
		}
		edits = append(edits, edit)
		if !apply || shared != "" {
			if _, err := fmt.Fprintf(preview, "%q -> %q\n%s\n", file, edit.path, edit.addition); err != nil {
				return err
			}
		}
	}
	if !apply {
		fmt.Println("Preview only. Vault paths have not been checked for collisions.")
		return nil
	}
	if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
		return errors.New("project commands require a trusted terminal, not CLAVIGO_PASSWORD_FD")
	}
	if selection.tty != nil {
		if err := selection.confirm(); err != nil {
			return err
		}
	}
	unchanged := func() error {
		for file, before := range sources {
			current, err := projectFile(file)
			same := bytes.Equal(current, before)
			clear(current)
			if err != nil || !same {
				return fmt.Errorf("%q changed or disappeared; preview again", file)
			}
		}
		// Check the entire plan before the first link and before a remote
		// commit. publish still checks each destination at write time.
		for _, e := range edits {
			if e.before == nil {
				if _, err := os.Lstat(e.path); !os.IsNotExist(err) {
					return fmt.Errorf("%q is no longer available; preview again", e.path)
				}
				continue
			}
			current, err := projectFile(e.path)
			if err != nil || !bytes.Equal(current, e.before) {
				return fmt.Errorf("%q changed or disappeared; preview again", e.path)
			}
		}
		return nil
	}
	publish := func() error {
		if err := unchanged(); err != nil {
			return err
		}
		for _, e := range edits {
			if err := e.publish(); err != nil {
				return fmt.Errorf("check all proposed manifests before retrying: %w", err)
			}
		}
		return nil
	}
	if explicitSetting() == "" {
		if err := loadConnection(); err != nil {
			return err
		}
	}
	if remote, ok := os.LookupEnv("CLAVIGO_BROKER"); ok {
		_, socket := os.LookupEnv("CLAVIGO_SOCKET")
		if !credential.ValidOrigin(remote) || socket || !filepath.IsAbs(os.Getenv("CLAVIGO_MACHINE_FILE")) || !filepath.IsAbs(os.Getenv("CLAVIGO_SERVER_CERT")) {
			return errors.New("import requires a direct vault connection")
		}
		if err := unchanged(); err != nil {
			return err
		}
		if err := (client.Endpoint{Broker: remote}).Vault(vault.Request{Action: "create-batch", Values: values}, io.Discard); err != nil {
			return err
		}
		if err := publish(); err != nil {
			return fmt.Errorf("remote import committed; %w", err)
		}
	} else {
		if err := standalone("project"); err != nil {
			return err
		}
		if err := vault.ImportProject(values, publish); err != nil {
			return err
		}
	}
	fmt.Printf("Imported %d secrets. Updated %d manifest(s). Source files unchanged.\n", len(values), len(edits))
	return nil
}
