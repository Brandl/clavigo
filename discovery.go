package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
	"github.com/pelletier/go-toml/v2"
)

type manifest struct {
	Env      map[string]string            `toml:"env"`
	Profiles map[string]map[string]string `toml:"profiles"`
}

func parseManifest(data []byte) (manifest, error) {
	var m manifest
	invalid := errors.New("expected [env] or [profiles.NAME] with variable-to-path mappings")
	if toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&m) != nil {
		return m, invalid
	}
	valid := func(refs map[string]string) bool {
		for name, path := range refs {
			if !credential.ValidVariable(name) || !vault.ValidPath(path) {
				return false
			}
		}
		return true
	}
	if !valid(m.Env) {
		return m, invalid
	}
	for profile, refs := range m.Profiles {
		if !credential.ValidName(profile) || !valid(refs) {
			return m, invalid
		}
	}
	return m, nil
}

type finding struct {
	File     string   `json:"file"`
	Name     string   `json:"name,omitempty"`
	Profile  string   `json:"profile,omitempty"`
	Path     string   `json:"path,omitempty"`
	Group    int      `json:"duplicate_group,omitempty"`
	Conflict bool     `json:"conflict,omitempty"`
	Issue    string   `json:"issue,omitempty"`
	Matches  []string `json:"vault_matches,omitempty"`
}

type inventory struct {
	Root        string    `json:"root"`
	Directories int       `json:"directories"`
	Files       int       `json:"files"`
	Skipped     int       `json:"skipped"`
	Findings    []finding `json:"findings"`
	values      [][]byte
}

func (r *inventory) clear() {
	for _, value := range r.values {
		clear(value)
	}
}

// Only compare complete literal assignments, never infer a credential from a
// variable name. Group numbers are local to this walk and carry no value hash.
func discover(root, filter, field string) (inventory, error) {
	if root == "" {
		return inventory{}, errors.New("select a directory")
	}
	root = filepath.Clean(root)
	r := inventory{Root: root, Findings: []finding{}}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return r, errors.New("select a directory, not a file or symlink")
	}
	groups := map[string][]int{}
	names := map[string][]int{}
	add := func(f finding, value []byte) { r.Findings = append(r.Findings, f); r.values = append(r.values, value) }
	skip := func(path, why string) { r.Skipped++; add(finding{File: path, Issue: why}, nil) }
	tree, err := os.OpenRoot(root)
	if err != nil {
		return r, err
	}
	defer tree.Close()
	err = fs.WalkDir(tree.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		path := filepath.Join(root, rel)
		if walkErr != nil {
			skip(path, "unreadable")
			return nil
		}
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 {
			skip(path, "skipped symlink")
			return nil
		}
		if d.IsDir() {
			if path != root {
				switch name {
				case ".git", ".clavigo", "node_modules", ".venv", "vendor":
					skip(path, "excluded directory")
					return fs.SkipDir
				}
			}
			r.Directories++
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		structured := field != "" && name != vault.Manifest && !strings.HasPrefix(name, ".env.") && (ext == ".json" || ext == ".toml" || ext == ".yaml" || ext == ".yml")
		if !structured && name != vault.Manifest && (filter != "" || name != ".env" && !strings.HasPrefix(name, ".env.")) {
			return nil
		}
		if name == ".env.example" || name == ".env.sample" || name == ".env.template" {
			skip(path, "example file")
			return nil
		}
		if r.Files >= 4096 || len(r.values) > 65536 {
			return errors.New("inventory limit reached; select a smaller directory")
		}
		r.Files++
		data, err := readProjectFile(tree.OpenFile(rel, projectFlags, 0))
		if err != nil {
			skip(path, "unreadable, empty or larger than 64 KiB")
			return nil
		}
		if name == vault.Manifest {
			defer clear(data)
			m, err := parseManifest(data)
			if err != nil {
				skip(path, "invalid manifest")
				return nil
			}
			refs := func(profile string, items map[string]string) {
				for _, key := range slices.Sorted(maps.Keys(items)) {
					if filter == "" || items[key] == filter {
						add(finding{File: path, Name: key, Profile: profile, Path: items[key]}, nil)
					}
				}
			}
			refs("", m.Env)
			for _, profile := range slices.Sorted(maps.Keys(m.Profiles)) {
				refs(profile, m.Profiles[profile])
			}
			return nil
		}
		var vars map[string][]byte
		if structured {
			value, e := configValue(ext, field, data)
			clear(data)
			if e != nil {
				skip(path, errInvalidConfig.Error())
				return nil
			}
			if value == nil {
				return nil
			}
			vars = map[string][]byte{field: value}
		} else {
			vars, err = dotenv(data)
		}
		if err != nil {
			clear(data)
			skip(path, err.Error())
			return nil
		}
		for _, key := range slices.Sorted(maps.Keys(vars)) {
			i := len(r.values)
			groups[string(vars[key])] = append(groups[string(vars[key])], i)
			names[key] = append(names[key], i)
			add(finding{File: path, Name: key, Issue: "plaintext assignment"}, vars[key])
		}
		return nil
	})
	for _, indices := range groups {
		if len(indices) > 1 {
			for _, i := range indices {
				r.Findings[i].Group = indices[0] + 1
			}
		}
	}
	for _, indices := range names {
		if slices.ContainsFunc(indices, func(i int) bool { return !bytes.Equal(r.values[i], r.values[indices[0]]) }) {
			for _, i := range indices {
				r.Findings[i].Conflict = true
			}
		}
	}
	return r, err
}

func (r inventory) show(asJSON bool) error {
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	fmt.Printf("Checked %q: %d directories, %d candidate files, %d skipped\n", r.Root, r.Directories, r.Files, r.Skipped)
	for _, f := range r.Findings {
		fmt.Printf("%q", f.File)
		if f.Profile != "" {
			fmt.Printf(" [%s]", f.Profile)
		}
		if f.Name != "" {
			fmt.Printf(" %s", f.Name)
		}
		if f.Path != "" {
			fmt.Printf(" -> %q", f.Path)
		}
		if f.Issue != "" {
			fmt.Print("  ", f.Issue)
		}
		if f.Group != 0 {
			fmt.Printf("  duplicate #%d", f.Group)
		}
		if f.Conflict {
			fmt.Print("  conflicting values")
		}
		for _, path := range f.Matches {
			fmt.Printf("  matches %q", path)
		}
		fmt.Println()
	}
	return nil
}

func inspectWithin(args []string) error {
	if len(args) != 3 || !vault.ValidPath(args[0]) {
		return errors.New("usage: clavigo secrets inspect PATH --within DIRECTORY")
	}
	r, err := discover(args[2], args[0], "")
	defer r.clear()
	if err != nil {
		return err
	}
	if err := run([]string{"secrets", "inspect", args[0]}); err != nil {
		return err
	}
	fmt.Println("Local manifest references (not observed use):")
	return r.show(false)
}

func inventoryCommand(args []string) error {
	usage := errors.New("usage: clavigo scan DIRECTORY [--field KEY] [--compare] [--json]")
	if len(args) == 0 || strings.HasPrefix(args[0], "--") {
		return usage
	}
	var asJSON, compare bool
	var field string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--field" && field == "" && i+1 < len(args) && validField(args[i+1]):
			i++
			field = args[i]
		case arg == "--json" && !asJSON:
			asJSON = true
		case arg == "--compare" && !compare:
			compare = true
		default:
			return usage
		}
	}
	r, err := discover(args[0], "", field)
	defer r.clear()
	if err != nil {
		return err
	}
	if compare {
		if explicitSetting() == "" {
			if err := loadConnection(); err != nil {
				return err
			}
		}
		if _, fd := os.LookupEnv("CLAVIGO_PASSWORD_FD"); fd {
			return errors.New("vault comparison requires a trusted terminal")
		}
		if err := standalone("project"); err != nil {
			return err
		}
		matches, active, err := vault.CompareProject(r.values)
		if err != nil {
			return err
		}
		referenced := map[string]bool{}
		for i := range r.Findings {
			f := &r.Findings[i]
			referenced[f.Path] = true
			f.Matches = matches[i]
			if f.Path != "" && !active[f.Path] {
				f.Issue = "missing or deleted reference, or no value field"
			}
		}
		for _, path := range slices.Sorted(maps.Keys(active)) {
			if !referenced[path] {
				r.Findings = append(r.Findings, finding{File: r.Root, Path: path, Issue: "no manifest reference found in this scan"})
			}
		}
	}
	return r.show(asJSON)
}
