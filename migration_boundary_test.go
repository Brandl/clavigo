package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Check source imports rather than only the current build: a platform-specific
// server or helper must not be able to pull in the offline converter either.
func TestMigrationBoundary(t *testing.T) {
	const prefix = "github.com/Brandl/clavigo/internal/"
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && path != "internal" && !strings.HasPrefix(filepath.ToSlash(path), "internal/") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			pkg, _, _ := strings.Cut(strings.TrimPrefix(name, prefix), "/")
			if strings.HasPrefix(filepath.ToSlash(path), "internal/migration/") {
				switch pkg {
				case "storage", "credential", "grant", "migration":
				default:
					t.Errorf("offline migration imports %s in %s", pkg, path)
				}
			} else if pkg == "migration" && path != "update.go" {
				t.Errorf("%s imports offline migration outside update", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
