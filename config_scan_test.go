package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigScan(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{".env": "KEY=disposable-value\n", "a.json": `{"shipping":{"token":"disposable-value"},"private-label":"hidden"}`, "b.toml": "[shipping]\ntoken='disposable-value'\n", "c.yml": "shipping:\n  token: disposable-value\n", "d.yaml": "shipping:\n  token: different-fixture\n", "e.yaml": "shipping: &s {token: disposable-value}\nother: *s\n", "f.json": `{"shipping":{"token":"disposable-value","token":"different-fixture"}}`, "g.yml": "shipping: [disposable-value\n", "h.yaml": "shipping: {token: disposable-value}\n---\nprivate-label: hidden\n"}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	base, err := discover(dir, "", "")
	defer base.clear()
	if err != nil || base.Files != 1 {
		t.Fatal("default expanded scan")
	}
	r, err := discover(dir, "", "shipping.token")
	defer r.clear()
	if err != nil || r.Files != len(files) || r.Skipped != 4 {
		t.Fatalf("unexpected scan %d %d %v", r.Files, r.Skipped, err)
	}
	groups, conflicts := 0, 0
	for _, f := range r.Findings {
		if f.Group != 0 {
			groups++
		}
		if f.Conflict {
			conflicts++
		}
	}
	if groups != 4 || conflicts != 4 {
		t.Fatalf("matches %d conflicts %d", groups, conflicts)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"disposable-value", "different-fixture", "private-label", "hidden"} {
		if bytes.Contains(b, []byte(text)) {
			t.Fatal("leaked config")
		}
	}
}
