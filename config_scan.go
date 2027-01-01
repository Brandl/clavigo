package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

var errInvalidConfig = errors.New("invalid or unsupported configuration")

// Only display a field the user named. Arbitrary map keys can themselves
// contain credentials. Never include a parser diagnostic in scan output.
func validField(field string) bool {
	parts := strings.Split(field, ".")
	if len(parts) > 32 || len(field) > 256 {
		return false
	}
	for _, part := range parts {
		if !credential.ValidVariable(part) {
			return false
		}
	}
	return true
}

func configValue(ext, field string, data []byte) ([]byte, error) {
	if !utf8.Valid(data) {
		return nil, errInvalidConfig
	}
	var root map[string]any
	switch ext {
	case ".toml":
		if toml.Unmarshal(data, &root) != nil {
			return nil, errInvalidConfig
		}
	case ".json", ".yaml", ".yml":
		// Reject aliases, duplicate keys and multi-document input. Decode JSON
		// with its own scalar semantics, not YAML's implicit typing.
		if ext == ".json" && !json.Valid(data) {
			return nil, errInvalidConfig
		}
		d := yaml.NewDecoder(bytes.NewReader(data))
		var doc yaml.Node
		if d.Decode(&doc) != nil || d.Decode(new(yaml.Node)) != io.EOF || !simpleConfig(&doc, 0) || doc.Decode(&root) != nil {
			return nil, errInvalidConfig
		}
		if ext == ".json" {
			root = nil
			if json.Unmarshal(data, &root) != nil {
				return nil, errInvalidConfig
			}
		}
	default:
		return nil, errInvalidConfig
	}
	var item any = root
	for _, part := range strings.Split(field, ".") {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, nil
		}
		item = m[part]
	}
	if item == nil {
		return nil, nil
	}
	s, ok := item.(string)
	if !ok || s == "" || strings.ContainsRune(s, 0) {
		return nil, errInvalidConfig
	}
	return []byte(s), nil
}
func simpleConfig(n *yaml.Node, depth int) bool {
	if depth > 64 || n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	for i, v := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && v.ShortTag() != "!!str" {
			return false
		}
		if !simpleConfig(v, depth+1) {
			return false
		}
	}
	return true
}
