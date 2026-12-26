package credential

import (
	"encoding/base64"
	"net/url"
	"path/filepath"
	"strings"
)

// A command is a classification, never a reconstructed shell command. Both
// ends use this vocabulary so even a custom client can't log arbitrary text.
func Command(mode string, args []string) string {
	if len(args) == 0 || mode != "executable" && mode != "redacted" {
		return ""
	}
	name := filepath.Base(args[0])
	switch name {
	case "sh", "bash", "zsh", "fish", "env", "curl", "wget", "ssh", "scp", "rsync", "git", "go", "node", "npm", "pnpm", "yarn", "python", "python3", "uv", "docker", "podman", "kubectl", "psql", "mysql", "cat", "printenv":
	default:
		return "[other]"
	}
	if mode == "executable" || len(args) == 1 {
		return name
	}
	label, used := name, 1
	switch name + " " + args[1] {
	case "sh -c", "bash -c", "zsh -c", "python -c", "python3 -c", "node -e",
		"git push", "git pull", "git clone", "git fetch", "git status", "git commit",
		"go build", "go run", "go test", "npm test", "npm install", "npm run", "pnpm run", "yarn run",
		"docker run", "podman run", "kubectl exec", "kubectl apply", "uv run":
		label, used = name+" "+args[1], 2
	}
	if used == 2 && args[1] == "run" && (name == "npm" || name == "pnpm" || name == "yarn") && len(args) > 2 {
		switch args[2] {
		case "dev", "build", "test", "start", "deploy":
			label, used = label+" "+args[2], 3
		}
	}
	if used < len(args) {
		label += " [redacted]"
	}
	return label
}

// Detection is advisory. Omitting unknown arguments, not finding every possible
// encoding, is what keeps them out of the audit log.
func InCommand(args []string, value []byte) bool {
	if len(value) == 0 || len(args) == 0 {
		return false
	}
	longest := 0
	for _, arg := range args {
		longest = max(longest, len(arg))
	}
	if len(value) > longest {
		return false
	}
	raw := string(value)
	for _, arg := range args {
		if strings.Contains(arg, raw) {
			return true
		}
		if strings.Contains(arg, "%") {
			if decoded, err := url.PathUnescape(arg); err == nil && strings.Contains(decoded, raw) {
				return true
			}
		}
		if strings.Contains(arg, "+") {
			if decoded, err := url.QueryUnescape(arg); err == nil && strings.Contains(decoded, raw) {
				return true
			}
		}
	}
	if base64.RawStdEncoding.EncodedLen(len(value)) > longest {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		encoded := enc.EncodeToString(value)
		for _, arg := range args {
			if strings.Contains(arg, encoded) {
				return true
			}
		}
	}
	return false
}
