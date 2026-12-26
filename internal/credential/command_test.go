package credential

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestCommandClassification(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"/usr/bin/npm", "run", "dev"}, "npm run dev"},
		{[]string{"npm", "run", "private-task"}, "npm run [redacted]"},
		{[]string{"git", "push", "origin", "main"}, "git push [redacted]"},
		{[]string{"curl", "-H", "Authorization: Bearer disposable", "https://example.com"}, "curl [redacted]"},
		{[]string{"sh", "-c", "echo private-script"}, "sh -c [redacted]"},
		{[]string{"/tmp/private-name", "--password=test"}, "[other]"},
		{[]string{"python3", "postgres://name:password@example.com"}, "python3 [redacted]"},
	} {
		label := Command("redacted", tc.args)
		if label != tc.want || Command("redacted", strings.Fields(label)) != label {
			t.Errorf("unexpected or unstable label %q", label)
		}
		if Command("off", tc.args) != "" || strings.Contains(Command("executable", tc.args), " ") {
			t.Fatal("unexpected argument logging")
		}
	}
	if Command("undefined", []string{"npm"}) != "" {
		t.Fatal("unknown policy must not emit anything")
	}
}

func TestInCommand(t *testing.T) {
	value := []byte("disposable/+?= test")
	for _, text := range []string{string(value), url.QueryEscape(string(value)), url.PathEscape(string(value)), base64.StdEncoding.EncodeToString(value), base64.RawURLEncoding.EncodeToString(value)} {
		if !InCommand([]string{"sh", "-c", "test --token=" + text + "; exit"}, value) {
			t.Error("missed embedded credential")
		}
	}
	if InCommand([]string{"git", "push"}, value) || InCommand([]string{"npm"}, nil) {
		t.Fatal("false positive")
	}
}
