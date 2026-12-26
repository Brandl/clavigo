package credential

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	values := map[string][]byte{"A": []byte("sample-key"), "B": []byte("key-more"), "C": []byte("sample")}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"git", "push", "origin", "main"}, "git push origin main"},
		{[]string{"./my-custom-tool", "--verbose", "--password=unknown"}, "./my-custom-tool --verbose --password=unknown"},
		{[]string{"python", "backup.py", "--db", "production"}, "python backup.py --db production"},
		{[]string{"curl", "-H", "Authorization: Bearer sample-key", "https://example.com/data"}, `curl -H "Authorization: Bearer [redacted]" https://example.com/data`},
		{[]string{"sh", "-c", "echo sample-key-more:sample-key"}, `sh -c "echo [redacted]:[redacted]"`},
		{[]string{"test", "", "one\ntwo\x1b"}, `test "" "one\ntwo\x1b"`},
	} {
		if got := Command(CommandArgs("redacted", tc.args), values); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
	args := []string{"/tmp/custom", "--arg"}
	if Command(CommandArgs("executable", args), values) != "custom" || CommandArgs("off", args) != nil || CommandArgs("unknown", args) != nil {
		t.Fatal("wrong policy")
	}
	if Command([]string{strings.Repeat("x", MaxCommand+1)}, values) != "[command too large]" {
		t.Fatal("unsafe truncation")
	}
}

func TestInCommand(t *testing.T) {
	value := []byte("disposable/+?= test")
	for _, text := range []string{string(value), url.QueryEscape(string(value)), url.PathEscape(string(value)), base64.StdEncoding.EncodeToString(value), base64.RawURLEncoding.EncodeToString(value), "disposable%2f%2b%3f%3d%20test"} {
		args := []string{"custom", "--token=" + text + "&keep=ok"}
		if !InCommand(args, value) || Command(args, map[string][]byte{"A": value}) != "custom --token=[redacted]&keep=ok" {
			t.Error("missed embedded credential")
		}
	}
	if InCommand([]string{"git", "push"}, value) || InCommand([]string{"npm"}, nil) {
		t.Fatal("false positive")
	}
}
