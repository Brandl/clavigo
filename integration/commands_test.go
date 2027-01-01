package integration

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// Help must work before configuration or authentication, even on an offline
// machine. Obsolete spellings must not be interpreted as a different operation.
func TestCommandTree(t *testing.T) {
	bin := build(t)
	call := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = []string{"HOME=" + t.TempDir(), "CLAVIGO_BROKER=invalid"}
		return cmd.CombinedOutput()
	}
	tree := map[string]string{
		"init": "", "passwd": "", "connect": "", "scan": "", "import": "", "status": "", "unlock": "", "lock": "", "serve": "", "update": "", "audit": "", "borrow": "", "run": "", "shell": "", "curl": "",
		"secrets":  "list inspect set move history rollback delete restore consolidate",
		"keys":     "generate public rotate retire revoke sign verify",
		"access":   "list check request review grant revoke",
		"sessions": "list end", "machines": "approve list permissions revoke", "resources": "add list inspect remove", "vault": "backup restore activate check unattended",
	}
	overview, err := call("--help")
	if err != nil {
		t.Fatal(err)
	}
	for name, actions := range tree {
		if !bytes.Contains(overview, []byte("\n  "+name+" ")) {
			t.Errorf("missing from overview: %s", name)
		}
		for _, action := range append([]string{""}, strings.Fields(actions)...) {
			path := strings.TrimSpace(name + " " + action)
			output, err := call(append(strings.Fields(path), "--help")...)
			if err != nil || !bytes.Contains(output, []byte("clavigo "+path)) {
				t.Errorf("missing help: %s", path)
			}
		}
	}
	for _, path := range []string{"server init", "server start", "server machines", "server resources", "vault audit", "crypto sign", "secrets put", "secrets generate", "secrets import", "secrets check", "secrets scan", "secrets materialize", "access sessions"} {
		if _, err := call(append(strings.Fields(path), "--help")...); err == nil {
			t.Errorf("obsolete command still documented: %s", path)
		}
	}
}
