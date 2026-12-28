package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersonalProject(t *testing.T) {
	binary, home := build(t), t.TempDir()
	env := []string{"HOME=" + home, "PATH=/usr/bin:/bin", "SHIPPING_KEY=stale"}
	admin := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(input)
		out, err := withPassword(t, cmd, password).Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return string(out)
	}
	for _, args := range [][]string{{"import"}, {"import", ".env"}, {"import", "--prefix", "other", ".env"}, {"import", "--help"}} {
		cmd := exec.Command(binary, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if (err == nil) != (args[len(args)-1] == "--help") || !strings.Contains(string(out), "clavigo import PREFIX FILE") {
			t.Fatalf("unexpected import usage: %v: %s", args, out)
		}
	}
	admin("", "init")
	t.Chdir(t.TempDir())
	write := func(file, data string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) string {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	mkdir := func(dir string) {
		t.Helper()
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("checkout")
	t.Chdir("checkout")
	const source = "SHIPPING_KEY='disposable-one'\nPOSTGRES_Password=disposable-db # local only\n"
	write(".env", source)
	terminal := func(decision string, success bool, args ...string) string {
		t.Helper()
		out, err := runTerminal(t, binary, env, password, decision, args...)
		if (err == nil) != success || strings.Contains(out, "disposable-") {
			t.Fatalf("%s: unexpected status or credential exposure: %v", args[0], err)
		}
		return out
	}
	const prefix = "machineA/backup"
	const shipping = prefix + "/SHIPPING_KEY"
	terminal("", true, "import", prefix, ".env")
	manifest := read("clavigo.toml")
	if read(".env") != source || strings.Contains(manifest, "disposable-") || !strings.Contains(manifest, shipping) || !strings.Contains(manifest, "machineA/backup/POSTGRES_Password") {
		t.Fatal("wrong import output")
	}
	// A prefix may hold its own value. Match whole segments, case-sensitively.
	for _, path := range []string{prefix, "machineA/backup2/other", "machinea/backup/other"} {
		admin("disposable-sibling", "secrets", "set", path)
	}
	list := admin("", "secrets", "list", prefix, "--json")
	if strings.Count(list, `"path":`) != 3 || strings.Contains(list, "/other") || !strings.Contains(list, "machineA/backup/POSTGRES_Password") {
		t.Fatal("prefix listing omitted a secret or crossed a case or path boundary")
	}
	importAgain := exec.Command(binary, "import", "other", ".env")
	importAgain.Env = env
	if out, err := importAgain.CombinedOutput(); err == nil || !strings.Contains(string(out), "never replaces") || read("clavigo.toml") != manifest {
		t.Fatal("existing manifest not protected")
	}
	if err := os.Remove(".env"); err != nil {
		t.Fatal(err)
	}
	env = append(env, "POSTGRES_Password=disposable-production", "DATABASE_URL=disposable-undeclared", "PROD_ONLY=disposable-prod", "EDITOR=ordinary", "LANG=disposable-other-profile")
	write("clavigo.toml", manifest+"\n[profiles.production]\nPROD_ONLY='production/only'\n")
	mkdir("src")
	t.Chdir("src")
	write("shipping.sh", `set -eu
[ "$SHIPPING_KEY" = disposable-one ]
[ "$POSTGRES_Password" = disposable-db ]
[ -z "${CLAVIGO_VAULT+x}${CLAVIGO_KEY_FILE+x}${PROD_ONLY+x}" ]
[ "$EDITOR" = ordinary ]
echo delivered`)
	if out, err := runTerminal(t, binary, env, "incorrect test passphrase", "disclose", "run", "--", "sh", "shipping.sh"); err == nil || strings.Contains(out, "SHIPPING_KEY") || strings.Contains(out, "delivered") {
		t.Fatal("wrong password reached review or execution")
	}
	for _, decision := range []string{"deny", ""} {
		out := terminal(decision, false, "run", "--", "sh", "shipping.sh")
		if !strings.Contains(out, "disclosure cancelled") || strings.Contains(out, "delivered") {
			t.Fatal("denial failed")
		}
	}
	out := terminal("disclose", true, "run", "--", "sh", "shipping.sh")
	if !strings.Contains(out, "One launch. Decide before:") || !strings.Contains(out, "delivered") || !strings.Contains(out, shipping) || !strings.Contains(out, "version 1") {
		t.Fatal("missing delivery or review")
	}
	admin("disposable-two", "secrets", "set", shipping)
	write("clavigo.toml", "[env]\nPOSTGRES_Password='production/db'\n[profiles.production]\nLANG='production/lang'\n[profiles.test]\nSHIPPING_KEY = 'machineA/backup/SHIPPING_KEY'\n")
	write("labels.sh", `set -eu
[ "$SHIPPING_KEY" = disposable-two ]
[ -n "$HOME" ] && [ -n "$PATH" ]
[ -z "${POSTGRES_Password+x}${DATABASE_URL+x}${PROD_ONLY+x}${EDITOR+x}${LANG+x}" ]`)
	policy := filepath.Join(home, ".clavigo", "audit.toml")
	write(policy, `commands = "redacted"`)
	out = terminal("disclose", true, "run", "--profile", "test", "--", "sh", "labels.sh", "--token=disposable-two", "unmanaged-test-input")
	if !strings.Contains(out, "supplied credential may be in command arguments") {
		t.Fatal("missing exposure warning")
	}
	if !strings.Contains(out, "version 2") || !strings.Contains(out, "minimal shell environment") {
		t.Fatal("shared path did not follow rotation")
	}
	text := admin("", "audit")
	if !strings.Contains(text, "TIME (UTC)") || strings.Count(text, "disclose") != 3 || strings.Count(text, "deny") != 1 {
		t.Fatal("wrong disclosure or denial audit count")
	}
	log := admin("", "audit", "--action", "disclose", "--json")
	if strings.Count(log, `"command":"sh"`) != 2 || strings.Count(log, `"command":"sh labels.sh --token=[redacted] unmanaged-test-input"`) != 1 || strings.Count(log, `"credential_in_argv":true`) != 1 {
		t.Fatal("wrong command context")
	}
	if strings.Contains(log, "disposable-") || strings.Contains(log, "shipping.sh") || strings.Contains(log, home) {
		t.Fatal("audit leaked launch input")
	}
	selected := admin("", "audit", "--action", "disclose", "--secret", shipping, "--json")
	if strings.Count(selected, "\n") != 2 || strings.Count(selected, `"command":`) != 2 || strings.Contains(selected, "disposable-") {
		t.Fatal("wrong per-secret launch history or lost encrypted context")
	}
	if admin("", "audit", "--action", "disclose", "--secret", prefix, "--json") != "" {
		t.Fatal("secret audit treated exact path as prefix")
	}
	launches := map[string]int{}
	var last int
	for line := range strings.Lines(log) {
		var e struct {
			Seq    int
			Action string
			Detail struct {
				Mode, Launch string
				Version      int
			}
		}
		if json.Unmarshal([]byte(line), &e) != nil || e.Action != "disclose" || e.Seq <= last || e.Detail.Mode != "borrow" || e.Detail.Launch == "" || e.Detail.Version < 1 {
			t.Fatal("invalid disclosure event")
		}
		last = e.Seq
		launches[e.Detail.Launch]++
	}
	if len(launches) != 2 || strings.Count(log, "\n") != 3 {
		t.Fatal("lost launch grouping")
	}
	write(policy, `commands = "off"`)
	out = terminal("disclose", true, "run", "--profile", "test", "--", "sh", "labels.sh", "disposable-two")
	if !strings.Contains(out, "supplied credential may be in command arguments") {
		t.Fatal("turning logging off also stopped warnings")
	}
	log = admin("", "audit", "--action", "disclose", "--json")
	if strings.Count(log, `"command":`) != 3 || strings.Count(log, `"credential_in_argv"`) != 1 || strings.Count(log, "\n") != 4 {
		t.Fatal("off should omit command context, not the event")
	}
	for _, setting := range []string{"CLAVIGO_SOCKET=/no-socket", "CLAVIGO_CLIENT_TOKEN=wrong", "CLAVIGO_PASSWORD_FD=3"} {
		cmd := exec.Command(binary, "run", "--profile", "test", "--", "true")
		cmd.Env = append(env, setting)
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "project") {
			t.Fatal("accepted explicit authority or password descriptor")
		}
	}
	mkdir("conflict")
	t.Chdir("conflict")
	write(".env", "A_NEW=first\nSHIPPING_KEY=last\n")
	if out := terminal("", false, "import", prefix, ".env"); !strings.Contains(out, "already exists") {
		t.Fatal("wrong import failure")
	}
	admin("", "secrets", "delete", shipping)
	terminal("", false, "import", prefix, ".env")
	if _, err := os.Stat("clavigo.toml"); !os.IsNotExist(err) || strings.Contains(admin("", "secrets", "list"), "A_NEW") {
		t.Fatal("partial import")
	}
	if raw := read(filepath.Join(home, ".clavigo", "vault.db")); strings.Contains(raw, "disposable-") || strings.Contains(raw, "unmanaged-test-input") {
		t.Fatal("plaintext in database")
	}
}
