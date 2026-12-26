package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsolidation(t *testing.T) {
	bin, root, home := build(t), t.TempDir(), t.TempDir()
	t.Chdir(root)
	env := []string{"HOME=" + home}
	write := func(file, text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(file string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, name := range []string{"store", "inventory"} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("store/.env", "SHIPPING_KEY=fixture-one\nDATABASE=fixture-store\n")
	write("inventory/.env", "TOKEN=fixture-one\nDATABASE=fixture-inventory\n")
	write("store/.env.bad", "TOKEN=${fixture-invalid}\n")
	if err := os.Symlink("store/.env", ".env.link"); err != nil {
		t.Fatal(err)
	}
	offline := func(ok bool, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"secrets"}, args...)...)
		cmd.Env = []string{"HOME=" + home, "CLAVIGO_BROKER=invalid"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok || strings.Contains(string(out), "fixture-") {
			t.Fatal("unexpected offline result", args[0], err)
		}
		return string(out)
	}
	report := offline(true, "scan", ".", "--json")
	for _, word := range []string{"duplicate_group", "conflict", "skipped symlink", "unsupported"} {
		if !strings.Contains(report, word) {
			t.Fatal("missing finding", word)
		}
	}
	group := []string{"consolidate", "shared/shipping", "store", "store/.env", "SHIPPING_KEY", "inventory", "inventory/.env", "TOKEN"}
	offline(true, group...)
	if _, err := os.Stat("store/clavigo.toml"); !os.IsNotExist(err) {
		t.Fatal("preview wrote a manifest")
	}
	mismatch := append([]string{}, group...)
	mismatch[len(mismatch)-1] = "DATABASE"
	offline(false, mismatch...)
	admin := func(input string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(input)
		if err := withPassword(t, cmd, password).Run(); err != nil {
			t.Fatal(args[0], err)
		}
	}
	terminal := func(decision string, args ...string) string {
		t.Helper()
		out, err := runTerminal(t, bin, env, password, decision, args...)
		if err != nil || strings.Contains(out, "fixture-") {
			t.Fatal("terminal failed or exposed values", args[0], err)
		}
		return out
	}
	admin("", "init")
	terminal("", append(append([]string{"secrets"}, group...), "--apply")...)
	if report := terminal("", "secrets", "check", ".", "--json"); strings.Count(report, "vault_matches") != 4 {
		t.Fatal("wrong vault matches")
	}
	if report := terminal("", "secrets", "inspect", "shared/shipping", "--within", "."); strings.Count(report, "-> \"shared/shipping\"") != 2 {
		t.Fatal("missing dependencies")
	}
	for _, app := range []string{"store", "inventory"} {
		if err := os.Remove(app + "/.env"); err != nil {
			t.Fatal(err)
		}
	}
	for _, version := range []string{"one", "two"} {
		if version == "two" {
			admin("fixture-two", "secrets", "put", "shared/shipping")
		}
		for _, app := range []string{"store", "inventory"} {
			t.Chdir(filepath.Join(root, app))
			write("verify", `test "${SHIPPING_KEY:-$TOKEN}" = "fixture-$1" && test "$DATABASE" = "fixture-$2" && echo verified`)
			if !strings.Contains(terminal("disclose", "run", "--", "/bin/sh", "verify", version, app), "verified") {
				t.Fatal("application mismatch")
			}
			t.Chdir(root)
		}
	}
	t.Chdir("store")
	original := read("clavigo.toml") + "\n# retain this\n[profiles.stage]\nDATABASE='missing/path'\n"
	write("clavigo.toml", original)
	write(".env.test", "DATABASE=fixture-test\n")
	profile := []string{"import", "store/test", ".env.test", "--profile", "test"}
	offline(true, append(profile, "--preview")...)
	if read("clavigo.toml") != original {
		t.Fatal("preview changed manifest")
	}
	terminal("", append([]string{"secrets"}, profile...)...)
	if !strings.HasPrefix(read("clavigo.toml"), original) {
		t.Fatal("profile replaced content")
	}
	offline(false, append(profile, "--preview")...)
	if !strings.Contains(terminal("", "secrets", "check", "."), "missing or deleted") {
		t.Fatal("missing stale reference")
	}
}
