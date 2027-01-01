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
	apps := []string{"store", "inventory", "delivery", "checkout", "tracking"}
	for _, name := range apps {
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
		cmd := exec.CommandContext(t.Context(), bin, args...)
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
	group := []string{"secrets", "consolidate", "shared/shipping", "store", "store/.env", "SHIPPING_KEY", "inventory", "inventory/.env", "TOKEN"}
	offline(true, group...)
	if _, err := os.Stat("store/clavigo.toml"); !os.IsNotExist(err) {
		t.Fatal("preview wrote a manifest")
	}
	for _, name := range apps[2:] {
		write(name+"/.env", "TOKEN=fixture-one\nDATABASE=fixture-"+name+"\n")
	}
	for _, name := range apps {
		write(name+"/verify", `test "${SHIPPING_KEY:-$TOKEN}" = "fixture-$1" && test "$DATABASE" = "fixture-$2" && echo verified`)
	}
	interactive := []string{"secrets", "consolidate", "shared/shipping", "--within", "."}
	answers := "1\ncheckout\ndelivery\ninventory\nstore\ntracking"
	preview, err := runTerminal(t, bin, env, "", answers, interactive...)
	if err != nil || strings.Count(preview, "shared/shipping") != 5 || strings.Contains(preview, "fixture-") {
		t.Fatal("wrong interactive preview", err)
	}
	if _, err := runTerminal(t, bin, env, "", answers+"\ndeny", append(interactive, "--apply")...); err == nil {
		t.Fatal("accepted cancelled import")
	}
	for _, app := range apps {
		if _, err := os.Stat(app + "/clavigo.toml"); !os.IsNotExist(err) {
			t.Fatal("preview or denial wrote files")
		}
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
	for _, name := range apps[2:] {
		group = append(group, name, name+"/.env", "TOKEN")
	}
	admin("", "init")
	// The final destination appears after preview but before authorization.
	// Abort the entire plan, preserving the user's new file and the vault.
	last := apps[len(apps)-1] + "/clavigo.toml"
	const existing = "[env]\nLOCAL='keep/local'\n"
	out, err := terminalAtPrompt(t, bin, env, password, func() { write(last, existing) }, func() string { return "deny" }, append(group, "--apply")...)
	if err == nil || !strings.Contains(out, "preview again") || read(last) != existing || strings.Contains(out, "fixture-") {
		t.Fatal("late destination conflict not handled safely")
	}
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	for _, app := range apps {
		if _, err := os.Lstat(app + "/clavigo.toml"); !os.IsNotExist(err) {
			t.Fatal("late conflict left a partial migration")
		}
	}
	terminal("", append(group, "--apply")...)
	if report := terminal("", "scan", ".", "--compare", "--json"); strings.Count(report, "vault_matches") != 2*len(apps) {
		t.Fatal("wrong vault matches")
	}
	if report := terminal("", "secrets", "inspect", "shared/shipping", "--within", "."); strings.Count(report, "-> \"shared/shipping\"") != len(apps) {
		t.Fatal("missing dependencies")
	}
	for _, app := range apps {
		if err := os.Remove(app + "/.env"); err != nil {
			t.Fatal(err)
		}
	}
	for _, version := range []string{"one", "two"} {
		if version == "two" {
			admin("fixture-two", "secrets", "set", "shared/shipping")
		}
		for _, app := range apps {
			t.Chdir(filepath.Join(root, app))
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
	terminal("", profile...)
	if !strings.HasPrefix(read("clavigo.toml"), original) {
		t.Fatal("profile replaced content")
	}
	offline(false, append(profile, "--preview")...)
	if !strings.Contains(terminal("", "scan", ".", "--compare"), "missing or deleted") {
		t.Fatal("missing stale reference")
	}
}
