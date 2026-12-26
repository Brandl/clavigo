package main

import (
	"os"
	"strings"
	"testing"
)

func TestDotenv(t *testing.T) {
	values, err := dotenv([]byte("# test\r\nKEY = 'abc$#'\r\nDB=\"a=b c\"\nA_2=bare==\n"))
	if err != nil || len(values) != 3 || string(values["KEY"]) != "abc$#" || string(values["DB"]) != "a=b c" || string(values["A_2"]) != "bare==" {
		t.Fatal("literal values changed")
	}
	for _, bad := range []string{"# empty", "MISSING", "EMPTY=", "X=''", "A=one\nA=two", "CLAVIGO_SOCKET=bad", "A=${HOME}", "A=\"$B\"", "A=$(false)", "A=foo#bar", "A='foo'#comment", "A='foo' extra", "A=\"unfinished", "A=\"x\ny\"", "A=\x00", "export A=b", "X=\\n", "../X=bad"} {
		if _, err := dotenv([]byte(bad)); err == nil || strings.Contains(err.Error(), bad) {
			t.Errorf("accepted or echoed %q", bad)
		}
	}
}

func TestDotenvComments(t *testing.T) {
	values, err := dotenv([]byte("A=one # comment\nB='two # literal'  # comment\nC=\"three#\"\t# comment"))
	if err != nil || string(values["A"]) != "one" || string(values["B"]) != "two # literal" || string(values["C"]) != "three#" {
		t.Fatal("comment confused with literal value")
	}
	for input, why := range map[string]string{"B=": "empty value", "A=other": "duplicate variable", "B='missing": "missing closing quote"} {
		_, err := dotenv([]byte("A=private\n" + input))
		if err == nil || !strings.Contains(err.Error(), "line 2: "+why) || strings.Contains(err.Error(), "private") {
			t.Fatalf("expected line and specific cause, got %v", err)
		}
	}
}

func TestProjectDiscovery(t *testing.T) {
	t.Chdir(t.TempDir())
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile("clavigo.toml", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("[env]\nKEY='a'\n[profiles.test]\nOTHER='b'\n")
	if err := os.Mkdir("app", 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir("app")
	p, err := projectRefs("test")
	if err != nil || len(p.refs) != 1 || p.refs["OTHER"] != "b" || p.inherit("KEY") || p.inherit("DATABASE_URL") || !p.inherit("PATH") {
		t.Fatal("profile inherited or lost variables")
	}
	p, err = projectRefs("")
	if err != nil || p.inherit("OTHER") || !p.inherit("EDITOR") {
		t.Fatal("wrong default environment")
	}
	if _, err := projectRefs("production"); err == nil {
		t.Fatal("missing profile fell back to default")
	}
	for _, bad := range []string{"[env]\nA='b'\nA='c'", "[env]\nA=1", "[env]\nA='b'\n[unknown]\nX='z'", ""} {
		write(bad)
		if _, err := projectRefs(""); err == nil {
			t.Fatal("invalid local file ignored")
		}
	}
	if err := os.Remove("clavigo.toml"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../clavigo.toml", "clavigo.toml"); err != nil {
		t.Fatal(err)
	}
	if _, err := projectRefs(""); err == nil {
		t.Fatal("followed symlink or fell back to parent")
	}
}
