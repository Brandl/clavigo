package integration

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

func TestDirectVault(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	t.Chdir(dir)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pin := write("server.crt", cert)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	pair := write("server.pem", append(cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})...))
	host := []string{"CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + dir + "/key"}
	run := func(env []string, ok bool, input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("%s: %v: %s", args[0], err, out)
		}
		return string(out)
	}
	run(host, true, "", "server", "init")
	enroll := func(name string, flags ...string) string {
		machine, _ := machineFile(t)
		data, _ := os.ReadFile(machine)
		block, _ := pem.Decode(data)
		run(host, true, "", append([]string{"server", "machines", "enroll", name, write(name+".crt", pem.EncodeToMemory(block))}, flags...)...)
		return machine
	}
	a := enroll("store", "--manage", "shared", "--audit")
	b := enroll("stock")
	srv := exec.CommandContext(ctx, bin, "server", "start")
	srv.Env = append(host, "CLAVIGO_TLS_LISTEN=127.0.0.1:0", "CLAVIGO_TLS_FILE="+pair, `CLAVIGO_CLIENTS={"store":"store-fixture","stock":"stock-fixture"}`)
	stderr, _ := srv.StderrPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); srv.Wait() }()
	line, _ := bufio.NewReader(stderr).ReadString('\n')
	if !strings.HasPrefix(line, "Listening on ") {
		t.Fatal(line)
	}
	url := "https://" + strings.TrimSpace(strings.TrimPrefix(line, "Listening on "))
	connect := func(name, machine string, ok bool) []string {
		env := []string{"HOME=" + t.TempDir()}
		run(env, ok, "", "connect", url, write(name+".token", []byte(name+"-fixture")), machine, pin)
		return env
	}
	connect("stock", a, false)
	store := connect("store", a, true)
	stock := connect("stock", b, true)
	write(".env", []byte("KEY=sample-old\n"))
	run(store, true, "", "secrets", "import", "shared/shipping", ".env")
	if err := os.Remove(".env"); err != nil {
		t.Fatal(err)
	}
	path := "shared/shipping/KEY"
	run(stock, false, "", "secrets", "list")
	run(store, false, "", "secrets", "move", path, "shared2/KEY")
	if !strings.Contains(run(store, true, "", "secrets", "list"), path) {
		t.Fatal("missing import")
	}
	launch := func(env []string, ok bool, want string) {
		t.Helper()
		out := run(env, ok, want+"\n", "run", "--", "/bin/sh", "-c", `read expected && test "$KEY" = "$expected" && echo launched`)
		if strings.Contains(out, "launched") != ok {
			t.Fatal("unexpected child execution")
		}
	}
	approve := func(name, decision string, opts ...string) {
		t.Helper()
		args := append([]string{"access", "grant", "--borrow", name, dir}, opts...)
		cmd := exec.CommandContext(ctx, bin, append(args, "KEY="+path)...)
		cmd.Env = host
		tty, err := pty.Start(cmd)
		if err != nil {
			t.Fatal(err)
		}
		defer tty.Close()
		tty.WriteString(decision + "\n")
		err = cmd.Wait()
		if (err == nil) != (decision == "disclose") {
			t.Fatal("review", err)
		}
	}
	approve("stock", "deny")
	launch(stock, false, "sample-old")
	approve("stock", "disclose")
	write("clavigo.toml", []byte("[env]\nOTHER = 'shared/shipping/KEY'\n"))
	launch(stock, false, "sample-old")
	write("clavigo.toml", []byte("[env]\nKEY = 'shared/shipping/KEY'\n"))
	launch(stock, true, "sample-old")
	launch(stock, false, "sample-old")
	approve("stock", "disclose")
	run(store, true, "temporary", "secrets", "put", path)
	launch(stock, false, "temporary")
	run(store, true, "", "secrets", "rollback", path, "1")
	launch(stock, false, "sample-old")
	for _, name := range []string{"store", "stock"} {
		approve(name, "disclose", "--duration", "permanent", "--uses", "unlimited", "--follow-rotation")
	}
	for _, env := range [][]string{store, stock} {
		launch(env, true, "sample-old")
	}
	check := run(host, true, "", "vault", "check")
	if strings.Count(check, "certificate expires") != 2 || strings.Count(check, "permanent unlimited project grant") != 2 {
		t.Fatal("missing authority warnings")
	}
	metadata := run(store, true, "", "secrets", "inspect", path, "--json")
	if !strings.Contains(metadata, `"following_grants":2`) || !strings.Contains(metadata, `"pinned_grants":0`) || !strings.Contains(metadata, `"last_project_disclosure"`) {
		t.Fatal("wrong rotation impact")
	}
	run(store, true, "sample-new", "secrets", "put", path)
	for _, env := range [][]string{store, stock} {
		launch(env, true, "sample-new")
	}
	// A child cannot use the permanent machine grant. Hold it open for a
	// separate operator decision, then verify end-of-session cleanup.
	child := exec.CommandContext(ctx, bin, "run", "--session", "--isolated", "--", "/bin/sh", "-c", `
 "$1" run -- /bin/true && exit 1
 "$1" secrets list && exit 1
 "$1" status --json || exit 1
 read ready || exit 1
 "$1" run -- /bin/sh -c 'read expected && test "$KEY" = "$expected"'`, "session", bin)
	child.Env = store
	stdin, _ := child.StdinPipe()
	stdout, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Session string `json:"session"`
	}
	if err := json.NewDecoder(stdout).Decode(&status); err != nil || status.Session == "" {
		t.Fatal("isolated session", err)
	}
	approve("store", "disclose", "--session", status.Session, "--uses", "unlimited")
	stdin.Write([]byte("start\nsample-new\n"))
	stdin.Close()
	if err := child.Wait(); err != nil {
		t.Fatal("session handoff", err)
	}
	if strings.Contains(run(host, true, "", "access", "list", "--all"), status.Session) {
		t.Fatal("session grant survived cleanup")
	}
	audit := run(store, true, "", "vault", "audit", "--identity", "stock", "--action", "disclose", "--since", "1h", "--json")
	if strings.Count(audit, `"action":"disclose"`) != 3 || strings.Contains(audit, "sample-") {
		t.Fatal("unexpected disclosure history")
	}
	run(stock, false, "", "vault", "audit")
	var access struct {
		Grants []struct {
			ID string `json:"id"`
		} `json:"grants"`
	}
	if json.Unmarshal([]byte(run(stock, true, "", "access", "list", "--json")), &access) != nil || len(access.Grants) != 1 {
		t.Fatal("expected a live project grant")
	}
	run(host, true, "", "access", "revoke", access.Grants[0].ID)
	launch(stock, false, "sample-new")
	snapshot := filepath.Join(dir, "snapshot")
	run(host, true, "", "vault", "backup", snapshot)
	recovery := []string{"CLAVIGO_VAULT=" + dir + "/restored.db", host[1]}
	run(recovery, true, "", "vault", "restore", snapshot)
	for _, group := range [][]string{{"server", "machines", "list"}, {"access", "list", "--all"}} {
		if run(recovery, true, "", group...) != "" {
			t.Fatal("authority survived restore")
		}
	}
	run(host, true, "", "server", "machines", "revoke", "stock")
	run(stock, false, "", "status")
	launch(stock, false, "sample-new")
}
