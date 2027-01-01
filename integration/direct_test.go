package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/creack/pty"
)

func pairClient(t *testing.T, ctx context.Context, bin string, host []string, origin, ca, name string) []string {
	t.Helper()
	home := t.TempDir()
	env := []string{"HOME=" + home}
	cmd := exec.CommandContext(ctx, bin, "connect", origin, "--name", name)
	cmd.Env = append(env, "SSL_CERT_FILE="+ca)
	var out bytes.Buffer
	cmd.Stdout = &out
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	log := bufio.NewScanner(stderr)
	if !log.Scan() || log.Text() != "Machine: "+name || !log.Scan() {
		t.Fatalf("no pairing prompt: %s", log.Text())
	}
	fingerprint := log.Text()
	if !log.Scan() || !regexp.MustCompile(`^Pairing code: [0-9]{3}-[0-9]{3}$`).MatchString(log.Text()) {
		t.Fatal("missing code")
	}
	code := strings.TrimPrefix(log.Text(), "Pairing code: ")
	if _, err := os.Stat(filepath.Join(home, ".clavigo")); !os.IsNotExist(err) {
		t.Fatal("installed credentials before approval")
	}
	approve := func(env []string, code string) ([]byte, error) {
		admin := exec.CommandContext(ctx, bin, "machines", "approve", code)
		admin.Env = env
		return admin.CombinedOutput()
	}
	if _, err := approve(env, code); err == nil {
		t.Fatal("approved without vault authority")
	}
	if _, err := approve(host, "invalid"); err == nil {
		t.Fatal("approved invalid code")
	}
	if _, err := approve(host, code); err == nil {
		t.Fatal("approved without terminal review")
	}
	review := func(answer string) (string, error) {
		return runTerminal(t, bin, host, password, answer, "machines", "approve", code)
	}
	denied, err := review("deny")
	if err == nil || !strings.Contains(denied, fingerprint) || !strings.Contains(denied, "Machine: "+name) {
		t.Fatalf("missing identity before decision: %s", denied)
	}
	approval, err := review("pair")
	if err != nil || !strings.Contains(approval, fingerprint) || !strings.Contains(approval, name) {
		t.Fatalf("approve: %v: %s", err, approval)
	}
	if _, err := approve(host, code); err == nil {
		t.Fatal("approved code twice")
	}
	var diagnostics []string
	for log.Scan() {
		diagnostics = append(diagnostics, log.Text())
	}
	if err := cmd.Wait(); err != nil || !strings.Contains(out.String(), "as "+name+".") {
		t.Fatalf("pair: %v: %v", err, diagnostics)
	}
	for _, file := range []string{"machine.pem", "recipient.key", "authority.pin", "server.crt", "client", "connection.toml"} {
		info, err := os.Lstat(filepath.Join(home, ".clavigo", file))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("missing or exposed", file)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	file := func(name string) []byte { return read(filepath.Join(home, ".clavigo", name)) }
	if bytes.Equal(file("server.crt"), read(ca)) {
		t.Fatal("pinned the CA instead of the broker leaf")
	}
	public, rest := pem.Decode(file("machine.pem"))
	private, _ := pem.Decode(rest)
	db := read(strings.TrimPrefix(host[0], "CLAVIGO_VAULT="))
	if public == nil || private == nil || !bytes.Contains(db, public.Bytes) || bytes.Contains(db, private.Bytes) || bytes.Contains(db, file("client")) {
		t.Fatal("expected only the public leaf and bearer digest in the vault")
	}
	cert, err := x509.ParseCertificate(public.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := grant.MachineKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	secret := file("recipient.key")
	key, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), bound[:]) || bytes.Contains(db, secret) || bytes.Contains(private.Bytes, secret) {
		t.Fatal("recipient key missing, not independent or not bound to approved certificate")
	}
	// A new shell needs neither the CA bundle nor environment credentials.
	list := exec.CommandContext(ctx, bin, "access", "list", "--json")
	list.Env = env
	var initial struct {
		Context struct {
			Identity string `json:"identity"`
			Enrolled bool   `json:"enrolled"`
		} `json:"context"`
		Grants []json.RawMessage `json:"grants"`
	}
	data, err := list.Output()
	if err != nil || json.Unmarshal(data, &initial) != nil || !initial.Context.Enrolled || initial.Context.Identity != name || len(initial.Grants) != 0 {
		t.Fatalf("initial permissions: %v: %s", err, data)
	}
	return env
}

func directTLS(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rootPub, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Bakery Test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	pair := write("server.pem", append(cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})...))
	return pair, write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
}

func startDirect(t *testing.T, ctx context.Context, bin string, host []string, pair string, names ...string) string {
	t.Helper()
	origin, _ := startDirectAt(t, ctx, bin, host, pair, "127.0.0.1:0", names...)
	return origin
}

func startDirectAt(t *testing.T, ctx context.Context, bin string, host []string, pair, addr string, names ...string) (string, func()) {
	t.Helper()
	srv := exec.CommandContext(ctx, bin, append([]string{"serve"}, names...)...)
	srv.Env = append(host, "CLAVIGO_TLS_LISTEN="+addr, "CLAVIGO_TLS_FILE="+pair)
	if strings.Contains(strings.Join(host, "\n"), "CLAVIGO_KEY_FILE=") {
		withPassword(t, srv, password)
	}
	stderr, _ := srv.StderrPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() {
		if srv.ProcessState == nil {
			srv.Process.Kill()
			srv.Wait()
		}
	}
	t.Cleanup(stop)
	line, _ := bufio.NewReader(stderr).ReadString('\n')
	if !strings.HasPrefix(line, "Listening on ") {
		t.Fatal(line)
	}
	return "https://" + strings.TrimSpace(strings.TrimPrefix(line, "Listening on ")), stop
}

func TestPairedAPI(t *testing.T) {
	bin := buildForHTTPSFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/jobs" || r.Header.Get("Authorization") != "Bearer "+bearer {
			t.Error("wrong request or credential at upstream")
		}
		io.WriteString(w, "result")
	})
	dir := socketDir(t)
	host := []string{"CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + dir + "/key"}
	admin := func(input string, args ...string) { vaultCommand(t, bin, host, input, args...) }
	initService(t, bin, host)
	serviceOperator(t, host, dir)
	admin(bearer, "secrets", "set", "bakery/builds")
	admin("", "resources", "add", "builds", "--secret", "bakery/builds", "--field", "value", "--https", strings.TrimSuffix(endpoint, "/v1/models"))
	for _, subject := range []string{"global", "identity:store", "machine:store"} {
		admin("", "access", "grant", "builds", subject, "--allow", "GET /jobs")
	}
	pair, brokerCA := directTLS(t)
	url := startDirect(t, ctx, bin, append(host, ca, "CLAVIGO_OPERATOR_FILE="+dir+"/operator.json"), pair, "builds")
	store := pairClient(t, ctx, bin, host, url, brokerCA, "store")
	client := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = store
		return cmd
	}
	call := func() *exec.Cmd { return client("curl", "https://builds/jobs") }
	if out, err := call().CombinedOutput(); err == nil || !bytes.Contains(out, []byte("403")) || calls.Load() != 0 {
		t.Fatal("inherited an API permission", err, string(out))
	}
	d := deployment{binary: bin, socket: dir + "/broker.sock", key: bearer}
	_, msg, err := d.approvedCommand(t, client("access", "request", "builds", "--allow", "GET /jobs"), func(link string) {
		id := strings.TrimPrefix(link, "clavigo access review ")
		admin("", "machines", "permissions", "store", "--operator")
		text, err := answerTerminal(t, bin, store, password, func() string {
			admin("", "machines", "permissions", "store")
			return "grant"
		}, "access", "review", id)
		if err == nil || !strings.Contains(text, "self-confirmation") || !strings.Contains(text, "review invalid or expired") {
			t.Fatal("permission withdrawal did not stop approval", text)
		}
		if out, err := call().CombinedOutput(); err == nil || !bytes.Contains(out, []byte("403")) || calls.Load() != 0 {
			t.Fatal("withdrawn review authorized request")
		}
		admin("", "machines", "permissions", "store", "--operator")
		if text, err := runTerminal(t, bin, store, password, "grant", "access", "review", id); err != nil || !strings.Contains(text, "Access granted") {
			t.Fatal("fresh approval failed", text)
		}
	})
	if err != nil || calls.Load() != 0 {
		t.Fatal("separate API approval", err, msg)
	}
	if out, err := call().CombinedOutput(); err != nil || string(out) != "result" || calls.Load() != 1 {
		t.Fatal("approved call", err, string(out))
	}
	if call().Run() == nil || calls.Load() != 1 {
		t.Fatal("spent an inherited grant")
	}
	admin("", "machines", "revoke", "store")
	if call().Run() == nil || calls.Load() != 1 {
		t.Fatal("dispatch after revocation")
	}
}

func TestDirectVault(t *testing.T) {
	bin := build(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	write := func(name string, data []byte) {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	host := []string{"CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + dir + "/key"}
	run := func(env []string, ok bool, input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		if len(env) > 0 && strings.HasPrefix(env[0], "CLAVIGO_VAULT=") {
			withPassword(t, cmd, password)
		}
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("%s: %v: %s", args[0], err, out)
		}
		return string(out)
	}
	initService(t, bin, host)
	pair, ca := directTLS(t)
	url := startDirect(t, ctx, bin, host, pair)
	clean := []string{"HOME=" + t.TempDir()}
	run(clean, false, "", "connect", url, "--name", "store") // untrusted server
	run(append(clean, "SSL_CERT_FILE="+ca), false, "", "connect", strings.Replace(url, "127.0.0.1", "localhost", 1), "--name", "store")
	store := pairClient(t, ctx, bin, host, url, ca, "store")
	stock := pairClient(t, ctx, bin, host, url, ca, "stock")
	run(store, false, "", "connect", url, "--name", "other")
	run(store, false, "", "secrets", "list")
	run(store, false, "", "audit")
	run(store, false, "", "machines", "approve", "482-719")
	run(store, false, "", "keys", "generate", "bakery/demo", "--type", "ed25519")
	run(store, false, "", "keys", "public", "bakery/demo")
	// A second, valid machine key cannot present the first machine's bearer.
	files := func(env []string) string { return strings.TrimPrefix(env[0], "HOME=") + "/.clavigo/" }
	run([]string{"CLAVIGO_BROKER=" + url, "CLAVIGO_CLIENT_TOKEN_FILE=" + files(store) + "client", "CLAVIGO_MACHINE_FILE=" + files(stock) + "machine.pem", "CLAVIGO_SERVER_CERT=" + files(store) + "server.crt"}, false, "", "status")
	operatorCount := func(want int) {
		t.Helper()
		list := run(host, true, "", "machines", "list")
		if strings.Count(list, `"operator":1`) != want {
			t.Fatal("unexpected operator permission", list)
		}
	}
	operatorCount(0)
	run(store, false, "", "machines", "permissions", "store", "--operator")
	run(host, true, "", "machines", "permissions", "store", "--operator")
	operatorCount(1)
	run(store, false, "", "audit")
	run(store, false, "", "secrets", "list")
	run(store, false, "", "machines", "permissions", "stock", "--operator")
	run(host, true, "", "machines", "permissions", "store", "--manage", "shared", "--audit")
	operatorCount(0)
	run(host, true, "", "machines", "permissions", "stock", "--operator")
	operatorCount(1)
	write(".env", []byte("KEY=sample-old\n"))
	run(store, true, "", "import", "shared/shipping", ".env")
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
		withPassword(t, cmd, password)
		tty, err := pty.Start(cmd)
		if err != nil {
			t.Fatal(err)
		}
		defer tty.Close()
		tty.WriteString(decision + "\n")
		io.Copy(io.Discard, tty) // Drain terminal output before waiting on macOS.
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
	run(store, true, "temporary", "secrets", "set", path)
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
	if strings.Contains(check, "certificate expires") || strings.Count(check, "permanent unlimited project grant") != 2 {
		t.Fatal("missing authority warnings")
	}
	metadata := run(store, true, "", "secrets", "inspect", path, "--json")
	if !strings.Contains(metadata, `"following_grants":2`) || !strings.Contains(metadata, `"pinned_grants":0`) || !strings.Contains(metadata, `"last_project_disclosure"`) {
		t.Fatal("wrong rotation impact")
	}
	run(store, true, "sample-new", "secrets", "set", path)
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
	audit := run(store, true, "", "audit", "--identity", "stock", "--action", "disclose", "--since", "1h", "--json")
	if strings.Count(audit, `"action":"disclose"`) != 3 || strings.Contains(audit, "sample-") {
		t.Fatal("unexpected disclosure history")
	}
	run(stock, false, "", "audit")
	run(stock, false, "", "audit", "--summary", "--json")
	summary := run(store, true, "", "audit", "--identity", "stock", "--summary", "--json")
	if !strings.Contains(summary, `"kind":"borrow"`) || !strings.Contains(summary, `"secret_id":`) || strings.Contains(summary, "sample-") || strings.Contains(summary, `"command":`) {
		t.Fatal("wrong remote incident summary")
	}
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
	for _, group := range [][]string{{"machines", "list"}, {"access", "list", "--all"}} {
		if run(recovery, true, "", group...) != "" {
			t.Fatal("authority survived restore")
		}
	}
	run(host, true, "", "machines", "permissions", "store")
	run(store, false, "", "secrets", "list")
	run(store, false, "", "audit")
	run(host, true, "", "machines", "revoke", "stock")
	operatorCount(0)
	run(host, false, "", "machines", "permissions", "stock", "--operator")
	run(append(clean, "SSL_CERT_FILE="+ca), false, "", "connect", url, "--name", "stock")
	run(stock, false, "", "status")
	launch(stock, false, "sample-new")
}
