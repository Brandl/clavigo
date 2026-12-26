package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func gatewayEnv(t *testing.T, edge *httptest.Server) []string {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "edge.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: edge.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return []string{"CLAVIGO_BROKER=" + edge.URL, "SSL_CERT_FILE=" + ca}
}

func machineFile(t *testing.T) (string, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bakery-builder"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(data)
	file := filepath.Join(t.TempDir(), "machine.pem")
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...)
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	return file, pool
}

func TestRemoteBoundary(t *testing.T) {
	binary := build(t)
	var calls atomic.Int32
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/broker/builds/runs" || r.Header.Get("Authorization") != "Bearer "+clientToken {
			t.Error("unexpected gateway request")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer edge.Close()
	fail := func(env []string, want string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = append(env, "CLAVIGO_CLIENT_TOKEN="+clientToken)
		out, err := cmd.Output()
		exit, failed := err.(*exec.ExitError)
		if !failed || len(out) != 0 || !strings.Contains(string(exit.Stderr), want) || !strings.Contains(string(exit.Stderr), "clavigo help agents") {
			t.Fatalf("expected %q for %v, got %v", want, args, err)
		}
	}
	for _, origin := range []string{"", "http://broker.example.com", "https://user@broker.example.com", edge.URL + "/path", edge.URL + "?", edge.URL + "#fragment"} {
		fail([]string{"CLAVIGO_BROKER=" + origin}, "HTTPS origin", "status")
	}
	env := gatewayEnv(t, edge)
	fail(append(env, "CLAVIGO_SOCKET="), "choose either", "status")
	for _, args := range [][]string{{"access", "review"}, {"unlock"}, {"server", "init"}, {"run", "--secret", "builds:TOKEN", "--", "true"}, {"secrets", "materialize", "builds", "/tmp/key"}} {
		fail(env, "API clients only", args...)
	}
	fail(env[:1:1], "certificate", "status")
	machine, _ := machineFile(t)
	fail(append(env, "CLAVIGO_MACHINE_FILE="+machine), "bearer not sent", "status")
	fail(append(env, "CLAVIGO_MACHINE_FILE="), "absolute PEM", "status")
	fail(env, "outcome unknown", "curl", "https://builds/runs")
	edge.Close()
	fail(env, "broker connection failed", "curl", "https://builds/runs")
	if calls.Load() != 1 {
		t.Fatalf("gateway received %d calls; want only the initial GET", calls.Load())
	}
}

func TestApplicationProxy(t *testing.T) {
	binary := build(t)
	dir := t.TempDir()
	const first = "fixture-build-key"
	const second = "fixture-report-key"
	const payload = `{"build":42}`
	var builds, reports atomic.Int32
	var rotated atomic.Bool
	report := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reports.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.RequestURI != "/v1/reports" || string(body) != payload || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+second {
			t.Error("unexpected report request")
		}
		w.Header().Set("Set-Cookie", "private=fixture")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		io.WriteString(w, `{"saved":true}`)
	}))
	defer report.Close()
	buildAPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		builds.Add(1)
		want := first
		if rotated.Load() {
			want += "-rotated"
		}
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+want || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Cookie") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("X-Forwarded-Host") != "" {
			t.Error("leaked caller headers or wrong upstream key")
		}
		switch r.RequestURI {
		case "/v1/builds":
			io.WriteString(w, "builds")
		case "/missing":
			w.Header().Set("Clavigo-Resource", "forged")
			http.Error(w, "private upstream error", 404)
		case "/redirect":
			http.Redirect(w, r, report.URL+"/v1/reports", http.StatusTemporaryRedirect)
		default:
			t.Error("unexpected upstream path")
		}
	}))
	defer buildAPI.Close()
	var certs []byte
	for _, server := range []*httptest.Server{buildAPI, report} {
		certs = append(certs, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})...)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, certs, 0600); err != nil {
		t.Fatal(err)
	}
	env := []string{"CLAVIGO_VAULT=" + filepath.Join(dir, "vault"), "CLAVIGO_KEY_FILE=" + filepath.Join(dir, "key")}
	admin := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("admin %v: %s", args, out)
		}
		return string(out)
	}
	admin("", "server", "init")
	admin(first, "secrets", "put", "builds")
	admin(second, "secrets", "put", "reports")
	admin("", "server", "resources", "add", "builds", "builds", "value", buildAPI.URL)
	admin("", "server", "resources", "add", "alternate", "reports", "value", buildAPI.URL)
	admin("", "server", "resources", "add", "reports", "reports", "value", report.URL)
	admin("", "access", "grant", "builds", "identity:worker", "--duration", "30m", "--allow", "GET /v1/builds")
	admin("", "access", "grant", "alternate", "identity:worker", "--duration", "30m", "--allow", "GET /v1/builds")
	d := startBroker(t, binary, "fixture-", []string{"builds", "reports", "alternate"}, append(env, "SSL_CERT_FILE="+ca, "CLAVIGO_PROXY_LISTEN=127.0.0.1:0", `CLAVIGO_CLIENTS={"worker":"local-test-client","observer":"second-client"}`, `CLAVIGO_CONTEXTS={"observer":{"projects":["bakery"]}}`)...)
	if d.proxy == "" {
		t.Fatal("missing proxy address")
	}
	// Terminate TLS separately from the broker, just as a private gateway would.
	proxy := &httputil.ReverseProxy{Transport: unixTransport(d.socket), Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme, r.Out.URL.Host = "http", "clavigo"
	}}
	machine, pool := machineFile(t)
	edge := httptest.NewUnstartedServer(proxy)
	edge.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	edge.StartTLS()
	defer edge.Close()
	remote := append(gatewayEnv(t, edge), "CLAVIGO_MACHINE_FILE="+machine)
	// Use a clean workstation with a saved connection for the final API calls.
	home := t.TempDir()
	identity := filepath.Join(home, "client")
	if err := os.WriteFile(identity, []byte(clientToken), 0600); err != nil {
		t.Fatal(err)
	}
	saved := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = []string{"HOME=" + home, remote[1]}
		return cmd
	}
	other, _ := machineFile(t)
	if saved("connect", edge.URL, identity).Run() == nil || saved("connect", edge.URL, identity, other).Run() == nil {
		t.Fatal("accepted bearer without enrolled certificate")
	}
	connect := func() *exec.Cmd { return saved("connect", edge.URL, identity, machine) }
	badTLS := connect()
	badTLS.Env = badTLS.Env[:1]
	if badTLS.Run() == nil {
		t.Fatal("connected to an untrusted broker")
	}
	if out, err := connect().CombinedOutput(); err != nil || !strings.Contains(string(out), "worker") {
		t.Fatalf("connect: %v: %s", err, out)
	}
	config := filepath.Join(home, ".clavigo", "connection.toml")
	data, err := os.ReadFile(config)
	if err != nil || strings.Contains(string(data), clientToken) || strings.Contains(string(data), "PRIVATE KEY") || !strings.Contains(string(data), machine) || !strings.Contains(string(data), edge.URL) {
		t.Fatal("expected only connection references")
	}
	if connect().Run() == nil || saved("init").Run() == nil {
		t.Fatal("replaced saved connection")
	}
	partial := saved("status")
	partial.Env = append(partial.Env, "CLAVIGO_BROKER="+edge.URL)
	if partial.Run() == nil {
		t.Fatal("explicit broker inherited saved token")
	}
	clientEnv := []string{"CLAVIGO_SOCKET=" + d.socket}
	curl := func(token, stdin, want string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"curl"}, args...)...)
		cmd.Env = append(clientEnv, "CLAVIGO_CLIENT_TOKEN="+token)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if exit, ok := err.(*exec.ExitError); ok && len(out) == 0 && (strings.HasPrefix(want, "broker:") || strings.HasPrefix(want, "upstream:")) && strings.HasPrefix(string(exit.Stderr), want) && strings.HasSuffix(string(exit.Stderr), "\nAgent guide: clavigo help agents\n") && !strings.Contains(string(exit.Stderr), "private upstream error") {
			return
		}
		if err != nil || string(out) != want {
			t.Fatalf("curl: %v, expected %q", err, want)
		}
	}
	host := strings.TrimPrefix(buildAPI.URL, "https://")
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(route, method, token, body string, status int, want string) {
		t.Helper()
		address := d.proxy + route
		if strings.HasPrefix(route, "/") {
			address = strings.TrimSuffix(d.proxy, "/broker/") + route
		}
		req, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Cookie", "private=client")
		req.Header.Set("X-API-Key", "caller")
		req.Header.Set("X-Forwarded-Host", "example.invalid")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != status || string(data) != want || resp.Header.Get("Location") != "" || resp.Header.Get("Set-Cookie") != "" {
			t.Fatalf("%s %s: unexpected response (status %d)", method, route, resp.StatusCode)
		}
	}
	for _, path := range []string{"sessions", "access", "approve/abc", "api/builds/v1/builds"} {
		send("/"+path, "GET", clientToken, "", 404, "")
	}
	send("builds/v1/builds", "GET", "", "", 401, "")
	send("unregistered.invalid/v1/builds", "GET", clientToken, "", 404, "")
	send("builds/v1/builds", "GET", "second-client", "", 403, "")
	send(host+"/v1/builds", "GET", clientToken, "", 409, "multiple eligible API bindings; use a resource alias\n")
	curl(clientToken, "", "broker: 409 Conflict", buildAPI.URL+"/v1/builds")
	curl("second-client", "", "broker: 403 Forbidden", buildAPI.URL+"/v1/builds")
	curl(clientToken, "", "broker: 404 Not Found", "https://unregistered.invalid/v1/builds")
	if builds.Load() != 0 || strings.Count(admin("", "access", "list", "--all"), `"remaining":1`) != 2 {
		t.Fatal("ambiguous route consumed a grant")
	}
	// The project sees only one of the two bindings for this same host.
	admin("", "access", "grant", "builds", "project:bakery", "--duration", "30m", "--allow", "GET /v1/builds")
	start, _ := http.NewRequestWithContext(t.Context(), "POST", "http://clavigo/sessions", strings.NewReader(`{"project":"bakery","duration":"1m"}`))
	start.Header.Set("Authorization", "Bearer second-client")
	session, err := unixTransport(d.socket).RoundTrip(start)
	if err != nil {
		t.Fatal(err)
	}
	token, err := io.ReadAll(session.Body)
	session.Body.Close()
	if err != nil || session.StatusCode != 200 {
		t.Fatal("could not start project session")
	}
	send(host+"/v1/builds", "GET", string(token), "", 200, "builds")
	send("builds/v1/builds", "GET", clientToken, "", 200, "builds")
	// The second resource must show its own destination and use its own key.
	cmd := saved("access", "request", "reports", "--uses", "3", "--allow", "POST /v1/reports")
	_, _, err = d.approvedCommand(t, cmd, func(link string) {
		body := d.review(t, link, "1\n5m\n3\nn\ngrant")
		if !strings.Contains(body, report.URL) || strings.Contains(body, buildAPI.URL) {
			t.Fatal("review used the wrong origin")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	url := report.URL + "/v1/reports"
	route := strings.TrimPrefix(url, "https://")
	curl(clientToken, "", "broker: 400 Bad Request", url, "--json", "not-json")
	curl(clientToken, "", `{"saved":true}`, url, "-d", payload)
	send(route, "POST", clientToken, payload, 201, `{"saved":true}`)
	if !regexp.MustCompile(`"resource":"reports"[^\n]*"remaining":1}`).MatchString(admin("", "access", "list", "--all")) {
		t.Fatal("expected one remaining use")
	}
	clientEnv = remote
	curl(clientToken, payload, `{"saved":true}`, "-X", "POST", "--json", "@-", url)
	curl(clientToken, "", "broker: 403 Forbidden; check clavigo access list\nTo request this operation: clavigo access request reports --allow 'POST /v1/reports'", url, "--json", payload)
	send(route, "POST", clientToken, payload, 403, "")
	var grant string
	uses := 0
	for line := range strings.Lines(admin("", "vault", "audit", "--action", "use", "--json")) {
		var event struct {
			Action, Object, Actor string
			Detail                struct {
				Method  string
				Version int
			}
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event.Action != "use" || !strings.HasPrefix(event.Object, "reports/") {
			continue
		}
		if event.Detail.Method != "POST" || event.Detail.Version != 1 || event.Actor != "worker" || grant != "" && grant != event.Object {
			t.Fatal("different audit identity or grant")
		}
		grant = event.Object
		uses++
	}
	if uses != 3 {
		t.Fatalf("got %d report uses", uses)
	}
	for _, args := range [][]string{
		{"http://builds/v1/builds"}, {"https://user@builds/v1/builds"},
		{url + "?a=1"}, {url + "#fragment"}, {url + "%2f"},
		{url, "-L"}, {url, "-H", "X-Test: demo"}, {url, url}, {url, "-X"},
		{url, "-d", payload, "--json", payload},
	} {
		bad := exec.CommandContext(t.Context(), binary, append([]string{"curl"}, args...)...)
		bad.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken}
		if out, err := bad.CombinedOutput(); err == nil || strings.Contains(string(out), "broker:") {
			t.Fatalf("invalid arguments not rejected locally: %v", args)
		}
	}
	admin("", "server", "resources", "remove", "alternate")
	admin(first+"-rotated", "secrets", "put", "builds")
	rotated.Store(true)
	admin("", "access", "grant", "builds", "identity:worker", "--duration", "30m", "--uses", "4", "--allow", "GET /v1/builds", "--allow", "GET /redirect", "--allow", "GET /missing")
	send(host+"/v1/builds", "GET", clientToken, "", 200, "builds")
	send("builds/redirect", "GET", clientToken, "", 307, "")
	curl(clientToken, "", "builds", buildAPI.URL+"/v1/builds")
	curl(clientToken, "", "upstream: 404 Not Found; use consumed", buildAPI.URL+"/missing")
	// The child must use the same gateway and a session, not the parent token.
	child := saved("run", "--session", "--", binary, "status", "--json")
	out, err := child.Output()
	var state struct{ Broker, Socket, Identity, Session string }
	if err != nil || json.Unmarshal(out, &state) != nil || state.Broker != edge.URL || state.Socket != "" || state.Identity != "worker" || state.Session == "" {
		t.Fatalf("remote session status: %v, %s", err, out)
	}
	if err := os.Chmod(machine, 0644); err != nil || saved("status").Run() == nil {
		t.Fatal("accepted insecure machine key permissions")
	}
	if err := os.Chmod(machine, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(identity, 0644); err != nil || saved("status").Run() == nil {
		t.Fatal("accepted insecure client token file")
	}
	if err := os.Remove(identity); err != nil || saved("status").Run() == nil {
		t.Fatal("missing token did not stop the client")
	}
	if err := os.WriteFile(config, []byte("not valid"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := saved("status").CombinedOutput(); err == nil || !strings.Contains(string(out), "connection.toml") {
		t.Fatal("broken connection did not fail closed")
	}
	if builds.Load() != 6 || reports.Load() != 3 {
		t.Fatal("unexpected upstream count")
	}
}
