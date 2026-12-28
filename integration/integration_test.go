package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var candidate = flag.String("candidate", "", "absolute path to a prebuilt Linux binary for the isolated container suite")
var live = flag.Bool("live-openai", false, "list models using CLAVIGO_TEST_OPENAI_KEY")

const (
	clientToken = "local-test-client"
	password    = "test operator password"
	bearer      = "disposable-upstream-token"
	models      = `{"object":"list","data":[{"id":"fixture"}]}`
)

type deployment struct {
	binary, socket, key, proxy string
	stop                       func()
}

func buildForHTTPSFixture(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" {
		return build(t, "-overlay=testdata/macos.json")
	}
	return build(t)
}

func build(t *testing.T, flags ...string) string {
	t.Helper()
	if *candidate != "" {
		if runtime.GOOS != "linux" || !filepath.IsAbs(*candidate) || len(flags) != 0 || *live {
			t.Fatal("candidate tests require an absolute Linux binary, no overlays or live credentials")
		}
		return *candidate
	}
	binary := filepath.Join(t.TempDir(), "clavigo")
	args := append([]string{"build", "-o", binary}, flags...)
	cmd := exec.Command("go", append(args, "..")...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	return binary
}

func vaultCommand(t *testing.T, binary string, env []string, input string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), binary, args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(input)
	if err := cmd.Run(); err != nil {
		t.Fatalf("vault setup %s: %v", args[0], err)
	}
}

func serviceKey(t *testing.T, env []string) string {
	t.Helper()
	for _, s := range env {
		if path, ok := strings.CutPrefix(s, "CLAVIGO_KEY_FILE="); ok {
			return path
		}
	}
	t.Fatal("missing fixture key")
	return ""
}

// Follow the same password-first setup as an unattended deployment. The
// running service receives the separate key, never the setup password.
func initService(t *testing.T, bin string, env []string) {
	t.Helper()
	raw := serviceKey(t, env)
	if err := os.Chmod(filepath.Dir(raw), 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init"}, {"vault", "unattended", "enable", raw}} {
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = append(append([]string{}, env...), "CLAVIGO_KEY_FILE="+raw+".protected", "CLAVIGO_OPERATOR_FILE="+raw+".operator")
		if out, err := withPassword(t, cmd, password).CombinedOutput(); err != nil {
			t.Fatalf("service setup: %s: %v", out, err)
		}
	}
}

func serviceOperator(t *testing.T, env []string, dir string) string {
	t.Helper()
	file := filepath.Join(dir, "operator.json")
	data, err := os.ReadFile(serviceKey(t, env) + ".operator")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func fixedVault(t *testing.T, binary, name, target, key string) []string {
	t.Helper()
	env := []string{"CLAVIGO_VAULT=" + filepath.Join(t.TempDir(), "vault.db"), "CLAVIGO_KEY_FILE=" + filepath.Join(t.TempDir(), "vault.key")}
	initService(t, binary, env)
	vaultCommand(t, binary, env, key, "secrets", "set", name)
	args := []string{"resources", "add", name, "--secret", name}
	if target == "--borrow" {
		args = append(args, target)
	} else {
		args = append(args, "--get", target)
	}
	vaultCommand(t, binary, env, "", args...)
	return env
}

func start(t *testing.T, binary, endpoint, key string, env ...string) deployment {
	t.Helper()
	settings := fixedVault(t, binary, "openai-models", endpoint, key)
	return startBroker(t, binary, key, []string{"openai-models"}, append(settings, env...)...)
}

// On macOS, adding the test name to the per-user temporary path can put
// operator.json.sock beyond the Unix socket path limit.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "clavigo-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func startBroker(t *testing.T, binary, key string, args []string, env ...string) deployment {
	t.Helper()
	socket := filepath.Join(socketDir(t), "broker.sock")
	cmd := exec.Command(binary, append([]string{"serve"}, args...)...)
	cmd.Env = append([]string{"CLAVIGO_SOCKET=" + socket, "CLAVIGO_LISTEN=127.0.0.1:0",
		`CLAVIGO_CLIENTS={"build-helper":"local-test-client","reviewer":"second-client"}`}, env...)
	if !strings.Contains(strings.Join(env, "\n"), "CLAVIGO_OIDC_ISSUER=") {
		file := serviceOperator(t, env, filepath.Dir(socket))
		cmd.Env = append(cmd.Env, "CLAVIGO_OPERATOR_FILE="+file)
	}
	logFile, err := os.CreateTemp(t.TempDir(), "broker-log")
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		cmd.Process.Signal(os.Interrupt)
		err := cmd.Wait()
		data, readErr := os.ReadFile(logFile.Name())
		if readErr != nil {
			t.Error(readErr)
			return
		}
		logs := string(data)
		if strings.Contains(logs, key) || strings.Contains(logs, clientToken) || strings.Contains(logs, password) {
			t.Error("credential in broker logs")
		} else if err != nil {
			t.Errorf("broker: %v: %s", err, logs)
		}
	})
	t.Cleanup(stop)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		data, err := os.ReadFile(logFile.Name())
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("Listening on "+socket)) {
			var proxy string
			for line := range strings.Lines(string(data)) {
				if addr, ok := strings.CutPrefix(line, "Application proxy on "); ok {
					proxy = strings.TrimSpace(addr)
				}
			}
			return deployment{binary, socket, key, proxy, stop}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("broker did not listen")
	return deployment{}
}

// Read the approval URL while the real CLI is blocked waiting for a decision.
func (d deployment) request(t *testing.T, decide func(string), failure string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, d.binary, "access", "request", "openai-models", "--allow", "GET /v1/models", "--reason", "Check <models>")
	cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken}
	out, diagnostic, err := d.approvedCommand(t, cmd, decide)
	if err == nil {
		if !strings.Contains(out, "Remaining: 1") || !strings.Contains(out, "GET /v1/models") {
			t.Fatal("incorrect fixed grant receipt")
		}
		call := exec.CommandContext(ctx, d.binary, "curl", "https://openai-models/v1/models")
		call.Env = cmd.Env
		data, callErr := call.Output()
		out, err = string(data), callErr
		if exit, ok := err.(*exec.ExitError); ok {
			diagnostic = string(exit.Stderr)
		}
		if strings.Contains(out+diagnostic, d.key) {
			t.Fatal("credential in API result")
		}
	}
	if (failure == "") != (err == nil) || !strings.Contains(diagnostic, failure) || (err != nil && len(out) != 0) {
		t.Fatalf("expected %q, got %v: %s", failure, err, diagnostic)
	}
	return out
}

func (d deployment) approvedCommand(t *testing.T, cmd *exec.Cmd, decide func(string)) (string, string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.Stdout = &out
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(stderr)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatal("no approval link")
	}
	link, ok := strings.CutPrefix(strings.TrimSpace(line), "Waiting for approval: ")
	if !ok {
		t.Fatal("invalid prompt")
	}
	if link == "clavigo access review" {
		id, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(id, "Request ID: ") {
			t.Fatal("missing request ID")
		}
		link += " " + strings.TrimSpace(strings.TrimPrefix(id, "Request ID: "))
	}
	if decide != nil {
		decide(link)
	}
	diagnostic, _ := io.ReadAll(r)
	err = cmd.Wait()
	if strings.Contains(line+string(diagnostic)+out.String(), d.key) {
		t.Fatal("upstream key in CLI output")
	}
	return out.String(), string(diagnostic), err
}

func form(t *testing.T, client *http.Client, target string, fields url.Values, want int) string {
	t.Helper()
	req, err := http.NewRequest("POST", target, strings.NewReader(fields.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "http://"+req.URL.Host)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s: expected %d, got %d", req.URL.Path, want, resp.StatusCode)
	}
	return string(body)
}

func review(t *testing.T, client *http.Client, link, decision string) {
	t.Helper()
	resp, err := client.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	landing, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || bytes.Contains(landing, []byte("Check &lt;models&gt;")) {
		t.Fatal("expected a login page without request details")
	}
	credentials := url.Values{}
	if bytes.Contains(landing, []byte(`type="password"`)) {
		t.Fatal("local login offered in OIDC mode")
	}
	login := strings.Replace(link, "/approve/", "/login/", 1)
	body := form(t, client, login, credentials, 200)
	proof := regexp.MustCompile(`name="proof" value="([^"]+)"`).FindStringSubmatch(body)
	if proof == nil || !strings.Contains(body, "build-helper") || !strings.Contains(body, "GET https://") || !strings.Contains(body, "Check &lt;models&gt;") {
		t.Fatal("missing review details or unescaped reason")
	}
	decide := strings.Replace(link, "/approve/", "/decide/", 1)
	fields := url.Values{"proof": {proof[1]}, "decision": {decision}}
	form(t, client, decide, fields, 200)
	form(t, client, decide, fields, 403)
}

func fixtureRoots(t *testing.T, servers ...*httptest.Server) string {
	t.Helper()
	var certs bytes.Buffer
	for _, s := range servers {
		if err := pem.Encode(&certs, &pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}); err != nil {
			t.Fatal(err)
		}
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, certs.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return fixtureRootEnv(ca)
}

func fixtureRootEnv(ca string) string {
	if runtime.GOOS == "darwin" {
		// Never let the overlay supply the pairing client's SSL_CERT_FILE.
		return "TEST_HTTPS_ROOTS=" + ca
	}
	return "SSL_CERT_FILE=" + ca
}

func tlsFixture(t *testing.T, handler http.HandlerFunc) (string, string) {
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	return s.URL + "/v1/models", fixtureRoots(t, s)
}

func TestOfflineCommands(t *testing.T) {
	binary := build(t)
	version := exec.CommandContext(t.Context(), binary, "--version")
	version.Env = []string{}
	if out, err := version.CombinedOutput(); err != nil || !bytes.HasPrefix(out, []byte("clavigo ")) || bytes.Count(out, []byte("\n")) != 1 {
		t.Fatalf("offline version: %v: %s", err, out)
	}
	want, err := os.ReadFile("../docs/AGENT-GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "help", "agents")
	cmd.Dir, cmd.Env = t.TempDir(), []string{}
	if out, err := cmd.CombinedOutput(); err != nil || !bytes.Equal(out, want) {
		t.Fatal("offline guide unavailable or stale")
	}
	for _, args := range [][]string{{"--help"}, {"access", "grant", "--help"}, {"sessions", "end", "--help"}, {"resources", "add", "--help"}, {"secrets", "consolidate", "--help"}, {"update", "--help"}} {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = []string{}
		if out, err := cmd.Output(); err != nil || !bytes.Contains(out, []byte("clavigo ")) {
			t.Fatalf("offline help failed: %v", args)
		}
	}
	for _, args := range [][]string{{"access", "list"}, {"audit"}, {"unknown"}, {"grants", "list"}, {"review"}, {"session", "run", "--", "true"}, {"import", "prefix", ".env"}, {"vault", "init"}, {"server", "builds"}} {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = []string{}
		out, err := cmd.Output()
		exit, ok := err.(*exec.ExitError)
		if !ok || len(out) != 0 || !bytes.HasSuffix(exit.Stderr, []byte("Agent guide: clavigo help agents\n")) {
			t.Fatalf("expected error and agent hint only on stderr for %v", args)
		}
	}
}

func TestRelay(t *testing.T) {
	var calls, redirected atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			redirected.Add(1)
			return
		}
		if r.Method != "GET" || r.RequestURI != "/v1/models" || r.Header.Get("Authorization") != "Bearer "+bearer {
			t.Error("unexpected upstream request or credential")
		}
		switch calls.Add(1) {
		case 1:
			io.WriteString(w, models)
		case 2:
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		default:
			http.Error(w, bearer, http.StatusUnauthorized)
		}
	})
	binary := buildForHTTPSFixture(t)
	settings := fixedVault(t, binary, "openai-models", endpoint, bearer)
	d := startBroker(t, binary, bearer, []string{"openai-models"}, append(settings, ca)...)
	d.request(t, func(link string) { d.review(t, link, "deny") }, "denied")
	audit := exec.CommandContext(t.Context(), binary, "audit", "--action", "deny", "--json")
	audit.Env = settings
	line, err := audit.Output()
	if err != nil || !bytes.Contains(line, []byte(`"mode":"broker"`)) || !bytes.Contains(line, []byte(`"actor":"build-helper"`)) || bytes.Contains(line, []byte(bearer)) || bytes.Contains(line, []byte(clientToken)) {
		t.Fatal("missing or unsafe denial record")
	}
	short := start(t, binary, endpoint, bearer, ca, "CLAVIGO_APPROVAL_TTL=400ms")
	short.request(t, nil, "expired")
	if calls.Load() != 0 {
		t.Fatal("denied or expired request reached upstream")
	}
	approve := func(link string) { d.review(t, link, "approve") }
	if d.request(t, approve, "") != models {
		t.Fatal("model list changed in transit")
	}
	d.request(t, approve, "307")
	d.request(t, approve, "401")
	if calls.Load() != 3 || redirected.Load() != 0 {
		t.Fatalf("upstream calls: %d; redirect target: %d", calls.Load(), redirected.Load())
	}
}

func TestOpenAI(t *testing.T) {
	if !*live {
		t.Skip("requires -live-openai")
	}
	key := os.Getenv("CLAVIGO_TEST_OPENAI_KEY")
	if key == "" {
		t.Fatal("set CLAVIGO_TEST_OPENAI_KEY to a restricted project key")
	}
	d := start(t, build(t), "https://api.openai.com/v1/models", key)
	body := d.request(t, func(link string) { d.review(t, link, "approve") }, "")
	var result struct {
		Object string
		Data   []struct{ ID string }
	}
	if json.Unmarshal([]byte(body), &result) != nil || result.Object != "list" || len(result.Data) == 0 || result.Data[0].ID == "" {
		t.Fatal("expected a nonempty OpenAI model list")
	}
}

func TestLostResponse(t *testing.T) {
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); panic(http.ErrAbortHandler) })
	binary := buildForHTTPSFixture(t)
	env := append(fixedVault(t, binary, "openai-models", endpoint, bearer), ca, "CLAVIGO_PROXY_LISTEN=127.0.0.1:0")
	vaultCommand(t, binary, env, "", "resources", "add", "other", "--secret", "openai-models", "--https", strings.TrimSuffix(endpoint, "/v1/models"))
	d := startBroker(t, binary, bearer, []string{"openai-models", "other"}, env...)
	send := func(socket, method, target, token, body string) *http.Response {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, method, "http://clavigo"+target, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := unixTransport(socket).RoundTrip(req)
		if err != nil {
			t.Error(err)
			return &http.Response{}
		}
		resp.Body.Close()
		return resp
	}
	if send(d.socket, "POST", "/disclosures/openai-models", clientToken, "").StatusCode != 404 {
		t.Fatal("relay resource offered disclosure")
	}
	const create = "/access/openai-models"
	const proposal = "5m\n1\nCheck <models>\nGET /v1/models"
	const route = "/broker/openai-models/v1/models"
	if send(d.socket, "POST", create, "wrong-token", proposal).StatusCode != 401 {
		t.Fatal("bad client token accepted")
	}
	for _, bad := range []string{"5m\n2\ncheck\nGET /v1/models", "permanent\n1\ncheck\nGET /v1/models", "5m\n1\ncheck\nGET /v1/*", "5m\n1\ncheck\nPOST /v1/models", proposal + "\nGET /extra"} {
		if send(d.socket, "POST", create, clientToken, bad).StatusCode != 403 {
			t.Fatal("broader fixed GET proposal accepted")
		}
	}
	// A wrong password cannot inspect or approve a request.
	link := send(d.socket, "POST", create, clientToken, proposal).Header.Get("Location")
	if text, err := d.terminal(t, link, "wrong password", "approve"); err == nil || strings.Contains(text, "Check <models>") {
		t.Fatal("wrong operator authenticated")
	}
	if send(d.socket, "GET", route, clientToken, "").StatusCode != 403 {
		t.Fatal("wrong operator granted access")
	}
	approve := func() {
		link := send(d.socket, "POST", create, clientToken, proposal).Header.Get("Location")
		text := d.review(t, link, "approve")
		if !strings.Contains(text, "Check <models>") || strings.Contains(text, "Follow future") {
			t.Fatal("wrong fixed review")
		}
		if _, err := d.terminal(t, link, password, "approve"); err == nil {
			t.Fatal("review replayed")
		}
	}
	approve()
	if send(d.socket, "GET", route, "second-client", "").StatusCode != 403 || send(d.socket, "GET", route+"/other", clientToken, "").StatusCode != 403 {
		t.Fatal("grant transferred or broadened")
	}
	child := exec.CommandContext(t.Context(), binary, "run", "--session", "--", binary, "curl", "https://openai-models/v1/models")
	child.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken}
	if out, err := child.CombinedOutput(); err == nil || !bytes.Contains(out, []byte("403")) {
		t.Fatal("fixed grant inherited by child")
	}
	results := make(chan *http.Response, 2)
	go func() { results <- send(d.socket, "GET", route, clientToken, "") }()
	// The application listener races the Unix socket for the same fixed use.
	req, err := http.NewRequestWithContext(t.Context(), "GET", d.proxy+strings.TrimPrefix(endpoint, "https://"), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+clientToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	results <- resp
	codes := map[int]int{}
	for range 2 {
		result := <-results
		codes[result.StatusCode]++
		if (result.Header.Get("Clavigo-Use") == "committed") != (result.StatusCode == 502) || result.Header.Get("Clavigo-Upstream") != "" {
			t.Fatal("lost response or denial reported the wrong dispatch outcome")
		}
	}
	if calls.Load() != 1 || codes[502] != 1 || codes[403] != 1 {
		t.Fatalf("calls %d, redemptions %v", calls.Load(), codes)
	}

	approve()
	d.stop()
	vaultCommand(t, binary, env, "", "resources", "remove", "openai-models")
	vaultCommand(t, binary, env, "", "resources", "add", "openai-models", "--secret", "openai-models", "--field", "value", "--get", endpoint+"/changed")
	changed := startBroker(t, binary, bearer, []string{"openai-models"}, env...)
	if send(changed.socket, "GET", route, clientToken, "").StatusCode != 403 || calls.Load() != 1 {
		t.Fatal("unused approval survived reconfiguration")
	}
}

func unixTransport(socket string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
}
