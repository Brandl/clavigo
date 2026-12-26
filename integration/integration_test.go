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
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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

func build(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "clavigo")
	cmd := exec.Command("go", "build", "-o", binary, "..")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	return binary
}

func start(t *testing.T, binary, endpoint, key string, env ...string) deployment {
	t.Helper()
	return startBroker(t, binary, key, []string{"openai-models", endpoint}, append(env, "CLAVIGO_UPSTREAM_TOKEN="+key)...)
}

func startBroker(t *testing.T, binary, key string, args []string, env ...string) deployment {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "broker.sock")
	cmd := exec.Command(binary, append([]string{"server"}, args...)...)
	cmd.Env = append([]string{"CLAVIGO_SOCKET=" + socket, "CLAVIGO_LISTEN=127.0.0.1:0",
		`CLAVIGO_CLIENTS={"build-helper":"local-test-client","reviewer":"second-client"}`}, env...)
	if !strings.Contains(strings.Join(env, "\n"), "CLAVIGO_OIDC_ISSUER=") {
		file := filepath.Join(t.TempDir(), "operator.json")
		init := exec.Command(binary, "init", file)
		init.Stdin = strings.NewReader(password + "\n")
		if out, err := init.CombinedOutput(); err != nil {
			t.Fatalf("init: %v: %s", err, out)
		}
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
	cmd := exec.CommandContext(ctx, d.binary, "request", "openai-models", "--reason", "Check <models>")
	cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken}
	out, diagnostic, err := d.approvedCommand(t, cmd, decide)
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
	if client.Jar == nil {
		credentials.Set("password", password)
	} else if bytes.Contains(landing, []byte(`type="password"`)) {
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

func tlsFixture(t *testing.T, handler http.HandlerFunc) (string, string) {
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return s.URL + "/v1/models", "SSL_CERT_FILE=" + ca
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
			http.Redirect(w, r, "/elsewhere", 307)
		default:
			http.Error(w, bearer, 401)
		}
	})
	binary := build(t)
	d := start(t, binary, endpoint, bearer, ca)
	d.request(t, func(link string) { review(t, http.DefaultClient, link, "deny") }, "denied")
	short := start(t, binary, endpoint, bearer, ca, "CLAVIGO_APPROVAL_TTL=400ms")
	short.request(t, nil, "expired")
	if calls.Load() != 0 {
		t.Fatal("denied or expired request reached upstream")
	}
	approve := func(link string) { review(t, http.DefaultClient, link, "approve") }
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
	body := d.request(t, func(link string) { review(t, http.DefaultClient, link, "approve") }, "")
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
	binary := build(t)
	d := start(t, binary, endpoint, bearer, ca)
	post := func(socket, target, token string) *http.Response {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://clavigo"+target, strings.NewReader("Check <models>"))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := unixTransport(socket).RoundTrip(req)
		if err != nil {
			t.Error(err)
			return &http.Response{}
		}
		resp.Body.Close()
		return resp
	}
	if post(d.socket, "/disclosures/openai-models", clientToken).StatusCode != 404 {
		t.Fatal("relay resource offered disclosure")
	}
	const create = "/requests/openai-models"
	if post(d.socket, create, "wrong-token").StatusCode != 401 {
		t.Fatal("bad client token accepted")
	}
	link := post(d.socket, create, clientToken).Header.Get("Location")
	review(t, http.DefaultClient, link, "approve")
	redeem := "/redeem/" + path.Base(link)
	if post(d.socket, redeem, "second-client").StatusCode != 404 {
		t.Fatal("grant transferred")
	}
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- post(d.socket, redeem, clientToken).StatusCode }()
	}
	codes := map[int]int{}
	for range 2 {
		codes[<-results]++
	}
	if calls.Load() != 1 || codes[502] != 1 || codes[404]+codes[409] != 1 {
		t.Fatalf("calls %d, redemptions %v", calls.Load(), codes)
	}

	unused := post(d.socket, create, clientToken).Header.Get("Location")
	review(t, http.DefaultClient, unused, "approve")
	d.stop()
	changed := start(t, binary, endpoint+"/changed", bearer, ca)
	if post(changed.socket, "/redeem/"+path.Base(unused), clientToken).StatusCode != 404 || calls.Load() != 1 {
		t.Fatal("unused approval survived reconfiguration")
	}
}

func unixTransport(socket string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
}
