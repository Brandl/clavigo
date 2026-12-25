package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var live = flag.Bool("live-openai", false, "list models using CLAVIGO_TEST_OPENAI_KEY")

const clientToken = "local-test-client"

func build(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "clavigo")
	cmd := exec.Command("go", "build", "-o", binary, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	return binary
}

type broker struct {
	binary, socket, bearer string
}

// Only the server process receives the upstream credential and test CA.
func start(t *testing.T, endpoint, bearer, ca string) broker {
	t.Helper()
	binary := build(t)
	socket := filepath.Join(t.TempDir(), "broker.sock")
	cmd := exec.Command(binary, "server", "openai-models", endpoint)
	cmd.Env = []string{"CLAVIGO_SOCKET=" + socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken, "CLAVIGO_UPSTREAM_TOKEN=" + bearer}
	if ca != "" {
		cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+ca)
	}
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		err := cmd.Wait()
		if strings.Contains(logs.String(), bearer) || strings.Contains(logs.String(), clientToken) {
			t.Error("credential in broker logs")
		} else if err != nil {
			t.Errorf("broker: %v: %s", err, &logs)
		}
	})
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(socket); err == nil {
			return broker{binary, socket, bearer}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("broker did not listen")
	return broker{}
}

func (b broker) request(t *testing.T, name, token string, wantStatus int) string {
	t.Helper()
	cmd := exec.Command(b.binary, "request", name)
	cmd.Env = []string{"CLAVIGO_SOCKET=" + b.socket, "CLAVIGO_CLIENT_TOKEN=" + token}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if bytes.Contains(out, []byte(b.bearer)) || strings.Contains(stderr.String(), b.bearer) {
		t.Fatal("upstream credential in CLI output")
	}
	if wantStatus == 200 {
		if err != nil {
			t.Fatalf("request failed: %v: %s", err, &stderr)
		}
	} else if err == nil || len(out) != 0 || !strings.Contains(stderr.String(), fmt.Sprint(wantStatus)) {
		t.Fatalf("expected failure %d with empty stdout; got %v, stderr: %s", wantStatus, err, &stderr)
	}
	return string(out)
}

func TestRelay(t *testing.T) {
	const bearer = "disposable-upstream-token"
	const models = `{"object":"list","data":[{"id":"fixture"}]}`
	var calls, redirected atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			redirected.Add(1)
			return
		}
		if r.Method != "GET" || r.RequestURI != "/v1/models" || r.Header.Get("Authorization") != "Bearer "+bearer {
			t.Error("unexpected upstream request or credential")
		}
		switch calls.Add(1) {
		case 1:
			w.Write([]byte(models))
		case 2:
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		default:
			http.Error(w, bearer, http.StatusUnauthorized)
		}
	}))
	t.Cleanup(upstream.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	b := start(t, upstream.URL+"/v1/models", bearer, ca)
	b.request(t, "openai-models", "wrong-token", 401)
	b.request(t, "other-resource", clientToken, 404)
	if calls.Load() != 0 {
		t.Fatal("unauthorized request reached the provider")
	}
	if b.request(t, "openai-models", clientToken, 200) != models {
		t.Fatal("model list changed in transit")
	}
	b.request(t, "openai-models", clientToken, 307)
	b.request(t, "openai-models", clientToken, 401)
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
	b := start(t, "https://api.openai.com/v1/models", key, "")
	body := b.request(t, "openai-models", clientToken, 200)
	var result struct {
		Object string
		Data   []struct{ ID string }
	}
	if json.Unmarshal([]byte(body), &result) != nil || result.Object != "list" || len(result.Data) == 0 || result.Data[0].ID == "" {
		t.Fatal("expected a nonempty OpenAI model list")
	}
}
