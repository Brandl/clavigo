package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func signingVault(t *testing.T, bin string) ([]string, string, ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	host := []string{"CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + dir + "/key"}
	initService(t, bin, host)
	vaultCommand(t, bin, host, "", "keys", "generate", "bakery/demo", "--type", "ed25519")
	vaultCommand(t, bin, host, "", "resources", "add", "receipts", "--key", "bakery/demo", "--version", "1", "--sign")
	cmd := exec.CommandContext(t.Context(), bin, "keys", "public", "bakery/demo", "1")
	cmd.Env = host
	withPassword(t, cmd, password)
	data, err := cmd.Output()
	path := filepath.Join(t.TempDir(), "demo.pem")
	if err != nil || os.WriteFile(path, data, 0600) != nil {
		t.Fatal("public key export failed")
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatal("expected public key PEM")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return host, path, public.(ed25519.PublicKey)
}

func TestPairedSignature(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bin := build(t)
	host, public, key := signingVault(t, bin)
	dir := socketDir(t)
	serviceOperator(t, host, dir)
	pair, ca := directTLS(t)
	origin := startDirect(t, ctx, bin, append(host, "CLAVIGO_OPERATOR_FILE="+dir+"/operator.json"), pair, "receipts")
	store := pairClient(t, ctx, bin, host, origin, ca, "store")
	desk := pairClient(t, ctx, bin, host, origin, ca, "desk")
	permission := func(args ...string) {
		vaultCommand(t, bin, host, "", append([]string{"machines", "permissions", "desk"}, args...)...)
	}
	refused := func() {
		t.Helper()
		text, err := runTerminal(t, bin, desk, "", "", "access", "review")
		if err == nil || !strings.Contains(text, "operator review unavailable") || strings.Contains(text, "Operator password:") {
			t.Fatal("expected refusal before password prompt", text)
		}
	}
	permission("--audit", "--manage", "bakery")
	refused()
	permission("--operator")
	session := exec.CommandContext(ctx, bin, "run", "--session", "--", bin, "access", "review")
	session.Env = desk
	if output, err := session.CombinedOutput(); err == nil || !bytes.Contains(output, []byte("operator review unavailable")) {
		t.Fatal("session could reach operator prompt", err, string(output))
	}
	cmd := func(env []string, input string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, bin, args...)
		c.Env, c.Stdin = env, strings.NewReader(input)
		if len(env) > 0 && strings.HasPrefix(env[0], "CLAVIGO_VAULT=") {
			withPassword(t, c, password)
		}
		return c
	}
	const message = "bakery-test-receipt\x00\xff\n"
	altered := strings.Replace(message, "test", "fake", 1) // Same length, different bytes.
	reviewed := filepath.Join(dir, "reviewed")
	if err := os.WriteFile(reviewed, []byte(altered), 0600); err != nil {
		t.Fatal(err)
	}
	sign := func() *exec.Cmd { return cmd(store, message, "keys", "sign", "receipts", public) }
	d := deployment{binary: bin, socket: dir + "/broker.sock", key: bearer}
	out, diagnostic, err := d.approvedCommand(t, sign(), func(link string) {
		if text, err := d.terminal(t, link, password, reviewed+"\nsign"); err == nil || !strings.Contains(text, "cannot confirm identical bytes") {
			t.Fatal("accepted mismatched comparison file", text)
		}
		d.review(t, link, "deny")
	})
	if err == nil || out != "" || !strings.Contains(diagnostic, "operator denied") {
		t.Fatal("denial released output or was not reported", diagnostic)
	}
	if err := os.WriteFile(reviewed, []byte(message), 0600); err != nil {
		t.Fatal(err)
	}
	sig, diagnostic, err := d.approvedCommand(t, sign(), func(link string) {
		if text, err := runTerminal(t, bin, desk, "wrong password", "deny", "access", "review"); err == nil || !strings.Contains(text, "authentication refused") || strings.Contains(text, "receipts") {
			t.Fatal("wrong password exposed request", text)
		}
		view, err := runTerminal(t, bin, desk, password, reviewed+"\nsign", "access", "review")
		if err != nil {
			t.Fatal("paired review failed", err, view)
		}
		for _, want := range []string{"Operator: owner on desk", "Client: store", "Machine: store", "bakery/demo", "version 1", fmt.Sprintf("%x", sha256.Sum256([]byte(message))), "File matches"} {
			if !strings.Contains(view, want) {
				t.Fatal("review missing", want)
			}
		}
	})
	if err != nil || !ed25519.Verify(key, []byte(message), []byte(sig)) {
		t.Fatal("not a detached signature over the exact input", diagnostic)
	}
	permission()
	refused()
	operatorAudit, err := cmd(host, "", "audit", "--identity", "owner", "--json").Output()
	if err != nil || !bytes.Contains(operatorAudit, []byte(`"subject":"desk"`)) || !bytes.Contains(operatorAudit, []byte(`"action":"review"`)) {
		t.Fatal("missing operator device attribution")
	}
	file := reviewed + ".sig"
	if err := os.WriteFile(file, []byte(sig), 0600); err != nil {
		t.Fatal(err)
	}
	// Verify must not load a vault or try to contact even a configured broker.
	verify := func(input string) error {
		return cmd([]string{"CLAVIGO_BROKER=invalid"}, input, "keys", "verify", public, file).Run()
	}
	if verify(message) != nil || verify(altered) == nil || verify(strings.TrimSuffix(message, "\n")) == nil {
		t.Fatal("offline verification lost the byte boundary")
	}
	audit, err := cmd(host, "", "audit", "--identity", "store", "--json").Output()
	if err != nil || bytes.Contains(audit, []byte("bakery-test-receipt")) || bytes.Contains(audit, []byte(reviewed)) || bytes.Contains(audit, []byte(sig)) {
		t.Fatal("unexpected audit data")
	}
	for _, action := range []string{"deny", "authorize", "sign"} {
		if bytes.Count(audit, []byte(`"action":"`+action+`"`)) != 1 {
			t.Fatal("wrong number of events for", action)
		}
	}
	if bytes.Count(audit, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(message))))) != 3 || bytes.Count(audit, []byte(`"secret_id":`)) != 3 {
		t.Fatal("missing signature or key attribution")
	}
	list, err := cmd(store, "", "access", "list", "--json").Output()
	var access struct{ Grants []json.RawMessage }
	if err != nil || json.Unmarshal(list, &access) != nil || access.Grants == nil || len(access.Grants) != 0 {
		t.Fatal("signing created a standing grant")
	}
	vaultCommand(t, bin, host, "", "keys", "rotate", "bakery/demo")
	binding, err := cmd(host, "", "resources", "inspect", "receipts").Output()
	if err != nil || !bytes.Contains(binding, []byte(`"version":1`)) {
		t.Fatal("resource metadata did not preserve the bound version")
	}
	if data, err := sign().Output(); err == nil || len(data) != 0 || ctx.Err() != nil {
		t.Fatal("resource followed rotation")
	}
}

func TestUncertainSignature(t *testing.T) {
	bin := build(t)
	_, public, _ := signingVault(t, bin)
	socket := filepath.Join(socketDir(t), "broker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /sign/receipts/{public}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/approve/fixture")
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("POST /signature/fixture", func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.Write(make([]byte, ed25519.SignatureSize))
	})
	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), bin, "keys", "sign", "receipts", public)
	cmd.Env = []string{"CLAVIGO_SOCKET=" + socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken}
	cmd.Stdin = strings.NewReader("test order")
	out, err := cmd.Output()
	exit, failed := err.(*exec.ExitError)
	if !failed || !bytes.Contains(exit.Stderr, []byte("signature outcome uncertain")) || len(out) != 0 || attempts.Load() != 1 {
		t.Fatal("bad signature accepted, mislabeled as denial or retried")
	}
}

func TestSignatureCollection(t *testing.T) {
	bin := build(t)
	host, _, key := signingVault(t, bin)
	payload := strings.Repeat("b", 65536)
	reviewed := filepath.Join(t.TempDir(), "order")
	if err := os.WriteFile(reviewed, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	d := startBroker(t, bin, payload, []string{"receipts"}, append(host, `CLAVIGO_CONTEXTS={"reviewer":{"deny":["receipts"]}}`)...)
	transport := unixTransport(d.socket)
	defer transport.CloseIdleConnections()
	post := func(token, route, body string) (int, string, []byte) {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://clavigo"+route, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Error(err)
			return 0, "", nil
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Error(err)
		}
		return resp.StatusCode, resp.Header.Get("Location"), data
	}
	create := fmt.Sprintf("/sign/receipts/%x", key)
	for _, tc := range []struct{ token, route, body string }{
		{"second-client", create, payload}, {clientToken, "/sign/receipts/" + strings.Repeat("0", 64), payload},
		{clientToken, create, ""}, {clientToken, create, payload + "b"},
		{clientToken, "/access/receipts", "5m\n1\nreason\nGET /"}, {clientToken, "/disclosures/receipts", ""},
	} {
		if status, link, _ := post(tc.token, tc.route, tc.body); status < 400 || link != "" {
			t.Fatal("unexpected signing route or proposal", status)
		}
	}
	approve := func() string {
		status, link, _ := post(clientToken, create, payload)
		if status != 201 {
			t.Fatal("signing request refused", status)
		}
		d.review(t, link, reviewed+"\nsign")
		return strings.TrimPrefix(link, "/approve/")
	}
	id := approve()
	route := "/signature/" + id
	for _, tc := range []struct{ token, route, body string }{
		{"second-client", route, ""}, {clientToken, "/decision/" + id, ""}, {clientToken, route, "changed"},
	} {
		if status, _, _ := post(tc.token, tc.route, tc.body); status < 400 {
			t.Fatal("accepted recipient, operation or message substitution")
		}
	}
	results := make(chan int, 2)
	for range 2 {
		go func() {
			status, _, data := post(clientToken, route, "")
			if status == 200 && !ed25519.Verify(key, []byte(payload), data) {
				t.Error("invalid collected signature")
			}
			results <- status
		}()
	}
	first, second := <-results, <-results
	if (first == 200) == (second == 200) {
		t.Fatal("expected exactly one collection", first, second)
	}
	id = approve()
	vaultCommand(t, bin, host, "", "keys", "revoke", "bakery/demo", "1")
	if status, _, data := post(clientToken, "/signature/"+id, ""); status != 410 || len(data) != 0 {
		t.Fatal("signature returned after revocation")
	}
}
