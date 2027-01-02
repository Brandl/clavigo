package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/migration"
	"github.com/Brandl/clavigo/internal/storage"
)

// The child receives only a loopback address, not the plan or the server credentials.
func TestConversionParticipant(t *testing.T) {
	if os.Getenv("CLAVIGO_TEST_CONTRIBUTE") != "yes" {
		t.Skip("child only")
	}
	conn, err := net.DialTimeout("tcp", os.Getenv("CLAVIGO_TEST_ADDRESS"), 3*time.Second)
	if err != nil {
		os.Exit(2)
	}
	defer conn.Close()
	raw, err := os.ReadFile("recipient.key")
	if err != nil {
		os.Exit(3)
	}
	machine, err := os.ReadFile("machine.pem")
	if err != nil {
		os.Exit(3)
	}
	pair, err := tls.X509KeyPair(machine, machine)
	clear(machine)
	if err != nil {
		os.Exit(3)
	}
	server, err := os.ReadFile("server.crt")
	if err != nil {
		os.Exit(3)
	}
	block, _ := pem.Decode(server)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		os.Exit(3)
	}
	client, err := grant.VerifyCertificate(pair.Leaf)
	if err != nil {
		os.Exit(3)
	}
	worker, err := grant.Private(raw, client)
	clear(raw)
	if err != nil {
		os.Exit(4)
	}
	pin, err := os.ReadFile("authority.pin")
	if err != nil || len(pin) != 32 {
		os.Exit(3)
	}
	anchor, err := os.ReadFile("fixture.root")
	if err != nil {
		os.Exit(3)
	}
	if migration.Participate(conn, "127.0.0.1", cert, pair, worker, grant.Digest(pin), anchor) != nil {
		os.Exit(5)
	}
	os.Exit(0)
}

type conversionRun struct {
	Plan              migration.SigningPlan
	Signature, Anchor []byte
	WorkerDir, Stop   string
}

func TestConversionProcess(t *testing.T) {
	if os.Getenv("CLAVIGO_TEST_CONVERT") != "yes" {
		t.Skip("child only")
	}
	var run conversionRun
	if json.NewDecoder(os.Stdin).Decode(&run) != nil {
		t.Fatal("missing disposable plan")
	}
	op, err := grant.ReadOperator("operator.json")
	if err != nil {
		t.Fatal(err)
	}
	clear(op.ServerKey)
	clear(op.Executor)
	server, err := tls.LoadX509KeyPair("fixture.pem", "fixture.pem")
	if err != nil {
		t.Fatal(err)
	}
	var exchange func(migration.StagedOffer) ([]byte, error)
	count := 0
	contribute := func(k grant.SigningKey, outer []byte) ([]byte, error) {
		count++
		if run.Stop == k.Resource {
			os.Exit(73)
		}
		if run.Stop == "refuse" && count == 3 {
			return nil, errors.New("last requester refused")
		}
		offer := migration.StagedOffer{Plan: run.Plan, Signature: run.Signature, Identity: op.Authority.Identity, Resource: k.Resource, Outer: outer}
		if count == 3 {
			switch run.Stop {
			case "wrong-binding":
				offer.Resource = run.Plan.Roles[0].Resource
			case "unsigned":
				offer.Signature = nil
			case "different-plan":
				offer.Plan.Reviewer = "other"
			}
		}
		if exchange == nil {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, err
			}
			defer listener.Close()
			listener.SetDeadline(time.Now().Add(5 * time.Second))
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestConversionParticipant$")
			cmd.Dir = run.WorkerDir
			cmd.Env = []string{"CLAVIGO_TEST_CONTRIBUTE=yes", "CLAVIGO_TEST_ADDRESS=" + listener.Addr().String()}
			if err = cmd.Start(); err != nil {
				return nil, err
			}
			t.Cleanup(func() { _ = cmd.Wait() })
			conn, err := listener.Accept()
			if err != nil {
				return nil, err
			}
			t.Cleanup(func() { conn.Close() })
			exchange, err = run.Plan.Coordinator(conn, server)
			if err != nil {
				return nil, err
			}
		}
		inner, err := exchange(offer)
		if run.Stop == "corrupt" && count == 3 && len(inner) > 0 {
			inner[0] ^= 1
		}
		return inner, err
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	err = run.Plan.ConvertSigning(dir+"/old.db", dir+"/source.raw", run.Anchor, run.Signature, contribute)
	switch run.Stop {
	case "refuse", "corrupt", "wrong-binding", "unsigned", "different-plan":
		if count != 3 || err == nil {
			t.Fatal("expected final staged refusal", count, err)
		}
	case "reject":
		if count != 0 || err == nil {
			t.Fatal("expected refusal before any offer", count, err)
		}
	default:
		t.Fatal("missed interruption", count, err)
	}
}

func convertSigningFixture(t *testing.T, bin, dir, pair string, worker, desk []string, roles []string, anchor []byte) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		check(err)
		return b
	}
	server, err := os.ReadFile(pair)
	check(err)
	check(os.WriteFile(dir+"/fixture.pem", server, 0600))
	clear(server)
	src, err := sql.Open("sqlite", dir+"/old.db")
	check(err)
	defer src.Close()
	_, err = src.Exec(`DROP TABLE scoped_uses;DROP TABLE scoped_leaves;DROP TABLE scoped_grants;DROP TABLE machine_authorities;PRAGMA user_version=9;
 INSERT INTO machines VALUES('previous',randomblob(96),'',0,0);
 INSERT INTO machine_tokens VALUES('previous',randomblob(32));
 INSERT INTO tuf_versions VALUES('bakery/archive','snapshot',17);`)
	check(err)
	var der []byte
	check(src.QueryRow(`SELECT certificate FROM machines WHERE name='previous'`).Scan(&der))
	oldField := fmt.Sprintf("tuf:previous:%x", sha256.Sum256(der))
	plan := migration.SigningPlan{Worker: "worker", Reviewer: "desk", Repository: "bakery/store", Expires: time.Now().Add(time.Minute).Unix()}
	dest, err := sql.Open("sqlite", dir+"/vault.db")
	check(err)
	for name, pin := range map[string]*grant.Digest{plan.Worker: &plan.WorkerCertificate, plan.Reviewer: &plan.ReviewerCertificate} {
		check(dest.QueryRow(`SELECT certificate FROM machines WHERE name=?`, name).Scan(&der))
		*pin = sha256.Sum256(der)
	}
	check(dest.Close())
	check(os.WriteFile(filepath.Join(strings.TrimPrefix(worker[0], "HOME="), ".clavigo", "fixture.root"), anchor, 0600))
	for _, role := range roles {
		var id string
		check(src.QueryRow(`SELECT id FROM secrets WHERE path=?`, "bakery/"+role).Scan(&id))
		_, err = src.Exec(`INSERT INTO resources SELECT ?,?,id,?,'ed25519:1' FROM secrets WHERE path=?`, "old-"+role, "revision-"+role, oldField, "bakery/"+role)
		check(err)
		block, _ := pem.Decode(read(role + ".pem"))
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		check(err)
		plan.Roles = append(plan.Roles, migration.Role{Secret: id, Version: 1, Name: role, Resource: role, Public: pub.(ed25519.PublicKey), Policy: string(read(role + ".json"))})
	}
	check(src.Close())
	raw, err := storage.UnwrapKey(read("old.key"), []byte(password))
	check(err)
	check(os.WriteFile(dir+"/source.raw", raw, 0600))
	clear(raw)
	op, err := grant.ReadOperator(dir + "/operator.json")
	check(err)
	plan.Root = sha256.Sum256(anchor)
	plan.Authority = op.Authority.Identity.Pin()
	plan.Source = sha256.Sum256(read("old.db"))
	plan.Destination = sha256.Sum256(read("vault.db"))
	check(os.WriteFile(dir+"/trusted.root", anchor, 0600))
	review := t.TempDir()
	check(os.Rename(dir+"/key", review+"/key"))
	check(os.WriteFile(review+"/vault.db", read("vault.db"), 0600))
	check(os.WriteFile(review+"/root", anchor, 0600))
	owner := []string{desk[0], "CLAVIGO_VAULT=" + review + "/vault.db", "CLAVIGO_KEY_FILE=" + review + "/key"}
	coordinator := []string{"CLAVIGO_OPERATOR_FILE=" + dir + "/operator.json", "CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_TLS_LISTEN=127.0.0.1:0", "CLAVIGO_TLS_FILE=" + pair}
	proposal := exec.CommandContext(t.Context(), bin, "update", "--database", "--plan-signing", dir+"/old.db", dir+"/trusted.root", "worker", "desk", dir+"/plan")
	proposal.Env = coordinator
	if out, err := proposal.CombinedOutput(); err != nil {
		t.Fatalf("proposal: %v %.200s", err, out)
	}
	var proposalFile migration.SigningProposal
	check(json.Unmarshal(read("plan"), &proposalFile))
	proposed := proposalFile.SigningPlan
	for _, private := range [][]byte{op.ServerKey, op.Executor} {
		encoded, err := json.Marshal(private)
		check(err)
		if bytes.Contains(read("plan"), encoded) {
			t.Fatal("broker private key in owner proposal")
		}
	}
	clear(op.ServerKey)
	clear(op.Executor)
	if proposalFile.AuthorityKeys.Identity.Pin() != plan.Authority || !bytes.Equal(proposalFile.AuthorityKeys.Protected, op.Authority.Protected) {
		t.Fatal("missing wrapped authority")
	}
	if len(proposed.Roles) != len(plan.Roles) {
		t.Fatal("wrong proposed role count")
	}
	plan.Expires = proposed.Expires
	for j := range plan.Roles {
		plan.Roles[j].Revision = proposed.Roles[j].Revision
	}
	if plan.Digest() != proposed.Digest() {
		t.Fatal("wrong proposed inventory")
	}
	check(os.WriteFile(review+"/plan", read("plan"), 0600))
	reviewerDir := filepath.Join(strings.TrimPrefix(desk[0], "HOME="), ".clavigo")
	args := []string{"update", "--database", "--approve-signing", review + "/plan", review + "/root", reviewerDir, review + "/approval"}
	wrongDevice := append([]string(nil), args...)
	wrongDevice[5] = filepath.Join(strings.TrimPrefix(worker[0], "HOME="), ".clavigo")
	if _, err := runTerminal(t, bin, owner, password, "convert", wrongDevice...); err == nil {
		t.Fatal("requester approved its own conversion")
	}
	for _, attempt := range []struct{ pass, answer string }{{"wrong disposable password", "convert"}, {password, "deny"}} {
		if _, err := runTerminal(t, bin, owner, attempt.pass, attempt.answer, args...); err == nil {
			t.Fatal("unexpected approval")
		}
		if _, err := os.Stat(review + "/approval"); !os.IsNotExist(err) {
			t.Fatal("published refused approval")
		}
	}
	// Both installations use the same test password. The wrong protected
	// key must fail against the exact destination, not just the password.
	wrongKey := []string{owner[0], owner[1], "CLAVIGO_KEY_FILE=" + dir + "/old.key"}
	if _, err := runTerminal(t, bin, wrongKey, password, "convert", args...); err == nil {
		t.Fatal("approved with source key")
	}
	for _, flag := range []string{"--yes", "--backup-vault=false"} {
		bypass := exec.CommandContext(t.Context(), bin, append(args, flag)...)
		bypass.Env = owner
		if bypass.Run() == nil {
			t.Fatal("approval accepted an unrelated update flag")
		}
	}
	out, err := runTerminal(t, bin, owner, password, "convert", args...)
	if err != nil || !strings.Contains(out, fmt.Sprintf("%x", plan.WorkerCertificate)) {
		t.Fatalf("missing signing approval: %v", err)
	}
	sig, err := os.ReadFile(review + "/approval")
	check(err)
	check(os.WriteFile(dir+"/approval", sig, 0600))
	var proof struct{ Certificate, Owner, Device []byte }
	check(json.Unmarshal(sig, &proof))
	if sha256.Sum256(proof.Certificate) != plan.ReviewerCertificate || !op.Authority.Identity.VerifyReview(plan.Digest(), proof.Owner) {
		t.Fatal("invalid approval")
	}
	check(os.Remove(review + "/key"))
	run := func(p migration.SigningPlan, stop string, crash bool) {
		t.Helper()
		packet, err := json.Marshal(conversionRun{p, sig, anchor, filepath.Join(strings.TrimPrefix(worker[0], "HOME="), ".clavigo"), stop})
		check(err)
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestConversionProcess$")
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(packet)
		cmd.Env = []string{"CLAVIGO_TEST_CONVERT=yes", "CLAVIGO_OPERATOR_FILE=" + dir + "/operator.json", "CLAVIGO_VAULT=" + dir + "/vault.db"}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if crash && errors.As(err, &exit) && exit.ExitCode() == 73 {
			return
		}
		if crash || err != nil {
			t.Fatalf("unexpected conversion outcome at %s: %v %.250s", stop, err, out)
		}
	}
	changed := plan
	changed.Reviewer = "worker"
	run(changed, "reject", false)
	original := sig
	sig = proof.Owner
	run(plan, "reject", false)
	proof.Device[0] ^= 1
	sig, err = json.Marshal(proof)
	check(err)
	run(plan, "reject", false)
	sig = original
	// Neither changing roles nor substituting the review device is allowed.
	changed = plan
	changed.Roles = append([]migration.Role(nil), plan.Roles...)
	changed.Roles[0].Public = plan.Roles[1].Public
	run(changed, "reject", false)
	for _, stage := range roles {
		run(plan, stage, true)
	}
	run(plan, "refuse", false)
	run(plan, "corrupt", false)
	for _, stop := range []string{"wrong-binding", "unsigned", "different-plan"} {
		run(plan, stop, false)
	}
	if sha256.Sum256(read("vault.db")) != plan.Destination {
		t.Fatal("destination changed after rollback")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	convert := exec.CommandContext(ctx, bin, "update", "--database", "--convert-signing", dir+"/plan", dir+"/trusted.root", dir+"/approval", dir+"/old.db", dir+"/source.raw")
	convert.Env = coordinator
	pipe, err := convert.StderrPipe()
	check(err)
	check(convert.Start())
	reader := bufio.NewReader(pipe)
	line, err := reader.ReadString('\n')
	check(err)
	addr, okPrefix := strings.CutPrefix(strings.TrimSpace(line), "Waiting for approved requester at ")
	if !okPrefix {
		t.Fatalf("unexpected conversion status: %.160s", line)
	}
	home := filepath.Join(strings.TrimPrefix(worker[0], "HOME="), ".clavigo")
	join := exec.CommandContext(ctx, bin, "update", "--database", "--join-signing", addr, home+"/fixture.root", home)
	join.Env = worker
	if result, err := join.CombinedOutput(); err != nil {
		t.Fatalf("requester: %v %.160s", err, result)
	}
	check(convert.Wait())
	if sha256.Sum256(read("old.db")) != plan.Source {
		t.Fatal("conversion changed the source")
	}
	run(plan, "reject", false)
	dst, err := sql.Open("sqlite", dir+"/vault.db")
	check(err)
	defer dst.Close()
	var ok bool
	check(dst.QueryRow(`SELECT (SELECT count(*) FROM resources WHERE field=?)=3 AND (SELECT count(*) FROM machines WHERE name='previous' AND revoked=1)=1 AND (SELECT count(*) FROM machine_tokens WHERE name='previous')=0 AND (SELECT count(*) FROM events WHERE action='convert')=1 AND (SELECT version FROM tuf_versions WHERE repository='bakery/archive' AND role='snapshot')=17`, oldField).Scan(&ok))
	if !ok {
		t.Fatal("lost historical pins or retained old authority")
	}
	for _, file := range []string{"old.db", "old.key", "source.raw"} {
		check(os.Remove(dir + "/" + file))
	}
}
