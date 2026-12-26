package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSignedArchive(t *testing.T) {
	// Build a real tagged Go executable without touching the working repository.
	dir := t.TempDir()
	run := func(program string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), program, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", program, err, out)
		}
	}
	const version = "v0.3.0-alpha.1"
	run("git", "init", "-q")
	run("go", "mod", "init", "github.com/"+repo)
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("git", "add", ".")
	run("git", "-c", "user.name=Brandl", "-c", "user.email=Brandl@users.noreply.github.com", "commit", "-qm", "fixture")
	run("git", "tag", version)
	output := filepath.Join(t.TempDir(), "binary")
	run("go", "build", "-buildvcs=true", "-o", output, ".")
	executable, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "clavigo", Mode: 0755, Size: int64(len(executable))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(executable); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	m := Manifest{Version: version, Schema: 4, Minimum: 3}
	m.Archives = map[string]string{m.name(): fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, data)
	checked, err := verify(version, pub, data, sig)
	if err != nil {
		t.Fatal(err)
	}
	got, err := checked.unpack(archive.Bytes())
	if err != nil || !bytes.Equal(got, executable) {
		t.Fatal("verified binary", err)
	}
	if _, err := verify("v0.4.0", pub, data, sig); err == nil {
		t.Fatal("accepted replay for another version")
	}
	sig[0] ^= 1
	if _, err := verify(version, pub, data, sig); err == nil {
		t.Fatal("accepted bad signature")
	}
	archive.Bytes()[0] ^= 1
	if _, err := checked.unpack(archive.Bytes()); err == nil {
		t.Fatal("accepted changed archive")
	}
}
