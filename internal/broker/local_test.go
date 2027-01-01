package broker

import (
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/grant"
	"time"
)

func TestReviewIdentities(t *testing.T) {
	// Use the same test password in two installations. The independent identities
	// must not be interchangeable, even with access to the other review socket.
	pass := []byte("disposable review password")
	setup := func() (string, grant.Operator) {
		path := filepath.Join(t.TempDir(), "review")
		if err := WriteOperator(path, pass); err != nil {
			t.Fatal(err)
		}
		op, err := grant.ReadOperator(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, op
	}
	path, a := setup()
	_, b := setup()
	l, err := new(broker).localListener(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if info, err := os.Stat(path + ".sock"); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("review socket is not private")
	}
	for _, tc := range []struct {
		name           string
		client, server grant.Operator
		ok             bool
	}{
		{"paired", a, a, true}, {"untrusted broker", a, b, false}, {"untrusted operator", b, a, false}, {"no operator", a, a, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := reviewTLS(tc.client.Operator, operatorKey(pass, tc.client.Salt), tc.server.Server, false)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "no operator" {
				cfg.Certificates = nil
			}
			done := make(chan error, 1)
			go func() {
				c, e := l.Accept()
				if e == nil {
					defer c.Close()
					c.SetDeadline(time.Now().Add(3 * time.Second))
					_, e = c.Write([]byte("review"))
				}
				done <- e
			}()
			c, err := net.Dial("unix", path+".sock")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			data, err := io.ReadAll(tls.Client(c, cfg))
			serverErr := <-done
			if tc.ok {
				if string(data) != "review" || err != nil || serverErr != nil {
					t.Fatalf("paired: %v / %v", err, serverErr)
				}
			} else if len(data) != 0 || err == nil || serverErr == nil {
				t.Fatal("untrusted review channel accepted")
			}
		})
	}
}
