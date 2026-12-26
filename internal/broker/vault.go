package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

// Bound buffered metadata and audit responses even for a large vault.
type vaultOutput struct{ bytes.Buffer }

func (out *vaultOutput) Write(p []byte) (int, error) {
	if len(p) > (8<<20)-out.Len() {
		return 0, errors.New("vault response exceeds 8 MiB")
	}
	return out.Buffer.Write(p)
}

func (b *broker) vaultOperation(w http.ResponseWriter, r *http.Request, c scope.Context) {
	if !c.Enrolled {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var q vault.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, scope.MaxBody))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer clear(q.Data)
	defer func() {
		for _, value := range q.Values {
			clear(value)
		}
	}()
	if len(q.Executable) > 4096 || strings.ContainsAny(q.Executable, "/\x00") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if credential.InCommand([]string{q.Executable}, []byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))) {
		q.Executable = "[redacted]"
	}
	// No response bytes until disclosure accounting and audit have committed.
	var out vaultOutput
	defer func() { clear(out.Bytes()) }()
	if err := b.binding.Remote(c, q, &out); err != nil {
		switch {
		case errors.Is(err, vault.ErrPermission):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusConflict)
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Clavigo-Vault", "committed")
	w.Write(out.Bytes())
}
