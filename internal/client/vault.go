package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

func (e Endpoint) Vault(q vault.Request, dest io.Writer) error {
	defer clear(q.Data)
	if e.Broker == "" || os.Getenv("CLAVIGO_MACHINE_FILE") == "" || os.Getenv("CLAVIGO_SERVER_CERT") == "" {
		return errors.New("vault operations require a directly pinned broker and enrolled machine")
	}
	token, err := clientToken()
	if err != nil {
		return err
	}
	// Confirm a native identity before sending any secret input. Never
	// send vault data through a gateway or use a child session for management.
	c, err := e.identity(token)
	if err != nil {
		return err
	}
	if !c.Enrolled || c.Session != "" && q.Action != "borrow" {
		return errors.New("vault access requires an enrolled parent, not a gateway or session")
	}
	data, err := json.Marshal(q)
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) > scope.MaxBody {
		return errors.New("vault request exceeds 1 MiB")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	resp, err := e.send(ctx, token, http.MethodPost, "/vault", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("vault outcome unknown; inspect before retrying: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden:
		return errors.New("vault operation not granted; check clavigo access list and ask the operator")
	case http.StatusConflict:
		return errors.New("vault operation refused; check paths, versions and existing secrets")
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Clavigo-Vault") != "committed" {
		return fmt.Errorf("vault: %s; verify the outcome before retrying", resp.Status)
	}
	if _, err := io.Copy(dest, resp.Body); err != nil {
		return errors.New("vault operation committed but output incomplete; check before retrying")
	}
	return nil
}
