package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"golang.org/x/term"
)

// There is no discovery or default key. Both commands take the public key
// selected by the caller, never one returned alongside a signature.
func signingKey(path string) (ed25519.PublicKey, error) {
	data, err := credential.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	// pem.Decode skips leading garbage and even invalid preceding blocks.
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) || bytes.Count(data, []byte("-----BEGIN")) != 1 {
		return nil, errors.New("expected a single PUBLIC KEY PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	public, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("expected an Ed25519 public key")
	}
	return public, nil
}

func (e Endpoint) Sign(name, path string) error {
	if term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("redirect the binary signature to a file or pipe")
	}
	key, err := signingKey(path)
	if err != nil {
		return err
	}
	message, err := credential.ReadMessage(os.Stdin)
	if err != nil {
		return err
	}
	defer clear(message)
	contribute := func(id string, body io.Reader) ([]byte, error) {
		denied := errors.New("cannot verify signing grant against the paired authority, recipient and exact input; no contribution sent")
		var offer grant.SignOffer
		data, err := io.ReadAll(io.LimitReader(body, 16385))
		if err != nil || len(data) > 16384 || json.Unmarshal(data, &offer) != nil {
			return nil, denied
		}
		file := os.Getenv("CLAVIGO_MACHINE_FILE")
		pin, err := AuthorityPin()
		if err != nil {
			return nil, denied
		}
		pair, err := machineCertificate(file)
		if err != nil {
			return nil, denied
		}
		bound, err := grant.MachineKey(pair.Leaf)
		if err != nil {
			return nil, denied
		}
		raw, err := credential.ReadPrivate(filepath.Join(filepath.Dir(file), "recipient.key"))
		if err != nil {
			return nil, denied
		}
		defer clear(raw)
		recipient, err := grant.Private(raw, bound)
		if err != nil {
			return nil, denied
		}
		inner, err := offer.Contribute(pin, recipient, pair.Leaf.Subject.CommonName, id, name, key, message, time.Now())
		if err != nil {
			return nil, denied
		}
		return inner, nil
	}
	return e.exchange("/sign/"+name+"/"+hex.EncodeToString(key), signatureRoute, string(message), nil, contribute, func(r io.Reader) error {
		sig, err := io.ReadAll(io.LimitReader(r, ed25519.SignatureSize+1))
		if err != nil || !ed25519.Verify(key, message, sig) {
			return errors.New("invalid detached signature from broker")
		}
		_, err = os.Stdout.Write(sig)
		return err
	})
}

func Verify(publicPath, signaturePath string) error {
	key, err := signingKey(publicPath)
	if err != nil {
		return err
	}
	sig, err := credential.ReadFile(signaturePath)
	if err != nil {
		return err
	}
	message, err := credential.ReadMessage(os.Stdin)
	if err != nil {
		return err
	}
	defer clear(message)
	if !ed25519.Verify(key, message, sig) {
		return errors.New("invalid Ed25519 signature")
	}
	_, err = fmt.Println("Ed25519 signature verified.")
	return err
}
