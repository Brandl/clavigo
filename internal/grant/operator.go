package grant

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"

	"github.com/Brandl/clavigo/internal/credential"
)

// Operator stores the review server identity, executor and wrapped owner keys.
// The password-derived login private key is never written here.
type Operator struct {
	Salt      []byte             `json:"salt"`
	Operator  []byte             `json:"operator_certificate"`
	Server    []byte             `json:"broker_certificate"`
	ServerKey ed25519.PrivateKey `json:"broker_private_key"`
	Executor  []byte             `json:"executor_key"`
	Authority Authority          `json:"authority"`
}

func (u Operator) ValidAuthority() bool {
	expected := u.Authority.Identity.Executor
	_, err := Private(u.Executor, expected)
	return err == nil && u.Authority.Valid(expected)
}

func ReadOperator(path string) (Operator, error) {
	if _, err := os.Lstat(path + ".pending"); !os.IsNotExist(err) {
		return Operator{}, errors.New("password change interrupted; run clavigo passwd on the vault host")
	}
	return LoadOperator(path)
}

// LoadOperator is used directly only to reconcile a pending password change.
func LoadOperator(path string) (Operator, error) {
	var user Operator
	data, err := credential.ReadPrivate(path)
	if err != nil {
		return user, err
	}
	defer clear(data)
	if json.Unmarshal(data, &user) != nil || len(user.Salt) != 16 || len(user.ServerKey) != ed25519.PrivateKeySize || !user.ValidAuthority() {
		clear(user.ServerKey)
		clear(user.Executor)
		return Operator{}, errors.New("invalid or unprovisioned operator file; preserve the original installation")
	}
	return user, nil
}
