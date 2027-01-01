package broker

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Brandl/clavigo/internal/credential"
)

// Read ONLY during an explicit offline owner migration. A damaged new file
// must never be treated as an opportunity to enroll a replacement authority.
type legacyOperator struct {
	Salt      []byte             `json:"salt"`
	Operator  []byte             `json:"operator_certificate"`
	Server    []byte             `json:"broker_certificate"`
	ServerKey ed25519.PrivateKey `json:"broker_private_key"`
}

func priorOperator(path string) (legacyOperator, error) {
	var old legacyOperator
	raw, err := credential.ReadPrivate(path)
	if os.IsNotExist(err) {
		return old, nil
	}
	if err != nil {
		return old, err
	}
	defer clear(raw)
	if json.Unmarshal(raw, &old) == nil && len(old.Salt) == 16 && len(old.ServerKey) == ed25519.PrivateKeySize {
		canonical, err := json.Marshal(old)
		defer clear(canonical)
		if err == nil && bytes.Equal(canonical, raw) {
			if _, err = reviewTLS(old.Server, old.ServerKey, old.Operator, true); err == nil {
				return old, nil
			}
		}
	}
	clear(old.ServerKey)
	return legacyOperator{}, errors.New("operator path in use; never replace an existing identity")
}

// The original paired registration recorded this digest after independent
// verification. A path or freshly supplied salt is not a trust anchor.
func (old legacyOperator) digest() string {
	if len(old.Operator) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(append(bytes.Clone(old.Salt), old.Operator...)))
}
