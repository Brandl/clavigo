package broker

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

type operatorFile struct {
	Salt []byte `json:"salt"`
	Hash []byte `json:"argon2id_v1"`
}

func passwordHash(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 3, 64*1024, 4, 32)
}

func InitOperator(path string) error {
	var password []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "New operator password: ")
		p, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		password = p
	} else {
		input := bufio.NewScanner(os.Stdin)
		if input.Scan() {
			password = input.Bytes()
		}
		if err := input.Err(); err != nil {
			return err
		}
	}
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("use an operator password of 12 to 1024 bytes")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(f).Encode(operatorFile{salt, passwordHash(password, salt)}), f.Close())
}

func (b *broker) localLogin(path string) (http.HandlerFunc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var user operatorFile
	if json.Unmarshal(data, &user) != nil || len(user.Salt) != 16 || len(user.Hash) != 32 {
		return nil, errors.New("invalid operator file")
	}
	// One operator, one password check at a time. Never queue Argon2 work.
	var mu sync.Mutex
	var retry time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		password := r.PostFormValue("password")
		if !mu.TryLock() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if time.Now().Before(retry) {
			mu.Unlock()
			http.Error(w, "Wait a moment before trying again", http.StatusTooManyRequests)
			return
		}
		if subtle.ConstantTimeCompare(passwordHash([]byte(password), user.Salt), user.Hash) != 1 {
			retry = time.Now().Add(2 * time.Second)
			mu.Unlock()
			http.Error(w, "Sign-in failed", http.StatusUnauthorized)
			return
		}
		mu.Unlock()
		b.review(w, r.PathValue("id"))
	}, nil
}
