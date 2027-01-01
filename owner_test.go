package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/vault"
)

func TestPasswordCommitPoint(t *testing.T) {
	dir := t.TempDir()
	op, key := filepath.Join(dir, "operator.json"), filepath.Join(dir, "vault.key")
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", key)
	old, next := []byte("original fixture password"), []byte("changed fixture password")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(vault.InitProtected(old))
	must(broker.WriteOperator(op, old))
	owner, err := vault.AuthenticateOwner(old)
	must(err)
	defer owner.Clear()
	pending := op + ".pending"
	must(os.WriteFile(pending, []byte("not an identity"), 0600))
	if finishPassword(op, old) == nil {
		t.Fatal("accepted foreign pending file")
	}
	must(os.Remove(pending))
	must(broker.WriteOperator(pending, next))
	if finishPassword(op, next) == nil {
		t.Fatal("accepted replacement issuer during interrupted change")
	}
	must(os.Remove(pending))
	// A power loss just before the wrapped key rename leaves the old password valid.
	must(broker.RewrapOperator(op, pending, old, next))
	must(finishPassword(op, old))
	must(broker.CheckOperator(op, old))
	// A power loss just after the rename requires completion with the new password.
	must(broker.RewrapOperator(op, pending, old, next))
	must(owner.Stage(key+".stage", next))
	must(os.Rename(key+".stage", key))
	if _, err = vault.AuthenticateOwner(old); err == nil {
		t.Fatal("accepted old password")
	}
	current, err := vault.AuthenticateOwner(next)
	must(err)
	defer current.Clear()
	must(finishPassword(op, next))
	must(broker.CheckOperator(op, next))
	if _, err = os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("uncommitted operator")
	}
}
