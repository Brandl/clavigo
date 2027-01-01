package integration

import (
	"bytes"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestUpdateBackup(t *testing.T) {
	bin := build(t)
	for _, flag := range []string{"default", "--backup-vault=true", "--backup-vault=false"} {
		t.Run(flag, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "vault.db")
			env := []string{"CLAVIGO_VAULT=" + path, "CLAVIGO_KEY_FILE=" + filepath.Join(dir, "vault.key"), "CLAVIGO_OPERATOR_FILE=" + filepath.Join(dir, "operator.json")}
			run := func(ok bool, args ...string) []byte {
				t.Helper()
				cmd := exec.CommandContext(t.Context(), bin, args...)
				cmd.Env = env
				out, err := withPassword(t, cmd, password).CombinedOutput()
				if (err == nil) != ok {
					t.Fatalf("%v: %v: %s", args, err, out)
				}
				return out
			}
			run(true, "init")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(`DROP TABLE scoped_uses;DROP TABLE scoped_leaves;DROP TABLE scoped_grants;DROP TABLE machine_authorities; DROP TABLE tuf_versions; DROP TABLE tuf_keys; PRAGMA user_version=8`); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			args := []string{"update", "--database"}
			if flag != "default" {
				args = append(args, flag)
			}
			run(false, "update", "--database", "--backup-vault=maybe", "--yes")
			preview := run(true, append(args, "--check", "--json")...)
			want := flag != "--backup-vault=false"
			if !bytes.Contains(preview, []byte(`"reset_authority":true`)) || bytes.Contains(preview, []byte(`"backup_vault":true`)) != want {
				t.Fatal("wrong backup plan")
			}
			dest := path + ".schema8.backup"
			if _, err = os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("check created backup")
			}
			out := run(true, append(args, "--yes")...)
			if !bytes.Contains(out, []byte("retires all machine enrollments")) || !want && !bytes.Contains(out, []byte("Warning: --backup-vault=false")) {
				t.Fatal("missing warning")
			}
			st, err := os.Stat(dest)
			if want && (err != nil || st.Size() == 0) || !want && !os.IsNotExist(err) {
				t.Fatal("unexpected backup state")
			}
			run(true, "vault", "check")
		})
	}
}
