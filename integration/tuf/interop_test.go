// Package tuf tests public fixtures from a separate metadata producer. It has
// no signing code, trust overrides, production endpoints or network transport.
package tuf

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

var fixture = flag.String("fixture", "", "directory containing public TUF test data")
var target = flag.String("target", "probe.txt", "logical target filename")

const origin = "https://fixtures.invalid/"

var signature = regexp.MustCompile(`"sig"\s*:\s*"[0-9a-fA-F]`)

type repository struct {
	root    *os.Root
	change  string
	changed bool
}

func (r *repository) DownloadFile(url string, limit int64, _ time.Duration) ([]byte, error) {
	name, ok := strings.CutPrefix(url, origin)
	if !ok || strings.ContainsAny(name, "/\\") {
		return nil, errors.New("expected a flat fixture repository")
	}
	f, err := r.root.Open("metadata/" + name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound, URL: url}
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("oversized metadata: %s", name)
	}
	if r.change != "" && (name == r.change || strings.HasSuffix(name, "."+r.change)) {
		// Corrupt every signature, including surplus threshold signatures,
		// without changing the signed object or the metadata length.
		for _, match := range signature.FindAllIndex(data, -1) {
			i := match[1] - 1
			if data[i] == '0' {
				data[i] = '1'
			} else {
				data[i] = '0'
			}
			r.changed = true
		}
	}
	return data, nil
}

func TestInterop(t *testing.T) {
	if *fixture == "" {
		t.Skip("supply -fixture with public test data")
	}
	root, err := os.OpenRoot(*fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	anchor, err := root.ReadFile("trusted-root.json")
	if err != nil {
		t.Fatal(err)
	}
	body, err := root.ReadFile("targets/" + *target)
	if err != nil {
		t.Fatal(err)
	}
	changes := []string{"valid", "timestamp.json", "snapshot.json", "targets.json"}
	trusted, err := trustedmetadata.New(anchor)
	if err != nil {
		t.Fatal(err)
	}
	// Stationary repositories have no successor. For rotating fixtures test
	// the exact next root, not an assumed version or a later root in the chain.
	next := fmt.Sprintf("%d.root.json", trusted.Root.Signed.Version+1)
	successor, err := root.ReadFile("metadata/" + next)
	if err == nil {
		changes = append(changes, next)
		t.Run("rotation", func(t *testing.T) {
			if _, err := trusted.UpdateRoot(successor); err != nil {
				t.Fatal(err)
			}
			if _, err := trusted.UpdateRoot(successor); err == nil {
				t.Fatal("accepted replayed root")
			}
		})
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, change := range changes {
		t.Run(change, func(t *testing.T) {
			cfg, err := config.New(origin, anchor)
			if err != nil {
				t.Fatal(err)
			}
			repo := &repository{root: root, change: change}
			cfg.Fetcher = repo
			cfg.LocalMetadataDir = t.TempDir()
			cfg.LocalTargetsDir = t.TempDir()
			u, err := updater.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = u.Refresh()
			if change != "valid" {
				if !repo.changed || err == nil {
					t.Fatalf("expected rejection after changing %s: %v", change, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			info, err := u.GetTargetInfo(*target)
			if err != nil {
				t.Fatal(err)
			}
			if err := info.VerifyLengthHashes(body); err != nil {
				t.Fatal(err)
			}
			if len(body) == 0 {
				t.Fatal("expected nonempty test target")
			}
			body[0] ^= 1
			if info.VerifyLengthHashes(body) == nil {
				t.Fatal("accepted modified target")
			}
		})
	}
}
