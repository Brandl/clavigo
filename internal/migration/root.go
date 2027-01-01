package migration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

// The caller supplies the independently trusted root, never one discovered
// in the source database. A self-signature alone does not establish trust.
func (p SigningPlan) matchesRoot(anchor []byte) bool {
	if len(anchor) == 0 || len(anchor) > 1<<20 || sha256.Sum256(anchor) != p.Root || len(p.Roles) != 3 {
		return false
	}
	trusted, err := trustedmetadata.New(anchor)
	if err != nil {
		return false
	}
	root := trusted.Root
	offline := root.Signed.Roles[metadata.ROOT]
	if offline == nil || root.Signed.IsExpired(time.Now()) || root.VerifyDelegate(metadata.ROOT, root) != nil {
		return false
	}
	seen := map[string]bool{}
	for _, r := range p.Roles {
		if seen[r.Name] || !slices.Contains([]string{metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP}, r.Name) {
			return false
		}
		seen[r.Name] = true
		role := root.Signed.Roles[r.Name]
		if role == nil || role.Threshold != 1 || len(role.KeyIDs) != 1 {
			return false
		}
		id := role.KeyIDs[0]
		key := root.Signed.Keys[id]
		if key == nil || slices.Contains(offline.KeyIDs, id) {
			return false
		}
		actual, err := key.ID()
		if err != nil || actual != id {
			return false
		}
		pub, err := key.ToPublicKey()
		if err != nil {
			return false
		}
		ed, ok := pub.(ed25519.PublicKey)
		if !ok || !bytes.Equal(ed, r.Public) {
			return false
		}
	}
	return true
}
