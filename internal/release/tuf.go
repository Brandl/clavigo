package release

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
	"golang.org/x/mod/semver"
)

// The independently reviewed v1 envelope starts every root chain.
// Never obtain initial trust from the metadata server or a runtime setting.
//
//go:embed root.json
var root []byte

const initialRootSHA256 = "2be703b73b7d03760b37ed642de0675d8b17684dcc543bfb116aa5850eb421df"

const metadataURL = "https://raw.githubusercontent.com/Brandl/clavigo-updates/main/metadata/"

var roleFile = regexp.MustCompile(`^(timestamp|([1-9][0-9]*\.)?(snapshot|targets)|[1-9][0-9]*\.root)\.json$`)

type repository struct{}

func (repository) DownloadFile(url string, limit int64, _ time.Duration) ([]byte, error) {
	name, ok := strings.CutPrefix(url, metadataURL)
	if !ok || !roleFile.MatchString(name) {
		return nil, errors.New("unexpected update metadata path")
	}
	return fetch(url, limit)
}

// Lookup consults authenticated targets, never an unsigned release listing.
func Lookup(current, channel, requested string) (Manifest, error) {
	if fmt.Sprintf("%x", sha256.Sum256(root)) != initialRootSHA256 {
		return Manifest{}, errors.New("unexpected embedded TUF root; refusing self-update")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Manifest{}, err
	}
	targets, err := refresh(filepath.Join(home, ".local", "state", "clavigo", "updates"), root, repository{})
	if err != nil {
		return Manifest{}, fmt.Errorf("verify update metadata: %w", err)
	}
	return selectTarget(current, channel, requested, targets)
}

func refresh(path string, anchor []byte, source fetcher.Fetcher) (map[string]*metadata.TargetFiles, error) {
	store, err := openTrust(path, anchor)
	if err != nil {
		return nil, err
	}
	defer store.dir.Close()
	cfg, err := config.New(metadataURL, anchor)
	if err != nil {
		return nil, err
	}
	cfg.Fetcher = source
	cfg.MetadataStore = store
	u, err := updater.New(cfg)
	if err != nil {
		return nil, err
	}
	if err = u.Refresh(); err != nil {
		return nil, err
	}
	return u.GetTopLevelTargets(), nil
}

// Only flat, platform-specific archives from the top-level targets role are
// supported. Metadata can select a version, not a download origin or URL.
func selectTarget(current, channel, requested string, targets map[string]*metadata.TargetFiles) (Manifest, error) {
	if !Valid(current) || requested != "" && (!Valid(requested) || semver.Compare(requested, current) < 0) {
		return Manifest{}, errors.New("expected a release tag no older than the installed version")
	}
	latest := current
	suffix := "_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	for path := range targets {
		if !strings.HasPrefix(path, "clavigo_") || !strings.HasSuffix(path, suffix) {
			continue
		}
		version := "v" + strings.TrimSuffix(strings.TrimPrefix(path, "clavigo_"), suffix)
		if !Valid(version) || requested != "" && requested != version {
			continue
		}
		if requested == "" && channel != "alpha" && semver.Prerelease(version) != "" {
			continue
		}
		if semver.Compare(version, latest) > 0 {
			latest = version
		}
	}
	if requested != "" && latest != requested {
		return Manifest{}, errors.New("requested release not present in verified targets")
	}
	if latest == current {
		return Manifest{Version: current}, nil
	}
	// Never fall back to an older release if the selected entry is malformed.
	t := targets[Manifest{Version: latest}.name()]
	if t == nil || t.Length <= 0 || t.Length > 64<<20 || len(t.Hashes["sha256"]) != sha256.Size {
		return Manifest{}, errors.New("invalid archive length or SHA-256")
	}
	var m Manifest
	if t.Custom == nil || json.Unmarshal(*t.Custom, &m) != nil || m.Version != latest || m.OS != runtime.GOOS || m.Arch != runtime.GOARCH || m.Minimum < 3 || m.Schema < m.Minimum {
		return Manifest{}, errors.New("invalid Clavigo target metadata")
	}
	m.target = t
	return m, nil
}

func responseError(url string, status int) error {
	if status == http.StatusNotFound && strings.HasPrefix(url, metadataURL) {
		return &metadata.ErrDownloadHTTP{StatusCode: status, URL: url}
	}
	return fmt.Errorf("release host returned HTTP %d", status)
}
