// Package release verifies the publisher's signed update manifest before
// downloading or unpacking an executable. GitHub only supplies discovery.
package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const repo = "Brandl/clavigo"

var tag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-alpha\.[1-9][0-9]*)?$`)

func Valid(version string) bool { return tag.MatchString(version) && semver.IsValid(version) }

func fetch(url string, limit int64) ([]byte, error) {
	client := http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableCompression: true}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil || !strings.HasSuffix(req.URL.Hostname(), ".githubusercontent.com") {
			return errors.New("unexpected release redirect")
		}
		return nil
	}}
	defer client.CloseIdleConnections()
	resp, err := client.Get(url)
	if err != nil {
		return nil, errors.New("cannot reach release host")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release host returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("incomplete or oversized release file")
	}
	return data, nil
}

func Latest(current, channel string) (string, error) {
	data, err := fetch("https://api.github.com/repos/"+repo+"/releases?per_page=100", 8<<20)
	if err != nil {
		return "", err
	}
	var list []struct {
		Tag        string `json:"tag_name"`
		Draft      bool
		Prerelease bool
	}
	if json.Unmarshal(data, &list) != nil {
		return "", errors.New("invalid release list")
	}
	latest := current
	for _, r := range list {
		if !r.Draft && Valid(r.Tag) && (channel == "alpha" || !r.Prerelease && semver.Prerelease(r.Tag) == "") && semver.Compare(r.Tag, latest) > 0 {
			latest = r.Tag
		}
	}
	return latest, nil
}

type Manifest struct {
	Version  string            `json:"version"`
	Schema   int               `json:"schema"`
	Minimum  int               `json:"minimum_schema"`
	Archives map[string]string `json:"archives"`
}

func (m Manifest) name() string {
	return fmt.Sprintf("clavigo_%s_%s_%s.tar.gz", strings.TrimPrefix(m.Version, "v"), runtime.GOOS, runtime.GOARCH)
}
func base(version string) string {
	return "https://github.com/" + repo + "/releases/download/" + version + "/"
}
func Lookup(version string, key ed25519.PublicKey) (Manifest, error) {
	if !Valid(version) {
		return Manifest{}, errors.New("invalid release tag")
	}
	data, err := fetch(base(version)+"update.json", 16384)
	if err != nil {
		return Manifest{}, err
	}
	sig, err := fetch(base(version)+"update.sig", ed25519.SignatureSize)
	if err != nil {
		return Manifest{}, err
	}
	return verify(version, key, data, sig)
}
func verify(version string, key ed25519.PublicKey, data, sig []byte) (Manifest, error) {
	var m Manifest
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, data, sig) {
		return m, errors.New("release signature verification failed")
	}
	if json.Unmarshal(data, &m) != nil || m.Version != version || m.Minimum < 3 || m.Schema < m.Minimum {
		return Manifest{}, errors.New("invalid signed release metadata")
	}
	digest, err := hex.DecodeString(m.Archives[m.name()])
	if err != nil || len(digest) != sha256.Size {
		return Manifest{}, errors.New("missing target digest")
	}
	return m, nil
}
func (m Manifest) Download() ([]byte, error) {
	archive, err := fetch(base(m.Version)+m.name(), 64<<20)
	if err != nil {
		return nil, err
	}
	return m.unpack(archive)
}
func (m Manifest) unpack(archive []byte) ([]byte, error) {
	if fmt.Sprintf("%x", sha256.Sum256(archive)) != m.Archives[m.name()] {
		return nil, errors.New("archive checksum mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 128<<20))
	var binary []byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Name != "clavigo" {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > 64<<20 || binary != nil {
			return nil, errors.New("invalid executable archive entry")
		}
		binary, err = io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
	}
	info, err := buildinfo.Read(bytes.NewReader(binary))
	if err != nil || info.Path != "github.com/"+repo || info.Main.Version != m.Version {
		return nil, errors.New("unexpected executable or version")
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != runtime.GOOS || settings["GOARCH"] != runtime.GOARCH || settings["vcs.modified"] != "false" {
		return nil, errors.New("unexpected build platform or revision")
	}
	return binary, nil
}
