// Package release selects authenticated TUF targets and checks packaged Go executables.
package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"golang.org/x/mod/semver"
)

const repo = "Brandl/clavigo"

var tag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-alpha\.[1-9][0-9]*)?$`)

func Valid(version string) bool { return tag.MatchString(version) && semver.IsValid(version) }

func fetch(url string, limit int64) ([]byte, error) {
	client := http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableCompression: true}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if strings.HasPrefix(url, metadataURL) || len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil || !strings.HasSuffix(req.URL.Hostname(), ".githubusercontent.com") {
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
		return nil, responseError(url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("incomplete or oversized release file")
	}
	return data, nil
}

type Manifest struct {
	Version string `json:"version"`
	Schema  int    `json:"schema"`
	Minimum int    `json:"minimum_schema"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	target  *metadata.TargetFiles
}

func (m Manifest) name() string {
	return fmt.Sprintf("clavigo_%s_%s_%s.tar.gz", strings.TrimPrefix(m.Version, "v"), runtime.GOOS, runtime.GOARCH)
}
func (m Manifest) Download() ([]byte, error) {
	if m.target == nil || !Valid(m.Version) {
		return nil, errors.New("missing verified update target")
	}
	archive, err := fetch("https://github.com/"+repo+"/releases/download/"+m.Version+"/"+m.name(), m.target.Length)
	if err != nil {
		return nil, err
	}
	return m.unpack(archive)
}
func (m Manifest) unpack(archive []byte) ([]byte, error) {
	if m.target == nil || m.target.VerifyLengthHashes(archive) != nil {
		return nil, errors.New("archive length or checksum mismatch")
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
