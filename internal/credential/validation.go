package credential

import (
	"errors"
	"net/url"
	"regexp"
)

var resourceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)
var bearerToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

func ValidName(s string) bool  { return resourceName.MatchString(s) }
func ValidToken(s string) bool { return bearerToken.MatchString(s) }

const Disclosure = "--disclose"

func HTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS endpoint without user info or fragment")
	}
	return u, nil
}
