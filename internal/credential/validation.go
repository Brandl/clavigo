package credential

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var variable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func ValidVariable(name string) bool {
	return variable.MatchString(name) && !strings.HasPrefix(name, "CLAVIGO_")
}

var resourceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)
var bearerToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

func ValidName(s string) bool  { return resourceName.MatchString(s) }
func ValidToken(s string) bool { return bearerToken.MatchString(s) }

const Disclosure = "--disclose"

func ValidOrigin(origin string) bool {
	u, err := HTTPS(origin)
	return err == nil && origin == "https://"+u.Host && !strings.HasSuffix(origin, ":")
}

func HTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS endpoint without user info or fragment")
	}
	return u, nil
}
