package credential

import (
	"regexp"
	"time"
)

// A separate TLS protocol on the direct port, never an unauthenticated HTTP route.
const PairingProtocol = "clavigo-pair/2"
const PairingWindow = 5 * time.Minute

var pairingCode = regexp.MustCompile(`^[0-9]{3}-[0-9]{3}$`)

func ValidPairingCode(code string) bool { return pairingCode.MatchString(code) }

func ValidMachineName(name string) bool {
	return len(name) <= 63 && ValidName(name) && name != "operator"
}
