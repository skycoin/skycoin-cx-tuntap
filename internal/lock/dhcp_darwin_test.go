package lock

import (
	"strings"
	"testing"
)

// A server of DHCP may answer to the address it is about to give, and not
// to the broadcast. With a lock that stops that answer, a machine that
// starts with the kill switch on gets no address (23 December 2026).
func TestTheAnswerOfDHCPComesInWhateverAddressItGoesTo(t *testing.T) {
	for _, name := range []string{"", "utun9"} {
		for _, stay := range []bool{false, true} {
			rules := ruleset(name, stay)
			block := strings.Index(rules, "block ")
			for _, want := range []string{
				"pass in quick inet proto udp from any port 67 to any port 68 user root no state ",
				"pass in quick inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546 user root no state ",
			} {
				at := strings.Index(rules, want)
				if at < 0 || at > block {
					t.Errorf("ruleset(%q, %v): %q is not there before the blocks:\n%s", name, stay, want, rules)
				}
			}
		}
	}
}
