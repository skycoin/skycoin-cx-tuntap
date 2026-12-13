package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
)

// listOfCLI is the list that a path of the API names.
func listOfCLI(path string) api.List {
	if path == api.DenyPath {
		return api.ListDeny
	}
	return api.ListAllow
}

// rulesOf is what the fake server sends for the list that the path names:
// a list, and not null, when there is none.
func (s *fakeServer) rulesOf(path string) []string {
	rules := s.rules[listOfCLI(path)]
	if rules == nil {
		return []string{}
	}
	return rules
}

// seenConns is a connection table as the server sends it: a connection
// that was allowed, a message that was denied, fragments, and a connection
// over IPv6. The entry seen last comes first.
var seenConns = []api.Conn{
	{
		Verdict: api.VerdictAllow, Direction: api.DirectionOut,
		Protocol: "tcp", Src: "10.10.0.2", Dst: "10.10.0.1",
		SrcPort: 51000, DstPort: 443,
		FirstSeen: "2026-01-02T03:04:05Z", LastSeen: "2026-01-02T03:04:05Z",
		Packets: 3, Bytes: 120,
	},
	{
		Verdict: api.VerdictDeny, Direction: api.DirectionIn,
		Protocol: "icmp", Src: "10.20.0.1", Dst: "10.10.0.2",
		ICMP:      "echo request",
		FirstSeen: "2026-01-02T03:04:05Z", LastSeen: "2026-01-02T03:04:05Z",
		Packets: 1, Bytes: 32,
	},
	{
		Verdict: api.VerdictDeny, Direction: api.DirectionOut,
		Protocol: "udp", Src: "fd00::2", Dst: "fd00::1", Fragment: true,
		FirstSeen: "2026-01-02T03:04:05Z", LastSeen: "2026-01-02T03:04:05Z",
		Packets: 2, Bytes: 1536,
	},
	{
		Verdict: api.VerdictAllow, Direction: api.DirectionOut,
		Protocol: "tcp", Src: "fd00::2", Dst: "fd00::1",
		SrcPort: 51000, DstPort: 443,
		FirstSeen: "2026-01-02T03:04:05Z", LastSeen: "2026-01-02T03:04:05Z",
		Packets: 1, Bytes: 40,
	},
}

// TestAllowAndDenyList: each list as the server sends it, one rule on a
// line, "(none)" when there is none, and as JSON.
func TestAllowAndDenyList(t *testing.T) {
	server := &fakeServer{status: upStatus, rules: map[api.List][]string{
		api.ListAllow: upStatus.Filter.Allow,
		api.ListDeny:  upStatus.Filter.Deny,
	}}
	startCLI(t, server)

	stdout, stderr, code := runCLI(t, "allow", "list")
	if code != 0 || stderr != "" || stdout != "10.10.0.0/24\n" {
		t.Fatalf("allow list: exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	stdout, stderr, code = runCLI(t, "deny", "list")
	if code != 0 || stderr != "" || stdout != "10.20.0.1/32\nfd00::/8\n" {
		t.Fatalf("deny list: exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// After the rules the status is asked, for the role: on a hub the
	// lists say more (TestOnAHubTheListsSayWhoUsesItAndWhatIsReached).
	// This machine is a client, and the rules are all that is printed.
	if want := "GET " + api.AllowPath + " GET " + api.StatusPath + " GET " + api.DenyPath + " GET " + api.StatusPath; strings.Join(server.requests, " ") != want {
		t.Errorf("the server got %v, want %s", server.requests, want)
	}

	// As JSON, as the API sends the list.
	stdout, _, code = runCLI(t, "deny", "list", "--json")
	var rules []string
	if code != 0 || json.Unmarshal([]byte(stdout), &rules) != nil ||
		!slices.Equal(rules, upStatus.Filter.Deny) {
		t.Errorf("deny list --json: exit code %d, stdout %q", code, stdout)
	}

	// An empty list says so.
	server.rules[api.ListDeny] = nil
	stdout, stderr, code = runCLI(t, "deny", "list")
	if code != 0 || stderr != "" || stdout != "(none)\n" {
		t.Errorf("deny list with no rule: exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	stdout, _, code = runCLI(t, "deny", "list", "-json")
	if code != 0 || strings.TrimSpace(stdout) != "[]" {
		t.Errorf("deny list -json with no rule: exit code %d, stdout %q", code, stdout)
	}
}

// TestRuleAddSendsTheRule: an address for one machine, and a network for a
// range, of IPv4 and of IPv6. What is printed is the status that follows,
// with the lists in it.
func TestRuleAddSendsTheRule(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)

	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"allow", "add", "10.10.0.9"},
			"POST " + api.AllowPath + ` {"rule":"10.10.0.9"}`},
		{[]string{"deny", "add", "10.20.0.0/24"},
			"POST " + api.DenyPath + ` {"rule":"10.20.0.0/24"}`},
		{[]string{"deny", "add", "fd00::/8"},
			"POST " + api.DenyPath + ` {"rule":"fd00::/8"}`},
		// A rule with a protocol and a port is three words, as the
		// playbook writes it, or one.
		{[]string{"deny", "add", "10.20.0.0/24", "tcp"},
			"POST " + api.DenyPath + ` {"rule":"10.20.0.0/24 tcp"}`},
		{[]string{"deny", "add", "10.20.0.0/24", "udp", "6881-6999"},
			"POST " + api.DenyPath + ` {"rule":"10.20.0.0/24 udp 6881-6999"}`},
		{[]string{"deny", "add", "10.20.0.0/24 icmp"},
			"POST " + api.DenyPath + ` {"rule":"10.20.0.0/24 icmp"}`},
	} {
		stdout, stderr, code := runCLI(t, tt.args...)
		if code != 0 || stderr != "" ||
			!strings.Contains(stdout, "Filter:   default deny\n") ||
			!strings.Contains(stdout, "Deny:     2\n  10.20.0.1/32\n") {
			t.Errorf("%v: exit code %d, stderr %q, stdout:\n%s", tt.args, code, stderr, stdout)
		}
		if got := server.requests[len(server.requests)-1]; got != tt.want {
			t.Errorf("%v: the server got %q, want %q", tt.args, got, tt.want)
		}
	}
}

// TestRuleRemoveSendsTheRuleInThePath: the "/" of a network is escaped, so
// that the rule is one piece of the path.
func TestRuleRemoveSendsTheRuleInThePath(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)

	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"allow", "remove", "10.10.0.9"},
			"DELETE " + api.AllowPath + "/10.10.0.9"},
		{[]string{"deny", "remove", "10.20.0.0/24"},
			"DELETE " + api.DenyPath + "/10.20.0.0%2F24"},
		{[]string{"deny", "remove", "fd00::/8"},
			"DELETE " + api.DenyPath + "/fd00::%2F8"},
		// The spaces of a rule with a protocol and a port are escaped
		// too, so that it is one piece of the path.
		{[]string{"deny", "remove", "0.0.0.0/0", "tcp", "80"},
			"DELETE " + api.DenyPath + "/0.0.0.0%2F0%20tcp%2080"},
		{[]string{"deny", "remove", "10.20.0.0/24 icmp"},
			"DELETE " + api.DenyPath + "/10.20.0.0%2F24%20icmp"},
	} {
		stdout, stderr, code := runCLI(t, tt.args...)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "State:    up\n") {
			t.Errorf("%v: exit code %d, stderr %q", tt.args, code, stderr)
		}
		if got := server.requests[len(server.requests)-1]; got != tt.want {
			t.Errorf("%v: the server got %q, want %q", tt.args, got, tt.want)
		}
	}
}

// TestARuleRequestThatTheServerRefuses: a rule that the list has already,
// and one that it has not. The message of the server is said as it is,
// and the exit code is 1.
func TestARuleRequestThatTheServerRefuses(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)
	server.addErr = errors.New("the allow list has the rule 10.10.0.9/32 already")
	server.addCode = http.StatusConflict
	server.removeErr = errors.New("the deny list has no rule 10.20.0.9/32")
	server.removeCode = http.StatusNotFound

	_, stderr, code := runCLI(t, "allow", "add", "10.10.0.9")
	if code != 1 || stderr != "tuntap: "+server.addErr.Error()+"\n" {
		t.Errorf("allow add: exit code %d, stderr %q", code, stderr)
	}
	_, stderr, code = runCLI(t, "deny", "remove", "10.20.0.9")
	if code != 1 || stderr != "tuntap: "+server.removeErr.Error()+"\n" {
		t.Errorf("deny remove: exit code %d, stderr %q", code, stderr)
	}
}

// TestConns: as a table, and as JSON. It asks the API at /v1/conns.
func TestConns(t *testing.T) {
	server := &fakeServer{status: upStatus, conns: seenConns}
	startCLI(t, server)
	stdout, stderr, code := runCLI(t, "conns")
	if code != 0 || stderr != "" {
		t.Fatalf("conns: exit code %d, stderr %q", code, stderr)
	}
	// Each column is as wide as its widest word, and two spaces wider;
	// the last is printed as it is.
	line := func(verdict, dir, protocol, src, dst, first, last, packets, bytes string) string {
		return fmt.Sprintf("%-9s%-5s%-19s%-17s%-15s%-22s%-22s%-9s%s\n",
			verdict, dir, protocol, src, dst, first, last, packets, bytes)
	}
	at := "2026-01-02T03:04:05Z" // days ago: printed as it is
	want := "Connections: 4\n" +
		line("Verdict", "Dir", "Protocol", "Source", "Destination", "First seen", "Last seen", "Packets", "Bytes") +
		line("allow", "out", "tcp", "10.10.0.2:51000", "10.10.0.1:443", at, at, "3", "120 B") +
		line("deny", "in", "icmp echo request", "10.20.0.1", "10.10.0.2", at, at, "1", "32 B") +
		line("deny", "out", "udp fragment", "fd00::2", "fd00::1", at, at, "2", "1.5 kB") +
		line("allow", "out", "tcp", "[fd00::2]:51000", "[fd00::1]:443", at, at, "1", "40 B")
	if stdout != want {
		t.Fatalf("the CLI printed:\n%s\nwant:\n%s", stdout, want)
	}
	if want := "GET " + api.ConnsPath; strings.Join(server.requests, " ") != want {
		t.Errorf("the server got %v, want %s", server.requests, want)
	}

	stdout, _, code = runCLI(t, "conns", "-json")
	var conns []api.Conn
	if code != 0 || json.Unmarshal([]byte(stdout), &conns) != nil ||
		!slices.Equal(conns, seenConns) {
		t.Errorf("conns -json: exit code %d, stdout %q", code, stdout)
	}
}

// TestNoConns: an empty table says so.
func TestNoConns(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus, conns: []api.Conn{}})
	stdout, stderr, code := runCLI(t, "conns")
	if code != 0 || stderr != "" || stdout != "Connections: (none)\n" {
		t.Fatalf("conns: exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// TestOnAHubTheListsSayWhoUsesItAndWhatIsReached: on a hub "allow list"
// and "deny list" print the rules of the list, as on every machine, and
// under them what the lists of a hub say (S6-05): what the clients may
// reach through the hub, and which clients may use it, each with whether
// it is online now. As JSON the answer is the rules, as the API sends them.
func TestOnAHubTheListsSayWhoUsesItAndWhatIsReached(t *testing.T) {
	recent := time.Now().Add(-12 * time.Second).UTC().Format(time.RFC3339)
	hub := api.Status{
		Version: "1.2.3", State: api.StateUp, Role: "hub", Address: "10.10.0.1",
		Filter: api.FilterStatus{Default: "deny",
			Allow: []string{"0.0.0.0/0", "::/0"}, Deny: []string{"10.10.0.3/32", "203.0.113.0/24"}},
		Peers: []api.PeerStatus{
			// Online, and not named by the deny list.
			{PublicKey: aKeyCLI(2), Address: "10.10.0.2", Address6: "fd00::2", LastHandshake: recent, Online: true,
				Use: []api.PeerUse{
					{Address: "10.10.0.2", Forwarded: true, Hub: true, By: "allow", Rule: "0.0.0.0/0"},
					{Address: "fd00::2", Forwarded: true, Hub: true, By: "allow", Rule: "::/0"}}},
			// Named by the deny list, and not heard.
			{PublicKey: aKeyCLI(3), Address: "10.10.0.3",
				Use: []api.PeerUse{
					{Address: "10.10.0.3", DeniedBy: "10.10.0.3/32", By: "deny", Rule: "10.10.0.3/32"}}},
			// One of its two addresses is named.
			{PublicKey: aKeyCLI(4), Address: "10.10.0.4", Address6: "fd00::4", LastHandshake: recent, Online: true,
				Use: []api.PeerUse{
					{Address: "10.10.0.4", DeniedBy: "10.10.0.4/31", By: "deny", Rule: "10.10.0.4/31"},
					{Address: "fd00::4", Forwarded: true, Hub: true, By: "allow", Rule: "::/0"}}},
		},
	}
	server := &fakeServer{status: hub, rules: map[api.List][]string{
		api.ListAllow: hub.Filter.Allow, api.ListDeny: hub.Filter.Deny}}
	startCLI(t, server)

	view := `
This machine is a hub. Its lists say what its clients may reach, and
which clients may use it.

What the clients may reach through the hub:
  Default:  deny: an address in neither list is not reached
  Allow:    0.0.0.0/0, ::/0
  Deny:     10.10.0.3/32, 203.0.113.0/24
  The deny list wins over the allow list.

Which clients may use the hub (2 of 3 online now):
  Client              Now      May use the hub                             May reach the hub itself                         Handshake
  10.10.0.2, fd00::2  online   yes                                         yes: allow 0.0.0.0/0, ::/0                       12s ago
  10.10.0.3           offline  no: deny 10.10.0.3/32                       no: deny 10.10.0.3/32                            (none)
  10.10.0.4, fd00::4  online   10.10.0.4 no: deny 10.10.0.4/31; fd00::4 yes  10.10.0.4 no: deny 10.10.0.4/31; fd00::4 yes: allow ::/0  12s ago

A client that the deny list names is forwarded nothing. A client is
online when it made a handshake in the last 3 minutes.
`
	// The columns are as wide as what is in them, and a handshake is said
	// by how long ago it was: the test compares the words, and not the
	// spaces between them or the second.
	words := func(text string) string {
		text = regexp.MustCompile(`[0-9]+s ago`).ReplaceAllString(text, "some seconds ago")
		return strings.Join(strings.Fields(text), " ")
	}
	for _, list := range []struct{ name, rules string }{
		{"allow", "0.0.0.0/0\n::/0\n"},
		{"deny", "10.10.0.3/32\n203.0.113.0/24\n"},
	} {
		stdout, stderr, code := runCLI(t, list.name, "list")
		if code != 0 || stderr != "" {
			t.Fatalf("%s list on a hub: exit code %d, stderr %q", list.name, code, stderr)
		}
		if !strings.HasPrefix(stdout, list.rules+"\nThis machine is a hub.") {
			t.Errorf("%s list on a hub begins with\n%s\nwant the rules first, each on a line, as on every machine", list.name, stdout)
		}
		if got := words(strings.TrimPrefix(stdout, list.rules)); got != words(view) {
			t.Errorf("%s list on a hub printed under the rules:\n%s\nwant:\n%s", list.name, strings.TrimPrefix(stdout, list.rules), view)
		}
	}

	// As JSON: the rules, and nothing of the hub.
	stdout, _, code := runCLI(t, "deny", "list", "-json")
	var rules []string
	if code != 0 || json.Unmarshal([]byte(stdout), &rules) != nil || !slices.Equal(rules, hub.Filter.Deny) {
		t.Errorf("deny list -json on a hub: exit code %d, %q; want the rules as the API sends them", code, stdout)
	}

	// "peer list" and "status" say it with each peer.
	server.peers = hub.Peers
	stdout, _, _ = runCLI(t, "peer", "list")
	for _, want := range []string{
		"  Online:     yes\n  Forwarded:  yes\n  Hub itself: yes: allow 0.0.0.0/0, ::/0\n",
		"  Online:     no\n  Forwarded:  no: deny 10.10.0.3/32\n  Hub itself: no: deny 10.10.0.3/32\n",
		"  Forwarded:  10.10.0.4 no: deny 10.10.0.4/31; fd00::4 yes\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("peer list on a hub printed:\n%s\nwant in it:\n%s", stdout, want)
		}
	}

	// A hub without a client, with the default "allow".
	hub.Peers, hub.Filter = nil, api.FilterStatus{Default: "allow", Allow: []string{}, Deny: []string{}}
	server.status, server.rules = hub, map[api.List][]string{}
	stdout, _, _ = runCLI(t, "allow", "list")
	for _, want := range []string{"(none)\n\nThis machine is a hub.",
		"  Default:  allow: an address in neither list is reached\n  Allow:    (none)\n  Deny:     (none)\n",
		"Which clients may use the hub (0 of 0 online now):\n  (none)\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("allow list on a hub without a client printed:\n%s\nwant in it:\n%s", stdout, want)
		}
	}
}
