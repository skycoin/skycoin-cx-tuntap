package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Three public keys, made up, and the key pair of Alice in RFC 7748,
// section 5.2.
const (
	alicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	alicePublic  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

	keyOne   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" //gitleaks:allow (a made-up public key)
	keyTwo   = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" //gitleaks:allow (the public key of Alice in RFC 7748)
	keyThree = "e1c58d69a5b773a06a1ae464c0746c9e6e7f8b8f3a4b4c5d6e7f809a1b2c3d4e" //gitleaks:allow (a made-up public key)
)

func hubConfig() Config {
	c := DefaultConfig()
	c.Role = RoleHub
	c.Address = netip.MustParseAddr("10.10.0.1")
	return c
}

func TestParseConfigReadsAHubWithPeers(t *testing.T) {
	doc := `{
	  "version": 1,
	  "address": "10.10.0.1",
	  "role": "hub",
	  "port": 51821,
	  "peers": [
	    {"public_key": "` + strings.ToUpper(keyTwo) + `", "address": "10.10.0.3"},
	    {"public_key": "` + keyOne + `", "address": "10.10.0.2", "endpoint": "198.51.100.7:51820"},
	    {"public_key": "` + keyThree + `", "address": "fd00::3"}
	  ]
	}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != RoleHub || got.Port != 51821 {
		t.Errorf("the hub is %q on port %d", got.Role, got.Port)
	}
	want := []Peer{
		{PublicKey: keyOne, Address: netip.MustParseAddr("10.10.0.2"),
			Endpoint: "198.51.100.7:51820"},
		{PublicKey: keyTwo, Address: netip.MustParseAddr("10.10.0.3")},
		{PublicKey: keyThree, Address: netip.MustParseAddr("fd00::3")},
	}
	// The peers are by their addresses, and the keys in lower case.
	if len(got.Peers) != len(want) {
		t.Fatalf("the hub has peers %+v", got.Peers)
	}
	for i := range want {
		if got.Peers[i] != want[i] {
			t.Errorf("peer %d is %+v, want %+v", i+1, got.Peers[i], want[i])
		}
	}

	// An endpoint that is not there is not written.
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Count(text, `"endpoint"`) != 1 {
		t.Errorf("the file writes %d endpoints, want one:\n%s",
			strings.Count(text, `"endpoint"`), text)
	}
}

func TestParseConfigRefusesRolePortAndPeers(t *testing.T) {
	// The documents are valid except for what the name of the case says.
	hub := `{"version": 1, "address": "10.10.0.1", "role": "hub"`
	tests := []struct {
		name string
		doc  string
		want string // is in the error
	}{
		{"role is not known", `{"version": 1, "role": "server"}`, `"server"`},
		{"role is empty", `{"version": 1, "role": ""}`, `"" is not known`},
		{"port is zero", `{"version": 1, "port": 0}`, "port 0 is outside"},
		{"port is too large", `{"version": 1, "port": 65536}`, "port 65536"},
		{"port is not a number", `{"version": 1, "port": "five"}`, "port"},

		{"a client has two peers", `{"version": 1, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.1", "endpoint": "10.10.0.1:51820"},
			{"public_key": "` + keyTwo + `", "address": "10.10.0.9", "endpoint": "10.10.0.9:51820"}]}`,
			"a client has one peer"},
		{"the peer of a client has no endpoint", `{"version": 1, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.1"}]}`,
			"reaches its hub at an endpoint"},
		{"a hub has peers without an endpoint", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.2"}]}`, ""},

		{"the key of a peer is too short", hub + `, "peers": [
			{"public_key": "abcd", "address": "10.10.0.2"}]}`, "peer 1"},
		{"the key of a peer is not hex", hub + `, "peers": [
			{"public_key": "` + strings.Repeat("zz", 32) + `", "address": "10.10.0.2"}]}`, "no public key"},
		{"the key of a peer is zero", hub + `, "peers": [
			{"public_key": "` + strings.Repeat("0", 64) + `", "address": "10.10.0.2"}]}`, "zero"},
		{"the address of a peer is missing", hub + `, "peers": [
			{"public_key": "` + keyOne + `"}]}`, `"address" of the peer is missing`},
		{"the address of a peer is multicast", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "224.0.0.1"}]}`, `224.0.0.1 is a multicast address`},
		{"the address of a peer is a network", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.2/32"}]}`, "10.10.0.2/32"},
		{"a peer has the address of the machine", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.1"}]}`, "address of this machine"},
		{"two peers have one address", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.2"},
			{"public_key": "` + keyTwo + `", "address": "10.10.0.2"}]}`,
			"peer 2 has the address of peer 1"},
		{"two peers have one key", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.2"},
			{"public_key": "` + strings.ToUpper(keyOne) + `", "address": "10.10.0.3"}]}`,
			"peer 2 has the public key of an earlier peer"},
		{"a peer has an unknown field", hub + `, "peers": [
			{"public_key": "` + keyOne + `", "address": "10.10.0.2", "keepalive": 25}]}`,
			"unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tt.doc))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("the document was refused: %v\n%s", err, tt.doc)
				}
				return
			}
			if err == nil {
				t.Fatalf("the document was accepted:\n%s", tt.doc)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("the error does not say that the config is invalid: %v", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %q, it does not say %q", err, tt.want)
			}
		})
	}
}

func TestValidateEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"10.10.0.1:51820", "198.51.100.7:1", "198.51.100.7:65535",
		"[fd00::1]:51820", "[2001:db8::1]:51820",
		"hub.example.com:51820", "HUB:51820", "hub-1.example.com:51820",
		"hub.example.com.:51820", "my_hub:51820", "9lives.example:51820",
		strings.Repeat("a", 63) + ".example.com:51820",
	} {
		if err := ValidateEndpoint(endpoint); err != nil {
			t.Errorf("ValidateEndpoint(%q) gave %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{
		"10.10.0.1",             // no port
		"10.10.0.1:",            // the port is empty
		":51820",                // the host is empty
		"10.10.0.1:0",           // the port is zero
		"10.10.0.1:65536",       // the port is too large
		"10.10.0.1:five",        // the port is not a number
		"10.10.0.1:-1",          // the port is negative
		"10.10.0.1:51820 extra", // two ports
		"a b:51820",             // a space in the name
		"hub:51820\npeer=1",     // a line break in the name
		"[fd00::1:51820",        // IPv6 without its bracket
		"fd00::1:51820",         // the same, without any
		"0.0.0.0:51820",         // the unspecified address
		"224.0.0.1:51820",       // a multicast address
		"[fe80::1%eth0]:51820",  // an address with a zone
		"-hub:51820", "hub-:51820", "_hub:51820",
		"hub..com:51820", ".hub.com:51820",
		strings.Repeat("a", 64) + ".example.com:51820", // a label too long
		strings.Repeat("a.", 128) + "com:51820",        // a name too long
	} {
		if err := ValidateEndpoint(endpoint); err == nil {
			t.Errorf("ValidateEndpoint(%q) took it", endpoint)
		}
	}
}

// TestValidatePeersIsWhatTheAPICalls: the engine gives it the peers of the
// config with the new peer at the end.
func TestValidatePeers(t *testing.T) {
	c := hubConfig()
	one := Peer{PublicKey: keyOne, Address: netip.MustParseAddr("10.10.0.2")}
	two := Peer{PublicKey: keyTwo, Address: netip.MustParseAddr("10.10.0.3")}
	if err := c.ValidatePeers([]Peer{one, two}); err != nil {
		t.Errorf("two good peers gave %v", err)
	}
	bad := []struct {
		name  string
		peers []Peer
		want  string
	}{
		{"a peer is not well formed", []Peer{{PublicKey: "no", Address: one.Address}},
			"peer 1"},
		{"the last of three is not well formed",
			[]Peer{one, two, {PublicKey: keyThree}}, "peer 3"},
		{"a peer has the address of this machine",
			[]Peer{one, {PublicKey: keyTwo, Address: c.Address}}, "peer 2"},
		{"a peer has the address of another",
			[]Peer{one, {PublicKey: keyTwo, Address: one.Address}}, "peer 2 has the address of peer 1"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			err := c.ValidatePeers(tt.peers)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want an error that says %q", err, tt.want)
			}
		})
	}
}

// TestErrorsDoNotRepeatAKeyThatIsNoPublicKey: a key that is given wrongly
// may be a private key that somebody gave by mistake.
func TestErrorsDoNotRepeatAKeyThatIsNoPublicKey(t *testing.T) {
	for _, given := range []string{keyOne[:63], keyOne + "0", "QFBJZFZXNytoMzVFAktCMzVtS2hHdEhFUGxmWkEzUVE9"} {
		err := ValidatePeer(Peer{PublicKey: given, Address: netip.MustParseAddr("10.10.0.2")})
		if err == nil {
			t.Fatalf("%q was taken as a public key", given)
		}
		if strings.Contains(err.Error(), given) {
			t.Errorf("the error repeats what was given: %v", err)
		}
	}
}

func TestAConfigOfM1HasTheRoleOfANewInstallation(t *testing.T) {
	// config.json as M1 wrote it: no role, no port, no peers.
	got, err := ParseConfig([]byte(`{"version": 1, "address": "10.10.0.2", "routes": ["10.10.0.0/24"], "mtu": 1420, "up": true}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != RoleClient || got.Port != DefaultPort || len(got.Peers) != 0 {
		t.Errorf("a config of M1 reads as %+v", got)
	}
}

func TestSetPeersChangesOnlyThePeers(t *testing.T) {
	// An administrator changes the address while the server is down.
	s := testStore(t)
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir(), ConfigFile)
	edited := `{"version": 1, "address": "10.10.0.99", "role": "hub", "mtu": 1300, "up": false}`
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	peers := []Peer{
		{PublicKey: strings.ToUpper(keyOne), Address: netip.MustParseAddr("10.10.0.3")},
		{PublicKey: keyTwo, Address: netip.MustParseAddr("10.10.0.2"), Endpoint: "198.51.100.7:51820"},
	}
	if err := s.SetPeers(peers); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := hubConfig()
	want.Address = netip.MustParseAddr("10.10.0.99")
	want.MTU = 1300
	want.Up = false
	want.Peers = []Peer{
		{PublicKey: keyTwo, Address: netip.MustParseAddr("10.10.0.2"), Endpoint: "198.51.100.7:51820"},
		{PublicKey: keyOne, Address: netip.MustParseAddr("10.10.0.3")},
	}
	if !sameConfig(got, want) {
		t.Fatalf("after SetPeers:\n got %+v\nwant %+v", got, want)
	}
}

func TestSetPeersWritesTheFileWhenThereIsNone(t *testing.T) {
	s := testStore(t)
	peers := []Peer{{PublicKey: keyOne, Address: netip.MustParseAddr("10.10.0.1"),
		Endpoint: "10.10.0.1:51820"}}
	if err := s.SetPeers(peers); err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.Peers = peers
	got, err := s.Load()
	if err != nil || !sameConfig(got, want) {
		t.Fatalf("after SetPeers:\n got %+v, %v\nwant %+v", got, err, want)
	}
}

func TestSetPeersRefusesWhatCannotBeUsedAndKeepsTheFile(t *testing.T) {
	s := testStore(t)
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir(), ConfigFile)
	before := readFile(t, path)
	// A client has one peer. Two do not go into the file.
	peers := []Peer{
		{PublicKey: keyOne, Address: netip.MustParseAddr("10.10.0.1"), Endpoint: "10.10.0.1:51820"},
		{PublicKey: keyTwo, Address: netip.MustParseAddr("10.10.0.9"), Endpoint: "10.10.0.9:51820"},
	}
	if err := s.SetPeers(peers); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetPeers gave %v", err)
	}
	if got := readFile(t, path); got != before {
		t.Fatalf("the failed SetPeers changed the file:\n%s", got)
	}
	// Nor does a peer that is not well formed, when the file cannot be
	// read.
	s2 := testStore(t)
	if err := os.WriteFile(filepath.Join(s2.Dir(), ConfigFile), []byte(`{"version": 9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s2.SetPeers(nil); err == nil {
		t.Fatal("SetPeers worked although config.json cannot be read")
	}
}
