package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
)

func TestDefaultConfigIsValid(t *testing.T) {
	c := DefaultConfig()
	if err := c.Validate(); err != nil {
		t.Fatalf("the default config is not valid: %v", err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("the default config cannot be read back: %v", err)
	}
	if !sameConfig(back, c) {
		t.Fatalf("after reading back:\n got %+v\nwant %+v", back, c)
	}
}

func TestParseConfigGivesDefaults(t *testing.T) {
	// The document has only what an administrator must write.
	got, err := ParseConfig([]byte(`{"version": 1, "address": "192.168.90.7"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.Address = netip.MustParseAddr("192.168.90.7")
	if !sameConfig(got, want) {
		t.Fatalf(" got %+v\nwant %+v", got, want)
	}
}

func TestParseConfigKeepsWhatIsWritten(t *testing.T) {
	doc := `{
	  "version": 1,
	  "address": "fd00::5",
	  "address4": "10.20.0.5",
	  "routes": ["10.20.0.0/16", "fd00::/64"],
	  "mtu": 1300,
	  "up": false
	}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Version:       ConfigVersion,
		Address:       netip.MustParseAddr("fd00::5"),
		SecondAddress: netip.MustParseAddr("10.20.0.5"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("10.20.0.0/16"),
			netip.MustParsePrefix("fd00::/64"),
		},
		MTU: 1300,
		// What the document does not name: the values of a new installation.
		Filter: DefaultFilter(),
	}
	if !sameConfig(got, want) {
		t.Fatalf(" got %+v\nwant %+v", got, want)
	}
}

func TestParseConfigBringsRoutesIntoOneForm(t *testing.T) {
	// Bits after the network, the same route twice, and another order.
	doc := `{"version": 1, "address": "10.10.0.9", "routes": ["10.0.1.9/24", "10.0.2.0/24", "10.0.0.0/8", "10.0.1.7/24"]}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	var text []string
	for _, route := range got.Routes {
		text = append(text, route.String())
	}
	want := []string{"10.0.0.0/8", "10.0.1.0/24", "10.0.2.0/24"}
	if strings.Join(text, " ") != strings.Join(want, " ") {
		t.Fatalf("got routes %v, want %v", text, want)
	}
}

func TestMarshalWritesEmptyRoutesAsList(t *testing.T) {
	c := DefaultConfig()
	c.Routes = nil
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"routes":[]`) {
		t.Fatalf("%s has no empty list for the routes", data)
	}
	back, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("cannot read back: %v", err)
	}
	if len(back.Routes) != 0 {
		t.Fatalf("after reading back there are routes: %v", back.Routes)
	}
}

// TestParseConfigPassesOverAByteOrderMark proves that a config.json with the
// byte order mark of UTF-8 in front is read like one without. Windows
// PowerShell 5.1 saves a file with it ("Set-Content -Encoding UTF8"), and an
// administrator makes a hub that way (R2-01).
func TestParseConfigPassesOverAByteOrderMark(t *testing.T) {
	doc := `{"version": 1, "address": "10.10.0.1", "role": "hub"}`
	plain, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	marked := append([]byte("\xef\xbb\xbf"), doc...)
	got, err := ParseConfig(marked)
	if err != nil {
		t.Fatalf("a file with the byte order mark was refused: %v", err)
	}
	if !sameConfig(got, plain) {
		t.Fatalf(" got %+v\nwant %+v", got, plain)
	}
}

func TestParseConfigRefusesTheFile(t *testing.T) {
	// The version of this program, and the one after it.
	this, next := strconv.Itoa(ConfigVersion), strconv.Itoa(ConfigVersion+1)
	tests := []struct {
		name string
		doc  string
		want string // is in the error
	}{
		{"not JSON", `{`, "invalid config"},
		{"two values", `{"version": 1} {"version": 1}`, "after top-level value"},
		{"no version", `{"address": "10.10.0.2"}`, `"version" is missing`},
		{"a newer version", `{"version": ` + next + `, "address": "10.10.0.2"}`,
			"it has version " + next + ", and this program reads versions 1 to " + this},
		{"version zero", `{"version": 0, "address": "10.10.0.2"}`,
			"it has version 0, and this program reads versions 1 to " + this},
		{
			// A field of a newer version is not reported: the
			// version is refused first.
			"other version with a field we do not know",
			`{"version": ` + next + `, "address": "10.10.0.2", "something": "new"}`,
			"it has version " + next,
		},
		{"unknown field", `{"version": 1, "address": "10.10.0.2", "adress": "10.10.0.3"}`, "unknown field"},
		{"wrong type", `{"version": 1, "address": "10.10.0.2", "mtu": "big"}`, "mtu"},
		{"address is empty", `{"version": 1, "address": ""}`, "address is missing"},
		{"address is not an IP", `{"version": 1, "address": "10.10.0.300"}`, `10.10.0.300`},
		{"address is a network", `{"version": 1, "address": "10.10.0.2/24"}`, `10.10.0.2/24`},
		{"address is IPv4 in IPv6", `{"version": 1, "address": "::ffff:10.10.0.2"}`, "write it as 10.10.0.2"},
		{"address is unspecified", `{"version": 1, "address": "0.0.0.0"}`, "unspecified"},
		{"address is unspecified v6", `{"version": 1, "address": "::"}`, "unspecified"},
		{"address is loopback", `{"version": 1, "address": "127.0.0.1"}`, "loopback"},
		{"address is loopback v6", `{"version": 1, "address": "::1"}`, "loopback"},
		{"address is multicast", `{"version": 1, "address": "224.0.0.1"}`, "multicast"},
		{"address is link local", `{"version": 1, "address": "169.254.1.1"}`, "link-local"},
		{"address is link local v6", `{"version": 1, "address": "fe80::1"}`, "link-local"},
		{"address is broadcast", `{"version": 1, "address": "255.255.255.255"}`, "broadcast"},
		// The second address of a machine (R6-02): one more, of the other
		// family, under the key of its family.
		{"the second address is of the family of the first",
			`{"version": 5, "address": "10.10.0.2", "address6": "10.10.0.3"}`,
			`"address6" is 10.10.0.3, which is of IPv4`},
		{"address4 holds an address of IPv6",
			`{"version": 5, "address": "fd00::2", "address4": "fd00::3"}`,
			`"address4" is fd00::3, which is of IPv6`},
		{"both second addresses are given",
			`{"version": 5, "address": "10.10.0.2", "address4": "10.10.0.3", "address6": "fd00::3"}`,
			`"address4" and "address6" are both given`},
		{"the second address is link local",
			`{"version": 5, "address": "10.10.0.2", "address6": "fe80::3"}`,
			"the second address fe80::3 is a link-local address"},
		{"the second address is IPv4 in IPv6",
			`{"version": 5, "address": "10.10.0.2", "address6": "::ffff:10.10.0.3"}`,
			"write it as 10.10.0.3"},
		// A route of a family needs an address of that family.
		{"a route of IPv6 without an address of IPv6",
			`{"version": 4, "address": "10.10.0.2", "routes": ["::/0"]}`,
			`route ::/0 is of IPv6, and this machine has no address of that ` +
				`family on the adapter. Give it one as "address6"`},
		{"a route of IPv4 without an address of IPv4",
			`{"version": 5, "address": "fd00::2", "routes": ["10.0.0.0/8"]}`,
			`route 10.0.0.0/8 is of IPv4, and this machine has no address of ` +
				`that family on the adapter. Give it one as "address4"`},
		{"route is not a network", `{"version": 1, "address": "10.10.0.2", "routes": ["10.0.0.0"]}`, `10.0.0.0`},
		// A default route is full-tunnel mode (M6). Under it the file has
		// to name the network of the adapter (M-Fixing, section 2.2). What
		// it says of the tunnel is left out, and is no reason to refuse it.
		{"a default route without the network of the adapter", `{"version": 1, "address": "10.10.0.1", "role": "hub", "routes": ["0.0.0.0/0"]}`, "no network of the adapter"},
		{"a default route of IPv6 without the network of the adapter", `{"version": 1, "address": "fd00::1", "routes": ["::/0"]}`, "no network of the adapter"},
		{"route is loopback", `{"version": 1, "address": "10.10.0.2", "routes": ["127.0.0.0/8"]}`, "route 127.0.0.0/8 is a loopback network"},
		{"route is loopback v6", `{"version": 1, "address": "fd00::2", "routes": ["::1/128"]}`, "route ::1/128 is a loopback network"},
		{"route is multicast", `{"version": 1, "address": "10.10.0.2", "routes": ["224.0.0.0/24"]}`, "multicast"},
		{"mtu too small", `{"version": 1, "address": "10.10.0.2", "mtu": 575}`, "mtu 575"},
		{"mtu too large", `{"version": 1, "address": "10.10.0.2", "mtu": 65536}`, "mtu 65536"},
		{"mtu is zero", `{"version": 1, "address": "10.10.0.2", "mtu": 0}`, "mtu 0"},
		// A redirection of Windows PowerShell 5.1 saves in UTF-16.
		{"written in UTF-16", "\xff\xfe{\x00\"\x00", "save it as UTF-8"},
		{"written in UTF-16 the other way", "\xfe\xff\x00{", "save it as UTF-8"},
		{"written in UTF-32", "\x00\x00\xfe\xff\x00", "save it as UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tt.doc))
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

// TestTheSecondAddressIsReadAndWrittenByFamily (R6-02): next to an
// "address" of IPv4 the second is "address6", and next to one of IPv6 it
// is "address4". A file of version 4 has one address, and is written
// without the key.
func TestTheSecondAddressIsReadAndWrittenByFamily(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		// The keys of the second address in the file, in their order
		// after "address".
		second []string
	}{
		{"next to an address of IPv4",
			`{"version": 5, "address": "10.10.0.2", "address6": "fd00::2", "routes": ["0.0.0.0/0", "::/0", "10.10.0.0/24", "fd00::/64"]}`,
			[]string{`"address6": "fd00::2"`}},
		{"next to an address of IPv6",
			`{"version": 5, "address": "fd00::2", "address4": "10.10.0.2", "routes": ["0.0.0.0/0", "::/0", "10.10.0.0/24", "fd00::/64"]}`,
			[]string{`"address4": "10.10.0.2"`}},
		{"one address, as in version 4", `{"version": 4, "address": "10.10.0.2"}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := ParseConfig([]byte(tt.doc))
			if err != nil {
				t.Fatal(err)
			}
			if c.Version != ConfigVersion {
				t.Errorf("the config has version %d; want %d", c.Version, ConfigVersion)
			}
			s := testStore(t)
			if err := s.Save(c); err != nil {
				t.Fatal(err)
			}
			text := readFile(t, filepath.Join(s.Dir(), ConfigFile))
			at := strings.Index(text, `"address": `)
			if at < 0 {
				t.Fatalf("the file has no address:\n%s", text)
			}
			for _, key := range []string{`"address4"`, `"address6"`} {
				if !slices.ContainsFunc(tt.second, func(want string) bool {
					return strings.HasPrefix(want, key)
				}) && strings.Contains(text, key) {
					t.Errorf("the file has %s, and the machine has one address:\n%s", key, text)
				}
			}
			for _, want := range tt.second {
				found := strings.Index(text, want)
				if found < at {
					t.Errorf("the file has no %s after the address:\n%s", want, text)
				}
				at = found
			}
			again, err := s.Load()
			if err != nil {
				t.Fatalf("reading the file again gave %v", err)
			}
			if !sameConfig(again, c) {
				t.Errorf("the file does not say what was read: got %+v, want %+v", again, c)
			}
		})
	}
}

func TestValidateAcceptsTheEdgeOfMTU(t *testing.T) {
	for _, mtu := range []int{minMTU, 1280, DefaultMTU, MaxMTU} {
		c := DefaultConfig()
		c.MTU = mtu
		if err := c.Validate(); err != nil {
			t.Errorf("mtu %d: %v", mtu, err)
		}
	}
}

func TestParseConfigAllowsHalfRoutes(t *testing.T) {
	// The two halves are how a default route is replaced without naming
	// it. The first one has the loopback range in it, which is no reason
	// to refuse it: loopback traffic never leaves the machine.
	got, err := ParseConfig([]byte(`{"version": 1, "address": "10.10.0.2", "routes": ["0.0.0.0/1", "128.0.0.0/1"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Routes) != 2 || got.Routes[0].String() != "0.0.0.0/1" || got.Routes[1].String() != "128.0.0.0/1" {
		t.Fatalf("got routes %v", got.Routes)
	}
}

// TestParseConfigBringsAFileOfVersion1ToVersion2 is the step from the
// config.json of M1 and M2 to that of M3 (playbook, section 5.5). The file
// has no "filter": it gets the lists of a new installation, which are
// empty, and the default "deny". Nothing of what it says is lost.
func TestParseConfigBringsAFileOfVersion1ToVersion2(t *testing.T) {
	got, err := ParseConfig([]byte(`{"version": 1, "address": "10.10.0.9", "role": "hub"}`))
	if err != nil {
		t.Fatalf("a file of version 1 was refused: %v", err)
	}
	want := DefaultConfig()
	want.Address = netip.MustParseAddr("10.10.0.9")
	want.LeftOut = []string{`role ("hub")`} // what the file says of a tunnel is left out
	if !sameConfig(got, want) {
		t.Fatalf(" got %+v\nwant %+v", got, want)
	}
	if got.Version != ConfigVersion {
		t.Errorf("the config has version %d in memory, want %d: the next save writes that", got.Version, ConfigVersion)
	}
}

func TestParseConfigReadsTheLists(t *testing.T) {
	// A rule may be written as an address alone or as a network.
	doc := `{"version": 2, "address": "10.10.0.2", "filter": {
	  "default": "allow",
	  "allow": ["fd00::/64", "10.20.0.0/16"],
	  "deny": ["10.20.9.0/24", "10.20.0.1"]
	}}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := Filter{Default: DefaultAllow,
		Allow: []Rule{mustRule("10.20.0.0/16"), mustRule("fd00::/64")},
		Deny:  []Rule{mustRule("10.20.0.1"), mustRule("10.20.9.0/24")}}
	if got.Filter.Default != want.Default || !slices.Equal(got.Filter.Allow, want.Allow) ||
		!slices.Equal(got.Filter.Deny, want.Deny) {
		t.Fatalf("the filter is %+v, want %+v", got.Filter, want)
	}
	// What the filter makes of it.
	rules := got.Filter.Rules()
	if rules.Default != filter.Allow || len(rules.Allow) != 2 || len(rules.Deny) != 2 ||
		rules.Deny[0].String() != "10.20.0.1/32" {
		t.Errorf("the filter takes %+v", rules)
	}
	// What the server writes: the rule as a network, whatever the file
	// said.
	data, err := json.Marshal(got.Filter)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"default":"allow","allow":["10.20.0.0/16","fd00::/64"],` +
		`"deny":["10.20.0.1/32","10.20.9.0/24"]}`; string(data) != want {
		t.Errorf("the filter is written as %s, want %s", data, want)
	}

	// A file that names only the lists gets the default of a new
	// installation.
	got, err = ParseConfig([]byte(`{"version": 2, "filter": {"allow": ["10.20.0.1"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Filter.Default != DefaultDeny || len(got.Filter.Deny) != 0 ||
		len(got.Filter.Allow) != 1 || got.Filter.Allow[0].String() != "10.20.0.1/32" {
		t.Errorf("the filter is %+v", got.Filter)
	}
}

func TestParseConfigRefusesWhatIsWrongWithTheLists(t *testing.T) {
	many := make([]string, 0, filter.MaxRules+1)
	for i := 0; i <= filter.MaxRules; i++ {
		many = append(many, fmt.Sprintf("\"10.0.%d.%d/32\"", i/256, i%256))
	}
	tests := []struct {
		name string
		doc  string
		want string // is in the error
	}{
		{"a default that is not known", `{"version": 2, "filter": {"default": "block"}}`,
			`"filter": "default" is "block", and it is "deny" or "allow"`},
		{"a rule that is no address and no network",
			`{"version": 2, "filter": {"default": "deny", "allow": ["10.0.0.999"]}}`,
			`"10.0.0.999": it is neither an address nor a network`},
		{"a rule with a zone", `{"version": 2, "filter": {"default": "deny", "allow": ["fe80::1%eth0"]}}`,
			"has a zone"},
		{"a rule that is a name", `{"version": 2, "filter": {"default": "deny", "allow": ["example.com"]}}`,
			`"example.com": it is neither an address nor a network`},
		{"a rule with bits after the network", `{"version": 2, "filter": {"default": "deny", "deny": ["10.0.0.9/24"]}}`,
			`"10.0.0.9/24": 10.0.0.9/24 has bits after the network; write it as 10.0.0.0/24`},
		{"a rule in the IPv6 form of an IPv4 network", `{"version": 2, "filter": {"default": "deny", "allow": ["::ffff:10.0.0.0/104"]}}`,
			"write it as 10.0.0.0/8"},
		{"a rule twice, once as an address and once as a network",
			`{"version": 2, "filter": {"default": "deny", "allow": ["10.0.0.1", "10.0.0.1/32"]}}`,
			"the allow list has the rule 10.0.0.1/32 twice"},
		{"too many rules", `{"version": 2, "filter": {"default": "deny", "allow": [` +
			strings.Join(many, ", ") + `]}}`,
			fmt.Sprintf("the allow list has %d rules, and one list holds at most %d",
				filter.MaxRules+1, filter.MaxRules)},
		{"an unknown field in the filter", `{"version": 2, "filter": {"default": "deny", "alow": []}}`,
			"unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tt.doc))
			if err == nil {
				t.Fatalf("the document was accepted:\n%s", tt.doc)
			}
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %q, it must say that the config is invalid and %q", err, tt.want)
			}
		})
	}
}

func TestMarshalWritesEmptyRulesAsLists(t *testing.T) {
	c := DefaultConfig()
	c.Filter.Allow, c.Filter.Deny = nil, nil
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	want := `"filter":{"default":"deny","allow":[],"deny":[]}`
	if !strings.Contains(string(data), want) {
		t.Fatalf("%s has no \"%s\"", data, want)
	}
}

// mustRule is a rule as the server keeps it.
func mustRule(text string) Rule {
	r, err := filter.ParseRule(text)
	if err != nil {
		panic(err)
	}
	return Rule(r)
}

// FuzzParseConfig: whatever the bytes of a file, ParseConfig either reads
// a config or says what is wrong, and never panics (R-Fixing-16). The
// seeds are the files of the versions that the program reads, and a few
// of the shapes an administrator writes by mistake.
func FuzzParseConfig(f *testing.F) {
	for _, seed := range []string{
		`{"version":14}`,
		`{"version":14,"address":"10.10.0.2","routes":["10.10.0.0/24"],"mtu":1420}`,
		`{"version":13,"address":"10.10.0.2","cx":{"ask_ms":500,"instances":[]}}`,
		`{"version":12,"address":"10.10.0.2","cx":{"instances":[{"name":"w","file":"w.cx","control":["decide"]}]}}`,
		`{"version":11,"role":"hub","port":51820,"peers":[],"address":"10.10.0.2"}`,
		`{"version":8,"role":"client","port":51820,"peers":[{"public_key":"ab"}],"address":"10.10.0.2","filter":{"default":"deny","allow":[],"deny":[]}}`,
		`{"version":14,"address":"fd00::2","address4":"10.10.0.2","routes":["fd00::/64","0.0.0.0/0"]}`,
		`{"version":14,"routes":["0.0.0.0/0"]}`,
		`{"version":14,"dns":["10.10.0.1"],"address":"10.10.0.2","routes":["10.10.0.0/24"]}`,
		`{"version":1}`,
		`{"version":99}`,
		`{"version":" fourteen "}`,
		``,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := ParseConfig(data)
		if err != nil {
			return
		}
		// What was read is written whole: the file that the server saves
		// is read again, and says the same.
		out, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("the config that was read cannot be written: %v", err)
		}
		if _, err := ParseConfig(out); err != nil {
			t.Fatalf("the config that was read cannot be read again: %v (from %s)",
				err, out)
		}
	})
}
