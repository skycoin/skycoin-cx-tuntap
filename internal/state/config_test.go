package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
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
	  "routes": ["10.20.0.0/16", "fd00::/64"],
	  "mtu": 1300,
	  "up": false
	}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Version: 1,
		Address: netip.MustParseAddr("fd00::5"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("10.20.0.0/16"),
			netip.MustParsePrefix("fd00::/64"),
		},
		MTU: 1300,
		// What the document does not name: the values of a new installation.
		Role: RoleClient,
		Port: DefaultPort,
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
	tests := []struct {
		name string
		doc  string
		want string // is in the error
	}{
		{"not JSON", `{`, "invalid config"},
		{"two values", `{"version": 1} {"version": 1}`, "after top-level value"},
		{"no version", `{"address": "10.10.0.2"}`, `"version" is missing`},
		{"other version", `{"version": 2, "address": "10.10.0.2"}`, "it has version 2"},
		{
			// A field of a newer version is not reported: the
			// version is refused first.
			"other version with a field we do not know",
			`{"version": 7, "address": "10.10.0.2", "something": "new"}`,
			"it has version 7",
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
		{"route is not a network", `{"version": 1, "address": "10.10.0.2", "routes": ["10.0.0.0"]}`, `10.0.0.0`},
		{"route is a default route", `{"version": 1, "address": "10.10.0.2", "routes": ["10.0.0.0/8", "0.0.0.0/0"]}`, "route 0.0.0.0/0 is a default route"},
		{"route is a default route v6", `{"version": 1, "address": "fd00::2", "routes": ["::/0"]}`, "route ::/0 is a default route"},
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
