package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// "transport": "none" (M-Fixing, part 1; docs/design/M-Fixing.md,
// sections 2.1 and 2.2).

// tunnelConfig is the config of a new installation as it was before
// version 10: with the tunnel between machines, over WireGuard. The tests
// of the tunnel begin with it.
func tunnelConfig() Config {
	c := DefaultConfig()
	c.Transport = TransportWireGuard
	return c
}

// TestANewInstallationHasNoTransport: the config of a new installation
// names none, its file is written with it, and it is valid as it is: the
// adapter has its own network alone.
func TestANewInstallationHasNoTransport(t *testing.T) {
	c := DefaultConfig()
	if !c.NoTransport() || c.Transport != TransportNone || c.Version != ConfigVersion ||
		ConfigVersion < 10 {
		t.Fatalf("the config of a new installation has the transport %q and version %d; want %q and %d, which is 10 or later",
			c.Transport, c.Version, TransportNone, ConfigVersion)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the config of a new installation is refused: %v", err)
	}
	text, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), `"transport":"none"`) || strings.Contains(string(text), `"transport":"wireguard"`) {
		t.Errorf("the file of a new installation does not name its transport:\n%s", text)
	}
	// Read again, it is the same.
	back, err := ParseConfig(text)
	if err != nil || !back.NoTransport() {
		t.Errorf("the file of a new installation is read back with the transport %q, %v; want none", back.Transport, err)
	}
	// A file of version 10 that names none of the three, by hand, has
	// none too: the value of a new installation.
	file := `{"version": 10, "address": "10.10.0.2", "routes": ["10.10.0.0/24"]}`
	if c, err := ParseConfig([]byte(file)); err != nil || !c.NoTransport() {
		t.Errorf("a file of version 10 without a transport is read with %q, %v; want none", c.Transport, err)
	}
}

// TestAFileOfAnOlderVersionThatNamesNoTransportHasWireGuard: that is the
// step to version 10. A field that is missing gets the value of a new
// installation, and that is none: so it is said for every version before.
// The files of the two machines of the test pair are of that kind.
func TestAFileOfAnOlderVersionThatNamesNoTransportHasWireGuard(t *testing.T) {
	for version := firstConfigVersion; version < firstNoneVersion; version++ {
		file := `{"version": ` + strconv.Itoa(version) + `, "address": "10.10.0.2", "routes": ["10.10.0.0/24"]}`
		c, err := ParseConfig([]byte(file))
		if err != nil {
			t.Errorf("a file of version %d without a transport is refused: %v", version, err)
			continue
		}
		if c.Transport != TransportWireGuard || c.NoTransport() || c.Version != ConfigVersion {
			t.Errorf("a file of version %d without a transport is read with %q and as version %d; want %q and %d",
				version, c.Transport, c.Version, TransportWireGuard, ConfigVersion)
		}
		if nets := c.AdapterNetworks(); len(nets) != 1 || nets[0].String() != "10.10.0.0/24" {
			t.Errorf("a file of version %d has the adapter networks %v; want the one route that is not to everything", version, nets)
		}
	}
	// Named, it is what the file says, whatever the version.
	for text, want := range map[string]Transport{
		`"transport": "ssh",`:       TransportSSH,
		`"transport": "wireguard",`: TransportWireGuard,
		`"transport": "none",`:      TransportNone,
	} {
		for version := 9; version <= 10; version++ {
			c, err := ParseConfig([]byte(`{"version": ` + strconv.Itoa(version) + `, ` + text +
				` "address": "10.10.0.2", "routes": ["10.10.0.0/24"]}`))
			if err != nil || c.Transport != want {
				t.Errorf("a file of version %d with %s is read with %q, %v; want %q", version, text, c.Transport, err, want)
			}
		}
	}
}

// capture is a machine that captures, as config.json has it: the route to
// everything next to the network of the adapter.
func capture() Config {
	c := DefaultConfig()
	c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.10.0.0/24")}
	c.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	return c
}

// TestCaptureNeedsTheNetworkOfTheAdapter: under capture the stack would
// send on into the network of the adapter, out by the card, if the file
// did not name it. So the file has to, and one that has only the route to
// everything is refused, with a line that says what to write.
func TestCaptureNeedsTheNetworkOfTheAdapter(t *testing.T) {
	c := capture()
	if err := c.Validate(); err != nil {
		t.Fatalf("a capture next to the network of the adapter is refused: %v", err)
	}
	if nets := c.AdapterNetworks(); len(nets) != 1 || nets[0].String() != "10.10.0.0/24" {
		t.Errorf("the adapter networks are %v; want 10.10.0.0/24 alone: the route to everything is not one", nets)
	}
	c.Routes = c.Routes[:1]
	err := c.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "no network of the adapter") ||
		!strings.Contains(err.Error(), `"0.0.0.0/0", "10.10.0.0/24"`) {
		t.Errorf("a file with the route to everything alone gave %v; want ErrInvalid, and what to write", err)
	}
	// A network of the adapter that has the address of the machine is
	// not enough for its second address: each has to be in one.
	c = capture()
	c.SecondAddress = netip.MustParseAddr("fd00::2")
	c.Routes = append(c.Routes, netip.MustParsePrefix("::/0"))
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "fd00::2") {
		t.Errorf("a capture of two families with no network for the second address gave %v; want ErrInvalid about fd00::2", err)
	}
	c.Routes = append(c.Routes, netip.MustParsePrefix("fd00::/64"))
	if err := c.Validate(); err != nil {
		t.Errorf("a capture of two families with a network for each address is refused: %v", err)
	}
	// Without capture the file names what it likes: nothing comes to the
	// adapter that a route of the file does not name.
	plain := DefaultConfig()
	plain.Routes = nil
	if err := plain.Validate(); err != nil {
		t.Errorf("a machine with no transport and no route is refused: %v", err)
	}
	// With a transport between machines the route to everything alone is
	// right, as in M6: the tunnel carries it.
	tunnel := tunnelConfig()
	tunnel.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if err := tunnel.Validate(); err != nil {
		t.Errorf("a tunnel with the route to everything alone is refused: %v", err)
	}
}

// TestADNSServerInTheNetworkOfTheAdapterIsRefusedWithoutTransport: the
// stack sends nothing on there, and nothing answers before part 4, so the
// name would never be looked up. With a tunnel the hub may be the DNS
// server, as before.
func TestADNSServerInTheNetworkOfTheAdapterIsRefusedWithoutTransport(t *testing.T) {
	c := DefaultConfig()
	c.DNS = []netip.Addr{netip.MustParseAddr("10.10.0.1")}
	err := c.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "dns 10.10.0.1 is in the network of the adapter") {
		t.Errorf("a DNS server in the network of the adapter without a transport gave %v; want ErrInvalid", err)
	}
	tunnel := tunnelConfig()
	tunnel.DNS = c.DNS
	if err := tunnel.Validate(); err != nil {
		t.Errorf("a DNS server in the network of the tunnel, with a tunnel, is refused: %v", err)
	}
	// The defaults of a capture are outside it.
	if c := capture(); len(c.Servers()) != 1 || c.Servers()[0].String() != "1.1.1.1" {
		t.Errorf("a capture without a DNS server in the file has %v; want the default that its routes reach", c.Servers())
	}
}

// TestTheRoleIsNotAskedWithoutTransport: a hub may not have the route to
// everything because its own traffic would go into the tunnel. With no
// transport there is no tunnel, and the role is not used: whatever it
// says, the route is allowed.
func TestTheRoleIsNotAskedWithoutTransport(t *testing.T) {
	c := capture()
	c.Role = RoleHub
	c.Peers = []Peer{{PublicKey: strings.Repeat("ab", 32), Address: netip.MustParseAddr("10.10.0.3")}}
	if err := c.Validate(); err != nil {
		t.Errorf("a capture on a file that says hub, without a transport, is refused: %v", err)
	}
}
