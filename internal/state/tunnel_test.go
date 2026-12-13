package state

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Full-tunnel mode (M6, part 2): the default routes, the DNS servers of
// the adapter and the kill switch.

func fullTunnel() Config {
	c := tunnelConfig()
	c.Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	// A route of a family needs an address of that family (R6-02): a
	// full tunnel of IPv4 and of IPv6 has two addresses.
	c.SecondAddress = netip.MustParseAddr("fd00::2")
	return c
}

// TestDefaultRoutesAreFullTunnelMode: a client may have them, and then
// all its traffic goes through the tunnel.
func TestDefaultRoutesAreFullTunnelMode(t *testing.T) {
	c := fullTunnel()
	if err := c.Validate(); err != nil {
		t.Fatalf("a client with the default routes is refused: %v", err)
	}
	if !c.FullTunnel() || !c.RoutesAll(netip.IPv4Unspecified()) ||
		!c.RoutesAll(netip.IPv6Unspecified()) {
		t.Errorf("the config does not say that it is a full tunnel")
	}
	plain := DefaultConfig()
	if plain.FullTunnel() || plain.RoutesAll(netip.IPv4Unspecified()) {
		t.Errorf("the config of a new installation says that it is a full tunnel")
	}
	// With the halves: the form in which a default route is written by
	// hand, 0.0.0.0/1 and 128.0.0.0/1, is not full-tunnel mode as the
	// program tells it: only a route with no bit is.
	c.Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	if c.FullTunnel() {
		t.Errorf("two halves are taken as a route to everything")
	}
}

// TestAHubSendsNothingIntoTheTunnel: a default route is refused for a hub.
func TestAHubSendsNothingIntoTheTunnel(t *testing.T) {
	c := fullTunnel()
	c.Role = RoleHub
	err := c.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "route 0.0.0.0/0 is a default route") {
		t.Errorf("a hub with a default route gave %v; want ErrInvalid and the route", err)
	}
}

// TestTheServersOfAFullTunnel: with none in the file, the defaults, and
// only those that the routes reach.
func TestTheServersOfAFullTunnel(t *testing.T) {
	c := fullTunnel()
	got := c.Servers()
	if !slices.Equal(got, DefaultDNS) {
		t.Errorf("the servers are %v; want the defaults %v", got, DefaultDNS)
	}
	c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if got := c.Servers(); len(got) != 2 || !got[0].Is4() || !got[1].Is4() {
		t.Errorf("with the default route of IPv4 alone the servers are %v; want the two of IPv4", got)
	}
	// Outside full-tunnel mode, with none in the file: none.
	if got := DefaultConfig().Servers(); len(got) != 0 {
		t.Errorf("a tunnel that is not full has the servers %v; want none", got)
	}
	// What the file names is used as it is.
	c = fullTunnel()
	c.DNS = []netip.Addr{netip.MustParseAddr("10.20.0.53"), netip.MustParseAddr("10.20.0.54")}
	if c.Servers()[0] != c.DNS[0] || len(c.Servers()) != 2 {
		t.Errorf("the servers of the file are not used: %v", c.Servers())
	}
}

func TestADNSServerIsReachedThroughTheTunnel(t *testing.T) {
	c := tunnelConfig() // the route is 10.10.0.0/24
	c.DNS = []netip.Addr{netip.MustParseAddr("10.10.0.53")}
	if err := c.Validate(); err != nil {
		t.Fatalf("a DNS server in the tunnel is refused: %v", err)
	}
	if got := c.Servers(); len(got) != 1 || got[0] != c.DNS[0] {
		t.Errorf("the servers are %v; want %v", got, c.DNS)
	}
	c.DNS = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	err := c.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(),
		"dns 192.0.2.53 is not reached through the tunnel") {
		t.Errorf("a DNS server outside the tunnel gave %v; want ErrInvalid and the server", err)
	}
	for _, bad := range []string{"0.0.0.0", "127.0.0.1", "224.0.0.1", "169.254.1.1", "::1", "fe80::1"} {
		c.DNS = []netip.Addr{netip.MustParseAddr(bad)}
		if err := c.Validate(); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "no DNS server is reached at") {
			t.Errorf("dns %s gave %v; want ErrInvalid and that it is no address for a DNS server", bad, err)
		}
	}
	c.DNS = []netip.Addr{{}}
	if err := c.Validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "dns 1 is not an address") {
		t.Errorf("a DNS server that is no address gave %v", err)
	}
}

// TestAFileOfVersion3IsReadAsVersion4: it has no DNS servers and the kill
// switch is off; the next save writes it with "kill_switch" only when it
// is on.
func TestAFileOfVersion3IsReadAsVersion4(t *testing.T) {
	c, err := ParseConfig([]byte(`{"version": 3, "address": "10.10.0.2", "routes": ["0.0.0.0/0"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != ConfigVersion || len(c.DNS) != 0 || c.KillSwitch {
		t.Errorf("the config is %+v; want version %d, no DNS server, the kill switch off", c, ConfigVersion)
	}
	s := testStore(t)
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, s.Dir()+"/"+ConfigFile)
	for _, word := range []string{`"dns"`, `"kill_switch"`} {
		if strings.Contains(text, word) {
			t.Errorf("the file has %s, and neither is set:\n%s", word, text)
		}
	}
}

func TestTheKillSwitchIsSaved(t *testing.T) {
	s := testStore(t)
	if err := s.Save(fullTunnel()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetKillSwitch(true); err != nil {
		t.Fatal(err)
	}
	c, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.KillSwitch || !c.FullTunnel() {
		t.Errorf("the kill switch is %v and the routes are %v; want on, and kept", c.KillSwitch, c.Routes)
	}
	if err := s.SetKillSwitch(true); err != nil {
		t.Errorf("setting it again gave %v", err)
	}
	if err := s.SetKillSwitch(false); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.Load(); c.KillSwitch {
		t.Errorf("the kill switch is still on")
	}
}

// TestTheDNSServersAreWrittenOnceAndInOrder: the file and "status" show
// the same form.
func TestTheDNSServersAreWrittenOnceAndInOrder(t *testing.T) {
	s := testStore(t)
	c := fullTunnel()
	c.DNS = []netip.Addr{
		netip.MustParseAddr("10.20.0.54"), netip.MustParseAddr("10.20.0.53"),
		netip.MustParseAddr("10.20.0.53")}
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.20.0.53", "10.20.0.54"}
	if len(got.DNS) != len(want) || got.DNS[0].String() != want[0] || got.DNS[1].String() != want[1] {
		t.Errorf("the DNS servers are %v; want %v", got.DNS, want)
	}
}

// TestTheTransportOfTheTunnel: "transport" came with version 9. A file of
// an older version has WireGuard, which is all that such a version had,
// and the file is written with the transport named. Only the ones that
// there are can be named.
func TestTheTransportOfTheTunnel(t *testing.T) {
	old, err := ParseConfig([]byte(`{"version": 8, "address": "10.10.0.2", "routes": ["10.10.0.0/24"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if old.Transport != TransportWireGuard || old.OverSSH() || old.Version != ConfigVersion || ConfigVersion < 9 {
		t.Errorf("a file of version 8 is read with the transport %q and as version %d; want %q, and version %d, which is 9 or later",
			old.Transport, old.Version, TransportWireGuard, ConfigVersion)
	}
	// Since version 10 (M-Fixing, part 1) a new installation has no
	// transport: TestANewInstallationHasNoTransport.
	if DefaultConfig().Transport != TransportNone {
		t.Errorf("a new installation has the transport %q; want %q", DefaultConfig().Transport, TransportNone)
	}
	for text, want := range map[string]Transport{
		`"transport": "ssh",`:       TransportSSH,
		`"transport": "wireguard",`: TransportWireGuard,
		``:                          TransportWireGuard,
	} {
		c, err := ParseConfig([]byte(`{"version": 9, ` + text + ` "address": "10.10.0.2", "routes": ["10.10.0.0/24"]}`))
		if err != nil {
			t.Errorf("a file with %s is refused: %v", text, err)
			continue
		}
		if c.Transport != want || c.OverSSH() != (want == TransportSSH) {
			t.Errorf("a file with %s has the transport %q; want %q", text, c.Transport, want)
		}
	}
	for _, bad := range []string{`"SSH"`, `"tcp"`, `"openvpn"`, `""`, `7`} {
		_, err := ParseConfig([]byte(`{"version": 9, "transport": ` + bad + `, "address": "10.10.0.2", "routes": ["10.10.0.0/24"]}`))
		if bad == `""` {
			// Named as nothing, it is the one of a file that names none.
			if err != nil {
				t.Errorf(`"transport": "" is refused: %v`, err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf(`"transport": %s gave %v; want that it is not known`, bad, err)
		}
	}
	// A config that is made in the program, and names none, is saved with
	// the name of the one it has.
	s := testStore(t)
	c := DefaultConfig()
	c.Transport = ""
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	if text := readFile(t, filepath.Join(s.Dir(), ConfigFile)); !strings.Contains(text, `"transport": "wireguard"`) {
		t.Errorf("the file does not name its transport:\n%s", text)
	}
	c.Transport = TransportSSH
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || !got.OverSSH() {
		t.Errorf("a config with the transport on SSH is read back as %q, %v", got.Transport, err)
	}
}
