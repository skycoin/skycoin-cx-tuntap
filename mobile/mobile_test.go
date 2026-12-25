package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

func prefixes(texts ...string) (ps []netip.Prefix) {
	for _, t := range texts {
		ps = append(ps, netip.MustParsePrefix(t))
	}
	return ps
}

func addrs(texts ...string) (as []netip.Addr) {
	for _, t := range texts {
		as = append(as, netip.MustParseAddr(t))
	}
	return as
}

// The first config must be one that the engine takes: it captures
// everything, and asks the names where the program answers for them.
func TestFirstConfig(t *testing.T) {
	c := firstConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.RoutesAll(netip.IPv4Unspecified()) || !c.RoutesAll(netip.IPv6Unspecified()) {
		t.Errorf("the routes %v do not capture both families", c.Routes)
	}
	if !slices.Equal(c.Servers(), NamesAddresses) {
		t.Errorf("the servers of names are %v", c.Servers())
	}
	if c.Filter.Default != state.DefaultDeny {
		t.Errorf("the default is %q", c.Filter.Default)
	}
	var decides []string
	for _, i := range c.CX.Instances {
		if i.Autostart && slices.Contains(i.Control, cxmgr.ControlDecide) {
			decides = append(decides, i.File)
		}
	}
	if !slices.Equal(decides, []string{"examples/decide.cx"}) {
		t.Errorf("%v decide from the start, want decide.cx alone", decides)
	}
	s := settingsOf(c)
	if want := prefixes("10.10.0.2/32", "fd74:756e:7461:70::2/128"); !slices.Equal(s.Addresses, want) {
		t.Errorf("the addresses are %v, want %v", s.Addresses, want)
	}
	if !s.sameRoutes(netcfg.Config{Routes: c.Routes}) {
		t.Error("the routes of the config are not those of the adapter")
	}
	if s.sameRoutes(netcfg.Config{Routes: prefixes(state.DefaultRoute)}) {
		t.Error("an adapter without the capture is taken for the one that was made")
	}
}

// storeFake is a state folder with a config.json that is read as the real
// one is. The real one is opened by root or an administrator alone.
type storeFake struct{ dir string }

func (s storeFake) Dir() string  { return s.dir }
func (s storeFake) file() string { return filepath.Join(s.dir, state.ConfigFile) }

func (s storeFake) Load() (state.Config, error) {
	data, err := os.ReadFile(s.file())
	if err != nil {
		return state.Config{}, err
	}
	return state.ParseConfig(data)
}

func (s storeFake) Save(c state.Config) error {
	data, err := json.Marshal(c)
	return errors.Join(err, os.WriteFile(s.file(), data, 0o600))
}

func (s storeFake) SetUp(up bool) error {
	return s.set(func(c *state.Config) { c.Up = up })
}

func (s storeFake) SetKillSwitch(on bool) error {
	return s.set(func(c *state.Config) { c.KillSwitch = on })
}

func (s storeFake) set(change func(*state.Config)) error {
	c, err := s.Load()
	if err != nil {
		return err
	}
	change(&c)
	return s.Save(c)
}

func TestPrepare(t *testing.T) {
	s := storeFake{t.TempDir()}
	first := settingsOf(firstConfig())
	same := func(c state.Config) bool {
		got := settingsOf(c)
		return slices.Equal(got.Addresses, first.Addresses) && got.MTU == first.MTU &&
			slices.Equal(got.Names, first.Names) && first.sameRoutes(netcfg.Config{Routes: got.Routes})
	}
	if c, err := prepare(s); err != nil || !same(c) || c.Up || c.KillSwitch {
		t.Errorf("a new installation: %+v, %v", c, err)
	}

	// What was on when the program died is off, and the rest stays.
	c := firstConfig()
	c.Up, c.KillSwitch, c.MTU = true, true, 1300
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	if c, err := prepare(s); err != nil || c.Up || c.KillSwitch || c.MTU != 1300 {
		t.Errorf("after the program died: %+v, %v", c, err)
	}

	// The program goes on with a file that cannot be read, for the page to
	// say so, and leaves the file as it is.
	for _, broken := range []string{"", "{", `{"version":1,"no such":1}`} {
		if err := os.WriteFile(s.file(), []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		if c, err := prepare(s); err != nil || !same(c) {
			t.Errorf("with %q: %+v, %v", broken, c, err)
		}
		if got, err := os.ReadFile(s.file()); err != nil || string(got) != broken {
			t.Errorf("the file %q is now %q, %v", broken, got, err)
		}
	}
}

// The programs are there as they came, whatever was in the folder, and every
// instance of the first config finds its own.
func TestWritePrograms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cx-files")
	for range 2 {
		if err := writePrograms(dir); err != nil {
			t.Fatal(err)
		}
		for _, i := range firstInstances() {
			if _, err := os.Stat(filepath.Join(dir, i.File)); err != nil {
				t.Errorf("the instance %s: %v", i.Name, err)
			}
		}
		names, err := os.ReadDir(filepath.Join(dir, programsFolder))
		if err != nil || len(names) != len(cxExamples) {
			t.Errorf("the folder has %v, %v; want %v", names, err, cxExamples)
		}
		// What another put there, or in the place of a program, goes with
		// the next start.
		decide := filepath.Join(dir, programsFolder, "decide.cx")
		if got, err := os.ReadFile(decide); err != nil || !strings.Contains(string(got), "func accept(") {
			t.Errorf("decide.cx is %q, %v", got, err)
		}
		if err := errors.Join(os.Remove(decide), os.WriteFile(decide, []byte("other"), 0o600),
			os.WriteFile(filepath.Join(dir, programsFolder, "other.cx"), nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNetworkFillsTheStack(t *testing.T) {
	var (
		s Networks
		o forward.Options
	)
	s.Fill(&o)
	if own, err := o.Own(); err != nil || len(own) != 0 {
		t.Errorf("with no network: own %v, %v", own, err)
	}
	if o.Way6() == nil {
		t.Error("with no network there is a way to IPv6")
	}

	s.Set(Network{Addresses: prefixes("192.168.1.7/24", "22.12.182.15/32", "2001:db8::7/64"), Way6: true})
	own, _ := o.Own()
	if want := addrs("192.168.1.7", "22.12.182.15", "2001:db8::7"); !slices.Equal(own, want) {
		t.Errorf("own %v, want %v", own, want)
	}
	nets, _ := o.Networks()
	if want := prefixes("192.168.1.0/24", "22.12.182.15/32", "2001:db8::/64"); !slices.Equal(nets, want) {
		t.Errorf("networks %v, want %v", nets, want)
	}
	casts, _ := o.Broadcasts()
	if want := addrs("192.168.1.255"); !slices.Equal(casts, want) {
		t.Errorf("broadcasts %v, want %v", casts, want)
	}
	if err := o.Way6(); err != nil {
		t.Error(err)
	}
}

func TestServer(t *testing.T) {
	first, second := NamesAddresses[0], NamesAddresses[1]
	for _, test := range []struct {
		name    string
		servers []netip.Addr
		asked   netip.Addr
		want    string // "" for errNoNames
	}{
		{"the first", addrs("10.0.0.1", "10.0.0.2"), first, "10.0.0.1"},
		{"the second", addrs("10.0.0.1", "10.0.0.2"), second, "10.0.0.2"},
		{"one server stands for both", addrs("10.0.0.1"), second, "10.0.0.1"},
		{"one of a link is passed over", addrs("fe80::1", "2001:db8::53"), first, "2001:db8::53"},
		{"none", nil, first, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var s Networks
			s.Set(Network{Names: test.servers})
			got, names, err := s.server(test.asked)
			if !names {
				t.Error("the address is not taken for one of names")
			}
			if test.want == "" {
				if !errors.Is(err, errNoNames) {
					t.Errorf("got %v, %v", got, err)
				}
			} else if err != nil || got.String() != test.want {
				t.Errorf("got %v, %v; want %s", got, err, test.want)
			}
		})
	}
	var s Networks
	other := netip.MustParseAddr("8.8.8.8")
	if got, names, err := s.server(other); got != other || names || err != nil {
		t.Errorf("another address: %v %v %v", got, names, err)
	}
}

// A question of names goes to the server of the network of now, and its
// answer comes from the address that was asked. After a change of the
// network the next question goes to the new server.
func TestNamesFollowTheNetwork(t *testing.T) {
	// Two servers of names cannot have one port on one address, so the
	// second network has its server on IPv6.
	server4 := answering(t, "udp4", "127.0.0.1:0", "four")
	port := server4.Port()
	answering(t, "udp6", netip.AddrPortFrom(netip.IPv6Loopback(), port).String(), "six")

	var (
		s Networks
		o forward.Options
	)
	s.Sockets(&o)
	asked := NamesAddresses[0]
	if _, err := o.ListenPacket("udp4", nil, asked); !errors.Is(err, errNoNames) {
		t.Errorf("with no network: %v", err)
	}
	for _, network := range []struct{ server, want string }{{"127.0.0.1", "four"}, {"::1", "six"}} {
		s.Set(Network{Names: addrs(network.server)})
		c, err := o.ListenPacket("udp4", &net.UDPAddr{IP: net.IPv4zero}, asked)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(asked, port))
		if _, err := c.WriteTo([]byte("who"), to); err != nil {
			t.Fatal(err)
		}
		if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 64)
		n, from, err := c.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		if string(b[:n]) != network.want || from.String() != to.String() {
			t.Errorf("got %q from %v, want %q from %v", b[:n], from, network.want, to)
		}
		if _, err := c.WriteTo([]byte("who"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}); err == nil {
			t.Error("the flow of names sent to another address")
		}
	}
}

// answering is a server that answers every datagram with answer.
func answering(t *testing.T, network, address, answer string) netip.AddrPort {
	t.Helper()
	c, err := net.ListenPacket(network, address)
	if err != nil {
		t.Skipf("no server on %s %s: %v", network, address, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 64)
		for {
			_, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = c.WriteTo([]byte(answer), from)
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Names are asked over TCP too, when an answer is long.
func TestNamesOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var (
		s Networks
		o forward.Options
	)
	s.Sockets(&o)
	s.Set(Network{Names: addrs("127.0.0.1")})
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	c, err := o.Dial(context.Background(), "tcp4", netip.AddrPortFrom(NamesAddresses[1], port))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestLockSaysWhatAndroidHas(t *testing.T) {
	var l Lock
	check := func(when string, on, stays bool) {
		t.Helper()
		if s, err := l.State(); err != nil || s != (lock.State{On: on, Stays: stays, AsMade: true}) {
			t.Errorf("%s: %+v, %v", when, s, err)
		}
	}
	check("off", false, false)
	l.held.Store(true)
	check("with the adapter", true, false)
	if on, err := l.Enable(lock.Options{}); !on || err != nil {
		t.Errorf("Enable: %v, %v", on, err)
	}
	// The kill switch is a setting of Android: it is not said to be on
	// when it is not.
	if _, err := l.Enable(lock.Options{Stay: true}); !errors.Is(err, errSetting) {
		t.Errorf("Enable with the kill switch: %v", err)
	}
	l.blocks.Store(true)
	if on, err := l.Enable(lock.Options{Stay: true}); !on || err != nil {
		t.Errorf("Enable with the setting on: %v, %v", on, err)
	}
	l.held.Store(false)
	check("with the setting alone", true, true)
	if on, err := l.Disable(); !on || err != nil {
		t.Errorf("Disable with the setting on: %v, %v", on, err)
	}
}
