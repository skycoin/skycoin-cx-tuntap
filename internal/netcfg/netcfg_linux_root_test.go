//go:build linux && !android

package netcfg

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// What only root can do, for real, in a network of the test's own
// (roottest.InOwnNetwork): the adapter gets its addresses and its routes,
// tuntap's own sockets keep their way out, and nothing stays.

const ipTool = "/usr/sbin/ip"

func ip(args string) roottest.Says { return roottest.Tool(ipTool, strings.Fields(args)...) }

// adapterForTest is an adapter that nobody reads.
func adapterForTest(t *testing.T) tun.Device {
	t.Helper()
	dev, err := tun.CreateTUN("tuntap", 1420)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dev.Close() }) // a test may have closed it
	return dev
}

func prefixes(list ...string) []netip.Prefix {
	var all []netip.Prefix
	for _, s := range list {
		all = append(all, netip.MustParsePrefix(s))
	}
	return all
}

// wayTo is the interface that the machine sends to address by, for a socket
// with the mark or without one.
func wayTo(t *testing.T, address string, marked bool) string {
	t.Helper()
	args := "route get " + address
	if marked {
		args += " mark 0x7475"
	}
	said := ip(args)
	if said.Err != nil {
		return "none"
	}
	_, rest, _ := strings.Cut(said.Out, " dev ")
	name, _, _ := strings.Cut(rest, " ")
	return name
}

func TestTheAdapterGetsWhatTheConfigSaysAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	roottest.NewInternet(t)
	dev := adapterForTest(t)
	ctx := context.Background()
	four := Config{Address: netip.MustParsePrefix("10.10.0.2/32"), Routes: prefixes("10.10.0.0/24"), MTU: 1400}
	if err := (Configurer{}).Apply(ctx, dev, four); err != nil {
		t.Fatalf("apply: %v", err)
	}
	ip("addr show dev tuntap").Has(t, "the adapter", "UP", "mtu 1400", "inet 10.10.0.2/32")
	ip("addr show dev tuntap").HasNot(t, "the adapter without an address of IPv6", "inet6")
	for address, want := range map[string]string{"10.10.0.9": "tuntap", "203.0.113.5": roottest.Card,
		"192.0.2.1": roottest.Card} {
		if way := wayTo(t, address, false); way != want {
			t.Errorf("without capture the way to %s is %s; want %s", address, way, want)
		}
	}
	if way := wayTo(t, "2001:db8:1::5", false); way != roottest.Card {
		t.Errorf("without capture the way of IPv6 is %s; want the card", way)
	}

	// Capture, of both families: everything goes into the adapter, also what
	// is for the network of the card, and marked sockets go by the card.
	both := Config{Address: netip.MustParsePrefix("10.10.0.2/32"), SecondAddress: netip.MustParsePrefix("fd00:10::2/128"),
		Routes: prefixes("0.0.0.0/0", "10.10.0.0/24", "::/0", "fd00:10::/64"), MTU: 1420}
	if err := (Configurer{}).Apply(ctx, dev, both); err != nil {
		t.Fatalf("apply with the routes to everything: %v", err)
	}
	ip("addr show dev tuntap").Has(t, "the adapter", "mtu 1420", "inet 10.10.0.2/32", "inet6 fd00:10::2/128")
	for _, address := range []string{"203.0.113.5", "192.0.2.1", "10.10.0.9", "2001:db8:1::5", "2001:db8::1"} {
		if way := wayTo(t, address, false); way != "tuntap" {
			t.Errorf("under capture the way to %s is %s; want the adapter", address, way)
		}
		if address == "10.10.0.9" {
			continue
		}
		if way := wayTo(t, address, true); way != roottest.Card {
			t.Errorf("under capture the way of tuntap itself to %s is %s; want the card", address, way)
		}
	}

	// Back, and off: the table and the rules are gone.
	if err := (Configurer{}).Apply(ctx, dev, four); err != nil {
		t.Fatalf("apply without the routes to everything: %v", err)
	}
	if way := wayTo(t, "203.0.113.5", false); way != roottest.Card {
		t.Errorf("after the capture the way to the internet is %s; want the card", way)
	}
	ip("-6 rule show").HasNot(t, "the rules of IPv6 after the capture", "5000:")
	if err := (Configurer{}).Reset(dev, four); err != nil {
		t.Fatalf("reset: %v", err)
	}
	ip("rule show").HasNot(t, "the rules after the reset", "5000:")
	if still := ip("route show table 29813"); strings.TrimSpace(still.Out) != "" && still.Err == nil {
		t.Errorf("after the reset the table of tuntap has %q", still.Out)
	}
}

// TestASocketOfTuntapKeepsItsWayAsRoot: under capture, a socket of Bound
// reaches the internet by the card, also after the machine moved to another
// network. It says when there is no way.
func TestASocketOfTuntapKeepsItsWayAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	in := roottest.NewInternet(t)
	dev := adapterForTest(t)
	ctx := context.Background()
	cfg := Config{Address: netip.MustParsePrefix("10.10.0.2/32"), SecondAddress: netip.MustParsePrefix("fd00:10::2/128"),
		Routes: prefixes("0.0.0.0/0", "::/0"), MTU: 1420}
	if err := (Configurer{}).Apply(ctx, dev, cfg); err != nil {
		t.Fatal(err)
	}
	bound := NewBound(TunnelID(dev))
	defer bound.Close()
	from := func(to netip.Addr) (netip.Addr, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		c, err := bound.Dial(ctx, "tcp", netip.AddrPortFrom(to, roottest.TCPPort))
		if err != nil {
			return netip.Addr{}, err
		}
		defer c.Close()
		return netip.MustParseAddrPort(c.LocalAddr().String()).Addr(), nil
	}
	for to, want := range map[netip.Addr]netip.Addr{roottest.Far: roottest.CardAddress,
		roottest.Gateway: roottest.CardAddress, roottest.Far6: roottest.CardAddress6} {
		if got, err := from(to); err != nil || got != want {
			t.Errorf("a socket of tuntap to %s goes out from %v, %v; want %s", to, got, err, want)
		}
	}
	if err := bound.Way6(); err != nil {
		t.Errorf("the way of IPv6 is there, and Way6 says %v", err)
	}
	// The raw socket of the pings.
	echo, err := bound.ListenEcho("ip4:icmp", "0.0.0.0")
	if err != nil {
		t.Errorf("the socket of the pings: %v", err)
	} else {
		_ = echo.Close()
	}
	in.Move(t)
	if got, err := from(roottest.Far); err != nil || got != roottest.CardAddress2 {
		t.Errorf("after the machine moved, a socket of tuntap goes out from %v, %v; want %s", got, err,
			roottest.CardAddress2)
	}
	ip("route del default").Ran(t, "taking the way out away")
	ip("-6 route del default").Ran(t, "taking the way out of IPv6 away")
	if _, err := from(roottest.Far); !errors.Is(err, errNoWay) {
		t.Errorf("with no way out a socket of tuntap got %v; want errNoWay", err)
	}
	if err := bound.Way6(); !errors.Is(err, errNoWay) {
		t.Errorf("with no way of IPv6, Way6 says %v; want errNoWay", err)
	}
}

// TestTheRuleIsMadeAgainAsRoot: another program that takes the rule away, or
// the route, does not end the capture.
func TestTheRuleIsMadeAgainAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	roottest.NewInternet(t)
	dev := adapterForTest(t)
	cfg := Config{Address: netip.MustParsePrefix("10.10.0.2/32"), Routes: prefixes("0.0.0.0/0"), MTU: 1420}
	if err := (Configurer{}).Apply(context.Background(), dev, cfg); err != nil {
		t.Fatal(err)
	}
	var wrong []error
	k := NewLocalRoutes(TunnelID(dev))
	if err := k.Start(true, false, nil, func(err error) { wrong = append(wrong, err) }); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"rule del priority 5000", "route del default dev tuntap table 29813"} {
		ip(args).Ran(t, args)
		if way := wayTo(t, "203.0.113.5", false); way != roottest.Card {
			t.Logf("after %q the way was %s: it was made again before it was looked at", args, way)
		}
		for deadline := time.Now().Add(5 * time.Second); wayTo(t, "203.0.113.5", false) != "tuntap"; {
			if time.Now().After(deadline) {
				t.Fatalf("after %q the capture did not come back", args)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if _, err := k.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	if len(wrong) > 0 {
		t.Errorf("the keeping said %v", wrong)
	}
	// Closed, it keeps nothing.
	ip("rule del priority 5000").Ran(t, "taking the rule away")
	time.Sleep(2 * keepSettle)
	if way := wayTo(t, "203.0.113.5", false); way != roottest.Card {
		t.Errorf("after Close the rule was made again: the way is %s", way)
	}
}

// TestTheNetworksOfIPv6AsRoot: the networks that the machine has a route to
// are read, and none of the adapter.
func TestTheNetworksOfIPv6AsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	roottest.NewInternet(t)
	dev := adapterForTest(t)
	cfg := Config{Address: netip.MustParsePrefix("fd00:10::2/128"), Routes: prefixes("fd00:10::/64", "::/0"), MTU: 1420}
	if err := (Configurer{}).Apply(context.Background(), dev, cfg); err != nil {
		t.Fatal(err)
	}
	ip("-6 route add 2001:db8:77::/48 via 2001:db8::1").Ran(t, "a network behind the router")
	got, err := Routes6()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range prefixes("2001:db8::/64", "2001:db8:77::/48") {
		if !slices.Contains(got, want) {
			t.Errorf("the networks of IPv6 are %v; want %s in them", got, want)
		}
	}
	if slices.Contains(got, netip.MustParsePrefix("fd00:10::/64")) {
		t.Errorf("the networks of IPv6 are %v: the one of the adapter is in them", got)
	}
}

// TestTheMarkIsFollowedOnlyUnderCaptureAsRoot: the setting of the kernel is
// on under capture, and what it was after it.
func TestTheMarkIsFollowedOnlyUnderCaptureAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	roottest.NewInternet(t)
	setting := func() string {
		data, err := os.ReadFile("/proc/sys/net/" + followMark)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}
	for _, before := range []string{"0", "1"} {
		if err := setConf(followMark, before); err != nil {
			t.Fatal(err)
		}
		dev := adapterForTest(t)
		cfg := Config{Address: netip.MustParsePrefix("10.10.0.2/32"), Routes: prefixes("0.0.0.0/0"), MTU: 1420}
		if err := (Configurer{}).Apply(context.Background(), dev, cfg); err != nil {
			t.Fatal(err)
		}
		if got := setting(); got != "1" {
			t.Errorf("under capture %s is %s; want 1", followMark, got)
		}
		if err := (Configurer{}).Reset(dev, cfg); err != nil {
			t.Fatal(err)
		}
		if got := setting(); got != before {
			t.Errorf("after the capture %s is %s; want %s, as before", followMark, got, before)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
