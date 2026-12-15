package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var errNotReady = errors.New("not found")

// readyAfter makes op fail with errNotReady for its first failures calls.
func readyAfter(failures *int) func() error {
	return func() error {
		if *failures > 0 {
			*failures--
			return errNotReady
		}
		return nil
	}
}

func TestBootRetryTriesAgainWhileNotReady(t *testing.T) {
	failures := 3
	err := bootRetry(context.Background(), 15, time.Millisecond, errNotReady,
		readyAfter(&failures))
	if err != nil {
		t.Fatalf("bootRetry gave %v", err)
	}
	if failures != 0 {
		t.Errorf("bootRetry stopped after %d tries, before it worked", 15-failures)
	}
}

func TestBootRetryGivesUpAfterItsTries(t *testing.T) {
	failures := 100
	calls := 0
	err := bootRetry(context.Background(), 4, time.Millisecond, errNotReady,
		func() error {
			calls++
			failures--
			return errNotReady
		})
	if !errors.Is(err, errNotReady) {
		t.Fatalf("bootRetry gave %v, want the error of the last try", err)
	}
	if calls != 4 {
		t.Errorf("bootRetry tried %d times, want 4", calls)
	}
}

func TestBootRetryDoesNotTryAgainAfterAnotherError(t *testing.T) {
	other := errors.New("the address is in use")
	calls := 0
	err := bootRetry(context.Background(), 15, time.Hour, errNotReady,
		func() error {
			calls++
			return other
		})
	if !errors.Is(err, other) {
		t.Fatalf("bootRetry gave %v, want %v", err, other)
	}
	if calls != 1 {
		t.Errorf("bootRetry tried %d times after an error that trying again cannot change, want once", calls)
	}
}

func TestBootRetryEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	done := make(chan error, 1)
	go func() {
		done <- bootRetry(ctx, 15, time.Hour, errNotReady, func() error {
			calls++
			return fmt.Errorf("setting the address: %w", errNotReady)
		})
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		// The error says both what the last try gave and that the
		// context ended.
		if !errors.Is(err, errNotReady) || !errors.Is(err, context.Canceled) {
			t.Errorf("bootRetry gave %v; it must say the error of the try and that the context ended", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bootRetry waited for its long pause instead of ending")
	}
	if calls != 1 {
		t.Errorf("bootRetry tried %d times, want once", calls)
	}
}

func TestBootRetryDoesNothingWhenTheContextEndedBefore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := bootRetry(ctx, 15, time.Millisecond, errNotReady, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("bootRetry gave %v, want %v", err, context.Canceled)
	}
	if called {
		t.Error("bootRetry ran the operation although its context had ended")
	}
}

// TestByFamily: the addresses of the adapter by their family, whichever
// of the two is the second (R6-02).
func TestByFamily(t *testing.T) {
	must := netip.MustParsePrefix
	for _, tc := range []struct {
		name            string
		cfg             Config
		address4, addr6 string
	}{
		{"one address of IPv4", Config{Address: must("10.10.0.2/32")},
			"10.10.0.2/32", ""},
		{"one address of IPv6", Config{Address: must("fd00::2/128")},
			"", "fd00::2/128"},
		{"of IPv4, and its second of IPv6",
			Config{Address: must("10.10.0.2/32"), SecondAddress: must("fd00::2/128")},
			"10.10.0.2/32", "fd00::2/128"},
		{"of IPv6, and its second of IPv4",
			Config{Address: must("fd00::2/128"), SecondAddress: must("10.10.0.2/32")},
			"10.10.0.2/32", "fd00::2/128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address4, address6 := tc.cfg.ByFamily()
			if got := said(address4); got != tc.address4 || said(address6) != tc.addr6 {
				t.Errorf("got %s and %s; want %s and %s", said(address4), said(address6),
					tc.address4, tc.addr6)
			}
		})
	}
}

// said is an address as text, "" when there is none.
func said(address netip.Prefix) string {
	if !address.IsValid() {
		return ""
	}
	return address.String()
}

// fakeAdapter is the adapter of a system in a test (onAdapter): what each
// family has, for IPv4 (true) and for IPv6.
type fakeAdapter struct {
	routes  map[bool][]netip.Prefix
	address map[bool]netip.Prefix
	first   map[bool]bool
	dns     map[bool][]netip.Addr
}

func (f *fakeAdapter) SetRoutes(ipv4 bool, routes []netip.Prefix) error {
	f.routes[ipv4] = routes
	return nil
}

func (f *fakeAdapter) SetAddress(ipv4 bool, address netip.Prefix) error {
	f.address[ipv4] = address
	return nil
}

func (f *fakeAdapter) SetInterface(ipv4 bool, _ uint32, preferred bool) error {
	f.first[ipv4] = preferred
	return nil
}

func (f *fakeAdapter) SetDNS(ipv4 bool, servers []netip.Addr) error {
	f.dns[ipv4] = servers
	return nil
}

// TestAFamilyWithAnAddressAndNoRouteIsEmptied: the way back of a capture
// that failed, on an adapter with an address of IPv6 and no route of it. The
// route to everything of IPv6 goes, and the adapter is not before the others
// any more (R-Fixing-08).
func TestAFamilyWithAnAddressAndNoRouteIsEmptied(t *testing.T) {
	must := netip.MustParsePrefix
	on := &fakeAdapter{routes: map[bool][]netip.Prefix{}, address: map[bool]netip.Prefix{},
		first: map[bool]bool{}, dns: map[bool][]netip.Addr{}}
	before := Config{Address: must("10.10.0.2/32"), SecondAddress: must("fd00::2/128"),
		Routes: []netip.Prefix{must("10.10.0.0/24")}}
	captured := before
	captured.Routes = []netip.Prefix{must("0.0.0.0/0"), must("10.10.0.0/24"), must("::/0"), must("fd00::/64")}
	captured.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}

	if err := setFamilies(on, captured); err != nil {
		t.Fatal(err)
	}
	if got := lineOf(on.routes[false]); got != "::/0 fd00::/64" || !on.first[false] || len(on.dns[false]) != 1 {
		t.Fatalf("under capture IPv6 has the routes %q, first %v, DNS %v", got, on.first[false], on.dns[false])
	}
	if err := setFamilies(on, before); err != nil {
		t.Fatal(err)
	}
	if got := lineOf(on.routes[false]); got != "" {
		t.Errorf("after the way back IPv6 has the routes %q; want none", got)
	}
	if on.first[false] || len(on.dns[false]) != 0 {
		t.Errorf("after the way back IPv6 is first %v, with the DNS servers %v; want neither",
			on.first[false], on.dns[false])
	}
	if got := lineOf(on.routes[true]); got != "10.10.0.0/24" {
		t.Errorf("after the way back IPv4 has the routes %q; want the network of the adapter", got)
	}
	if on.address[false] != before.SecondAddress {
		t.Errorf("after the way back IPv6 has the address %v; want %v", on.address[false], before.SecondAddress)
	}
}

// TestAFamilyThatIsNotThereIsLeftAlone: an adapter with no address and no
// route of IPv6 is asked nothing of it.
func TestAFamilyThatIsNotThereIsLeftAlone(t *testing.T) {
	on := &fakeAdapter{routes: map[bool][]netip.Prefix{}, address: map[bool]netip.Prefix{},
		first: map[bool]bool{}, dns: map[bool][]netip.Addr{}}
	if err := setFamilies(on, Config{Address: netip.MustParsePrefix("10.10.0.2/32")}); err != nil {
		t.Fatal(err)
	}
	if _, asked := on.routes[false]; asked {
		t.Error("the routes of IPv6 were set on an adapter that has no IPv6")
	}
	if _, asked := on.routes[true]; !asked {
		t.Error("the routes of IPv4 were not set")
	}
}
