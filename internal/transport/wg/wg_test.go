package wg

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wgdevice "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// Three public keys, made up: 32 bytes of 01, of 02 and of 03.
var (
	keyA = strings.Repeat("01", 32)
	keyB = strings.Repeat("02", 32)
	keyC = strings.Repeat("03", 32)
)

// fakeDevice is the WireGuard device of the tests: it notes what it is
// given, and answers what the test says.
type fakeDevice struct {
	mu     sync.Mutex
	sets   []string      // every IpcSet, in order
	fail   map[int]error // which IpcSet fails, counted from 1
	get    string        // what IpcGetOperation writes
	getErr error
	upErr  error
	ups    int  // how often Up was asked
	closed bool // Close was called
	wait   chan struct{}

	// logger is what the transport gave the device.
	logger *wgdevice.Logger
	// selfClosing, when set, is closed by the one Close that the device
	// gets, which returns then without closing the device: the channel
	// of the device stays open until the test closes it. So the device
	// is one that is still closing, as the real WireGuard is while it
	// closes itself from a goroutine of its own.
	selfClosing chan struct{}
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{wait: make(chan struct{})}
}

func (d *fakeDevice) IpcSet(conf string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sets = append(d.sets, conf)
	if err, ok := d.fail[len(d.sets)]; ok {
		return err
	}
	return nil
}

func (d *fakeDevice) given() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.sets)
}

func (d *fakeDevice) IpcGetOperation(w io.Writer) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.getErr != nil {
		return d.getErr
	}
	_, err := io.WriteString(w, d.get)
	return err
}

func (d *fakeDevice) Up() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ups++
	return d.upErr
}

func (d *fakeDevice) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.selfClosing != nil {
		close(d.selfClosing)
		return
	}
	if !d.closed {
		d.closed = true
		close(d.wait)
	}
}

func (d *fakeDevice) Wait() chan struct{} { return d.wait }

// fakeAdapter is an adapter for Start: it has an MTU, or fails to say it,
// and it says whether it was closed.
type fakeAdapter struct {
	mtu    int
	mtuErr error
	closed atomic.Bool
}

func (a *fakeAdapter) File() *os.File                   { return nil }
func (a *fakeAdapter) Events() <-chan tun.Event         { return nil }
func (a *fakeAdapter) BatchSize() int                   { return 1 }
func (a *fakeAdapter) MTU() (int, error)                { return a.mtu, a.mtuErr }
func (a *fakeAdapter) Name() (string, error)            { return "adapter", nil }
func (a *fakeAdapter) Write([][]byte, int) (int, error) { return 0, nil }
func (a *fakeAdapter) Read([][]byte, []int, int) (int, error) {
	return 0, os.ErrClosed
}
func (a *fakeAdapter) Close() error {
	a.closed.Store(true)
	return nil
}

// testTransport returns a transport whose WireGuard device is a fake, and
// the log of the transport as a buffer.
type testTransport struct {
	*Transport
	dev *fakeDevice
	log *bytes.Buffer
}

var newRealDevice = newDevice

func newTestTransport(t *testing.T, port uint16) *testTransport {
	t.Helper()
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dev := newFakeDevice()
	newDevice = func(_ tun.Device, logger *wgdevice.Logger) device {
		dev.logger = logger
		return dev
	}
	t.Cleanup(func() { newDevice = newRealDevice })
	tt := &testTransport{dev: dev, log: &bytes.Buffer{}}
	tt.Transport, err = New(Options{PrivateKey: private, Port: port,
		Logf: func(format string, args ...any) { fmt.Fprintf(tt.log, format+"\n", args...) }})
	if err != nil {
		t.Fatal(err)
	}
	return tt
}

// started is a test transport with the device up.
func started(t *testing.T, port uint16) *testTransport {
	t.Helper()
	tt := newTestTransport(t, port)
	if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
		t.Fatal(err)
	}
	// What Start gave WireGuard is not what the tests of the peers look at.
	tt.dev.mu.Lock()
	tt.dev.sets = nil
	tt.dev.mu.Unlock()
	return tt
}

// aPeer is a peer of the tests, with one network: its address.
func aPeer(publicKey string, endpoint string, keepalive time.Duration,
	allowed ...netip.Prefix) transport.Peer {
	addr := map[string]string{keyA: "10.0.0.1", keyB: "10.0.0.2",
		keyC: "10.0.0.3", strings.ToUpper(keyA): "10.0.0.1"}[publicKey]
	if addr == "" {
		addr = "10.0.0.9"
	}
	address, err := netip.ParseAddr(addr)
	if err != nil {
		panic(err)
	}
	if allowed == nil {
		allowed = []netip.Prefix{netip.PrefixFrom(address, address.BitLen())}
	}
	return transport.Peer{PublicKey: publicKey, Address: address,
		Endpoint: endpoint, AllowedIPs: allowed, Keepalive: keepalive}
}

func setPeers(t *testing.T, tr *Transport, peers ...transport.Peer) error {
	t.Helper()
	return tr.SetPeers(context.Background(), peers)
}

// mustSet is SetPeers for when nothing can go wrong.
func mustSet(t *testing.T, tr *Transport, peers ...transport.Peer) {
	t.Helper()
	if err := setPeers(t, tr, peers...); err != nil {
		t.Fatal(err)
	}
}

func TestStartGivesWireGuardTheKeyAndThePort(t *testing.T) {
	tt := newTestTransport(t, 51820)
	if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
		t.Fatal(err)
	}
	want := "private_key=" + hexOf(tt.opts.PrivateKey.Bytes()) + "\n" +
		"listen_port=51820\n"
	if got := tt.dev.given(); len(got) != 1 || got[0] != want {
		t.Errorf("WireGuard was given %q, want %q", got, want)
	}
	if tt.dev.ups != 1 {
		t.Errorf("Up was asked %d times", tt.dev.ups)
	}
	// Not closed until it is closed.
	select {
	case <-tt.Done():
		t.Fatal("Done is closed while the transport runs")
	default:
	}
}

func TestStartWithoutAPortNamesNoPort(t *testing.T) {
	tt := newTestTransport(t, 0)
	if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
		t.Fatal(err)
	}
	if got := tt.dev.given(); len(got) != 1 ||
		got[0] != "private_key="+hexOf(tt.opts.PrivateKey.Bytes())+"\n" {
		t.Errorf("WireGuard was given %q", got)
	}
}

// TestStartTwiceIsAnError: and the adapter of the second call is closed,
// for Start hands the adapter over however it ends (see the Transport
// interface).
func TestStartTwiceIsAnError(t *testing.T) {
	tt := started(t, 0)
	second := &fakeAdapter{mtu: 1420}
	err := tt.Start(second)
	if err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("a second Start gave %v", err)
	}
	if !second.closed.Load() {
		t.Error("the adapter of the second Start is not closed")
	}
	if tt.dev.closed {
		t.Error("the running transport was closed by a second Start")
	}
}

// TestStartFailsAndLeavesNothingRunning: when WireGuard cannot listen, the
// device is closed, and the error names the port. It can fail where the
// port is asked for, and at Up. In both cases it is a PortError, so that
// the engine does not try again.
func TestStartFailsAndLeavesNothingRunning(t *testing.T) {
	busy := errors.New("listen udp4 :51820: bind: address already in use")
	tests := []struct {
		name string
		fail func(*fakeDevice)
		want []string
	}{
		{"the port is taken when WireGuard gets it",
			func(d *fakeDevice) { d.fail = map[int]error{1: busy} },
			[]string{"UDP port 51820", "address already in use", "config.json"}},
		{"the port is taken at Up",
			func(d *fakeDevice) { d.upErr = busy },
			[]string{"UDP port 51820", "address already in use", "config.json"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tt := newTestTransport(t, 51820)
			tc.fail(tt.dev)
			err := tt.Start(&fakeAdapter{mtu: 1420})
			if err == nil {
				t.Fatal("Start worked although the port is taken")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Start gave %q; it must say %q", err, want)
				}
			}
			// What the system said stays reachable through the error.
			if !errors.Is(err, busy) {
				t.Errorf("the error does not wrap what the system said: %v", err)
			}
			var port *transport.PortError
			if !errors.As(err, &port) || port.Port != 51820 {
				t.Errorf("the error is %T (%v), want the error of the UDP port 51820",
					err, err)
			}
			if !tt.dev.closed {
				t.Error("the device of WireGuard is still running after a failed Start")
			}
			// The transport can be started again.
			tt.dev.fail, tt.dev.upErr = nil, nil
			if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
				t.Errorf("Start after a failed Start gave %v", err)
			}
		})
	}
}

// TestStartFailsWithoutAPort: then the error cannot name a port.
func TestStartFailsWithoutAPort(t *testing.T) {
	tt := newTestTransport(t, 0)
	tt.dev.upErr = errors.New("socket: operation not permitted")
	err := tt.Start(&fakeAdapter{mtu: 1420})
	if err == nil || !strings.Contains(err.Error(), "starting WireGuard") ||
		strings.Contains(err.Error(), "UDP port") {
		t.Fatalf("Start gave %v", err)
	}
}

// TestStartRefusesAnAdapterWithATooLargeMTU: WireGuard carries IP packets
// of at most MaxContentSize bytes, and does not refuse the adapter: on
// Windows a longer packet is lost without a word. So the adapter is
// refused before anything runs.
func TestStartRefusesAnAdapterWithATooLargeMTU(t *testing.T) {
	tt := newTestTransport(t, 0)
	adapter := &fakeAdapter{mtu: wgdevice.MaxContentSize + 1}
	err := tt.Start(adapter)
	if err == nil || !strings.Contains(err.Error(), "MTU") {
		t.Fatalf("Start gave %v; it must say that the MTU is too large", err)
	}
	// The adapter is handed over, so it goes: it must not stay on the
	// system without an address.
	if !adapter.closed.Load() {
		t.Error("the refused adapter is not closed")
	}
	if len(tt.dev.given()) != 0 || tt.dev.ups != 0 {
		t.Errorf("WireGuard was given %v and asked Up %d times, want nothing",
			tt.dev.given(), tt.dev.ups)
	}
	if err := tt.Start(&fakeAdapter{mtu: wgdevice.MaxContentSize}); err != nil {
		t.Errorf("an adapter with the largest MTU was refused: %v", err)
	}
}

// TestStartRefusesAnAdapterWhoseMTUCannotBeRead: when the adapter does not
// say its MTU, nothing says whether its packets fit what WireGuard carries.
// So the adapter is refused, and the error is the one of the adapter.
func TestStartRefusesAnAdapterWhoseMTUCannotBeRead(t *testing.T) {
	tt := newTestTransport(t, 0)
	refused := errors.New("the adapter is not there any more")
	adapter := &fakeAdapter{mtu: 1420, mtuErr: refused}
	err := tt.Start(adapter)
	if !errors.Is(err, refused) || !strings.Contains(err.Error(), "MTU") {
		t.Fatalf("Start gave %v; it must say that the MTU could not be read, "+
			"and why", err)
	}
	if !adapter.closed.Load() {
		t.Error("the refused adapter is not closed")
	}
	if len(tt.dev.given()) != 0 || tt.dev.ups != 0 {
		t.Errorf("WireGuard was given %v and asked Up %d times, want nothing",
			tt.dev.given(), tt.dev.ups)
	}
}

func TestSetPeersGivesEveryPeerOnce(t *testing.T) {
	tt := started(t, 0)
	mustSet(t, tt.Transport, aPeer(keyB, "192.0.2.2:51820", 25*time.Second),
		aPeer(keyA, "", 0))
	want := []string{
		"public_key=" + keyA + "\nreplace_allowed_ips=true\n" +
			"allowed_ip=10.0.0.1/32\npersistent_keepalive_interval=0\n" +
			"public_key=" + keyB + "\nreplace_allowed_ips=true\n" +
			"allowed_ip=10.0.0.2/32\nendpoint=192.0.2.2:51820\n" +
			"persistent_keepalive_interval=25\n",
	}
	if got := tt.dev.given(); !slices.Equal(got, want) {
		t.Errorf("WireGuard was given\n%q\nwant\n%q", got, want)
	}
	// In one form, by the key: the key in upper case and another order
	// give no change.
	mustSet(t, tt.Transport, aPeer(strings.ToUpper(keyA), "", 0),
		aPeer(keyB, "192.0.2.2:51820", 25*time.Second))
	if got := tt.dev.given(); len(got) != 1 {
		t.Errorf("the same peers again were given again: %q", got[1:])
	}
}

// TestSetPeersSendsOnlyWhatChanged: a peer that did not change is left
// alone, so it keeps its session and its learned endpoint.
func TestSetPeersSendsOnlyWhatChanged(t *testing.T) {
	tt := started(t, 0)
	a, b := aPeer(keyA, "", 0), aPeer(keyB, "", 0)
	mustSet(t, tt.Transport, a, b)
	tt.dev.mu.Lock()
	tt.dev.sets = nil // the first list is given; the changes are what counts
	tt.dev.mu.Unlock()
	only := func(what, want string) {
		t.Helper()
		if given := tt.dev.given(); len(given) != 1 || given[0] != want {
			t.Errorf("for %s WireGuard was given %q, want %q", what, given, want)
		}
		tt.dev.mu.Lock()
		tt.dev.sets = nil // the next change is the one that counts
		tt.dev.mu.Unlock()
	}
	nothing := func(what string) {
		t.Helper()
		if given := tt.dev.given(); len(given) != 0 {
			t.Errorf("for %s WireGuard was given %q, want nothing", what, given)
		}
	}

	// A new peer: only that one.
	mustSet(t, tt.Transport, a, b, aPeer(keyC, "", 0))
	only("a new peer", "public_key="+keyC+"\nreplace_allowed_ips=true\n"+
		"allowed_ip=10.0.0.3/32\npersistent_keepalive_interval=0\n")

	// A peer that goes: only that one.
	mustSet(t, tt.Transport, a, b)
	only("a peer that goes", "public_key="+keyC+"\nremove=true\n")

	// A peer that changes: only that one, with all of it.
	b2 := aPeer(keyB, "192.0.2.2:51820", 25*time.Second)
	b2.AllowedIPs = append(b2.AllowedIPs, netip.MustParsePrefix("10.9.0.0/16"))
	mustSet(t, tt.Transport, a, b2)
	only("a peer that changed", "public_key="+keyB+"\nreplace_allowed_ips=true\n"+
		"allowed_ip=10.0.0.2/32\nallowed_ip=10.9.0.0/16\n"+
		"endpoint=192.0.2.2:51820\npersistent_keepalive_interval=25\n")

	// A peer that loses its endpoint goes and comes back: WireGuard can
	// only give a peer another endpoint.
	mustSet(t, tt.Transport, a, b)
	only("a peer that lost its endpoint", "public_key="+keyB+"\nremove=true\n"+
		"public_key="+keyB+"\nreplace_allowed_ips=true\n"+
		"allowed_ip=10.0.0.2/32\npersistent_keepalive_interval=0\n")

	// Nothing changed, also not in the allowed IPs that say the same
	// network twice, nor in the order of the list, nor in the case of a key.
	untidy := aPeer(keyA, "", 0)
	untidy.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"),
		netip.MustParsePrefix("10.0.0.1/32")}
	mustSet(t, tt.Transport, untidy, b)
	nothing("the same peers in another form")
	mustSet(t, tt.Transport, b, aPeer(strings.ToUpper(keyA), "", 0))
	nothing("the same peers in another order")
}

func TestSetPeersBringsNetworksIntoOneForm(t *testing.T) {
	tt := started(t, 0)
	p := aPeer(keyA, "", 0, netip.MustParsePrefix("10.9.0.7/16"),
		netip.MustParsePrefix("10.0.0.9/24"))
	mustSet(t, tt.Transport, p)
	want := "public_key=" + keyA + "\nreplace_allowed_ips=true\n" +
		"allowed_ip=10.0.0.0/24\nallowed_ip=10.9.0.0/16\n" +
		"persistent_keepalive_interval=0\n"
	if got := tt.dev.given(); len(got) != 1 || got[0] != want {
		t.Errorf("WireGuard was given %q, want %q", got, want)
	}
}

// TestSetPeersResolvesTheNameOfAnEndpoint: WireGuard takes an address and
// a port, and nothing else.
func TestSetPeersResolvesTheNameOfAnEndpoint(t *testing.T) {
	tt := started(t, 0)
	oldLookup := lookupHost
	lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host != "hub.example.com" {
			return nil, fmt.Errorf("no such host %s", host)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.9"),
			netip.MustParseAddr("2001:db8::9")}, nil
	}
	t.Cleanup(func() { lookupHost = oldLookup })

	mustSet(t, tt.Transport, aPeer(keyA, "hub.example.com:51820", 0),
		aPeer(keyB, "[2001:db8::2]:51820", 0), aPeer(keyC, "192.0.2.3:51820", 0))
	want := []string{"endpoint=192.0.2.9:51820", "endpoint=[2001:db8::2]:51820",
		"endpoint=192.0.2.3:51820"}
	got := tt.dev.given()[0]
	for _, w := range want {
		if !strings.Contains(got, w+"\n") {
			t.Errorf("WireGuard was given %q; it must have %q", got, w)
		}
	}
	if strings.Contains(got, "hub.example.com") {
		t.Errorf("WireGuard was given the name: %q", got)
	}
}

func TestSetPeersRefusesWhatCannotBeUsed(t *testing.T) {
	tt := started(t, 0)
	oldLookup := lookupHost
	lookupHost = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
	}
	t.Cleanup(func() { lookupHost = oldLookup })

	good := aPeer(keyA, "192.0.2.1:51820", 0)
	bad := []struct {
		name string
		p    transport.Peer
	}{
		{"a key that is no key", aPeer("abcd", "", 0)},
		{"no address in the allowed IPs", func() transport.Peer {
			p := aPeer(keyA, "", 0)
			p.AllowedIPs = []netip.Prefix{{}}
			return p
		}()},
		{"an endpoint without a port", aPeer(keyA, "192.0.2.1", 0)},
		{"an endpoint with port 0", aPeer(keyA, "192.0.2.1:0", 0)},
		{"an endpoint with no host", aPeer(keyA, ":51820", 0)},
		{"an endpoint with a port that is none", aPeer(keyA, "192.0.2.1:x", 0)},
		{"a negative keepalive", aPeer(keyA, "", -time.Second)},
		{"a keepalive that WireGuard cannot count", aPeer(keyA, "", maxKeepalive+time.Second)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := setPeers(t, tt.Transport, good, tc.p); err == nil {
				t.Fatalf("the peer %+v was given to WireGuard", tc.p)
			}
		})
	}
	t.Run("two peers with one key", func(t *testing.T) {
		if err := setPeers(t, tt.Transport, good, aPeer(keyA, "", 0)); err == nil {
			t.Fatal("two peers with one key were given to WireGuard")
		}
	})
	t.Run("a name that cannot be looked up", func(t *testing.T) {
		lookupHost = func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("no such host")
		}
		defer func() { lookupHost = oldLookup }()
		err := setPeers(t, tt.Transport, aPeer(keyA, "hub.example.com:51820", 0))
		if err == nil || !strings.Contains(err.Error(), "hub.example.com") ||
			!strings.Contains(err.Error(), "no such host") {
			t.Fatalf("SetPeers gave %v; it must say which host and why", err)
		}
	})
	t.Run("a name with no address", func(t *testing.T) {
		lookupHost = func(context.Context, string) ([]netip.Addr, error) { return nil, nil }
		defer func() { lookupHost = oldLookup }()
		if err := setPeers(t, tt.Transport, aPeer(keyA, "hub.example.com:51820", 0)); err == nil {
			t.Fatal("a host without an address was given to WireGuard")
		}
	})
	if got := tt.dev.given(); len(got) != 0 {
		t.Errorf("WireGuard was given %q; no refused list may reach it", got)
	}
}

// TestSetPeersEndsWithTheContext: looking a name up can take a while, and
// a stop of the server must not wait for it.
func TestSetPeersEndsWithTheContext(t *testing.T) {
	tt := started(t, 0)
	oldLookup := lookupHost
	t.Cleanup(func() { lookupHost = oldLookup })
	lookupHost = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		<-ctx.Done() // as a lookup that never answers
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- tt.SetPeers(ctx, []transport.Peer{
			aPeer(keyA, "hub.example.com:51820", 0)})
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("SetPeers gave %v, want the error of the context", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SetPeers waited for the lookup instead of ending")
	}
	if got := tt.dev.given(); len(got) != 0 {
		t.Errorf("WireGuard was given %q after the context ended", got)
	}
}

func TestSetPeersBeforeStartIsAnError(t *testing.T) {
	tt := newTestTransport(t, 0)
	if err := setPeers(t, tt.Transport, aPeer(keyA, "", 0)); err == nil {
		t.Fatal("peers were given to a transport that is not started")
	}
}

// TestSetPeersPutsThePeersBackWhenWireGuardTakesPartOfAChange: WireGuard
// takes a change line by line, and has part of it when it stops. What was
// touched is put back, so that the device has the peers it had.
func TestSetPeersPutsThePeersBackWhenWireGuardTakesPartOfAChange(t *testing.T) {
	a, b := aPeer(keyA, "", 0), aPeer(keyB, "", 0)
	b2 := aPeer(keyB, "192.0.2.2:51820", 25*time.Second)
	tests := []struct {
		name string
		next []transport.Peer
		want string // what puts the peers back
	}{
		{"a peer that is new", []transport.Peer{a, b, aPeer(keyC, "", 0)},
			"public_key=" + keyC + "\nremove=true\n"},
		{"a peer that goes", []transport.Peer{b},
			"public_key=" + keyA + "\nreplace_allowed_ips=true\n" +
				"allowed_ip=10.0.0.1/32\npersistent_keepalive_interval=0\n"},
		// The peer loses the endpoint it was given: it goes and comes back.
		{"a peer that changes", []transport.Peer{a, b2},
			"public_key=" + keyB + "\nremove=true\n" +
				"public_key=" + keyB + "\nreplace_allowed_ips=true\n" +
				"allowed_ip=10.0.0.2/32\npersistent_keepalive_interval=0\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := started(t, 0)
			mustSet(t, tr.Transport, a, b)
			failure := errors.New("IPC error -22: failed to set endpoint")
			tr.dev.mu.Lock()
			tr.dev.fail = map[int]error{2: failure}
			tr.dev.mu.Unlock()

			err := setPeers(t, tr.Transport, tt.next...)
			if !errors.Is(err, failure) {
				t.Fatalf("SetPeers gave %v, want the error of WireGuard", err)
			}
			given := tr.dev.given()
			if len(given) != 3 || given[2] != tt.want {
				t.Fatalf("after the failed change WireGuard was given %q, want %q",
					given[2:], tt.want)
			}
			// The device has the old peers again: they are not given again.
			mustSet(t, tr.Transport, a, b)
			if given = tr.dev.given(); len(given) != 3 {
				t.Errorf("the old peers were given again: %q", given[3:])
			}
		})
	}
}

// TestSetPeersForgetsItsPeersWhenPuttingBackFailsToo: then the next change
// gives WireGuard every peer again, because which ones it has is not
// known.
func TestSetPeersForgetsItsPeersWhenPuttingBackFailsToo(t *testing.T) {
	tt := started(t, 0)
	a, b := aPeer(keyA, "", 0), aPeer(keyB, "", 0)
	mustSet(t, tt.Transport, a, b)
	failure := errors.New("the device is gone")
	tt.dev.mu.Lock()
	tt.dev.fail = map[int]error{2: failure, 3: failure}
	tt.dev.mu.Unlock()

	err := setPeers(t, tt.Transport, a, b, aPeer(keyC, "", 0))
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("SetPeers gave %v; it must say that the peers could not be put back", err)
	}
	// The next change gives every peer.
	tt.dev.mu.Lock()
	tt.dev.fail = nil
	tt.dev.mu.Unlock()
	mustSet(t, tt.Transport, a)
	given := tt.dev.given()
	if len(given) != 4 || !strings.HasPrefix(given[3], "replace_peers=true\n") ||
		strings.Contains(given[3], keyB) {
		t.Errorf("the next change was %q; it must replace the peers with what it has", given[3])
	}
}

func TestStatusReadsWhatWireGuardSays(t *testing.T) {
	tt := started(t, 51820)
	private := hexOf(tt.opts.PrivateKey.Bytes())
	tt.dev.get = "private_key=" + private + "\nlisten_port=51820\n" +
		"public_key=" + keyB + "\npreshared_key=" + strings.Repeat("ab", 32) + "\n" +
		"protocol_version=1\nendpoint=192.0.2.2:51820\n" +
		"last_handshake_time_sec=1700000000\nlast_handshake_time_nsec=500000000\n" +
		"tx_bytes=1000\nrx_bytes=2500\npersistent_keepalive_interval=25\n" +
		"allowed_ip=10.0.0.2/32\n" +
		"public_key=" + keyA + "\npreshared_key=" + strings.Repeat("00", 32) + "\n" +
		"protocol_version=1\n" +
		"last_handshake_time_sec=0\nlast_handshake_time_nsec=0\n" +
		"tx_bytes=0\nrx_bytes=0\npersistent_keepalive_interval=0\n" +
		"allowed_ip=10.0.0.1/32\n" +
		"something_new=whatever\n"

	st := tt.Status()
	if st.Port != 51820 || st.Err != nil {
		t.Errorf("the status is %+v", st)
	}
	want := []transport.PeerStatus{
		{PublicKey: keyA},
		{PublicKey: keyB, Endpoint: "192.0.2.2:51820",
			LastHandshake: time.Unix(1700000000, 500000000).UTC(),
			TxBytes:       1000, RxBytes: 2500},
	}
	if len(st.Peers) != len(want) {
		t.Fatalf("the status has peers %+v", st.Peers)
	}
	for i := range want {
		if st.Peers[i] != want[i] {
			t.Errorf("peer %d is %+v, want %+v", i+1, st.Peers[i], want[i])
		}
	}
	// By the keys, in order, whatever order WireGuard says them in.
	if st.Peers[0].PublicKey != keyA || st.Peers[1].PublicKey != keyB {
		t.Errorf("the peers are not by their keys: %+v", st.Peers)
	}
	// And nothing of the keys that are not public is in the status.
	said := fmt.Sprintf("%v %+v %#v", st, st, st)
	for _, secret := range []string{private, strings.ToUpper(private),
		strings.Repeat("ab", 32)} {
		if strings.Contains(said, secret) {
			t.Errorf("the status carries a key that is not public: %s", said)
		}
	}
}

func TestStatusWhenWireGuardCannotBeAsked(t *testing.T) {
	tt := started(t, 0)
	failure := errors.New("IPC error -5: failed to write output")
	tt.dev.getErr = failure
	st := tt.Status()
	if st.Port != 0 || len(st.Peers) != 0 || !errors.Is(st.Err, failure) {
		t.Errorf("the status is %+v", st)
	}
}

func TestStatusWhenWireGuardAnswersWhatIsNotItsProtocol(t *testing.T) {
	tt := started(t, 0)
	for _, answer := range []string{
		"tx_bytes=many\n",
		"public_key=no\n",
		"a line of nothing\n",
	} {
		tt.dev.get = answer
		if st := tt.Status(); st.Err == nil || len(st.Peers) != 0 {
			t.Errorf("for %q the status is %+v; it must say that the answer cannot be read", answer, st)
		}
	}
}

// TestThePrivateKeyIsNotInWhatWireGuardLogs: WireGuard logs no key. This
// is for the day it does. The key comes in five forms: hex in either
// case, base64 with its padding and without.
func TestThePrivateKeyIsNotInWhatWireGuardLogs(t *testing.T) {
	tt := newTestTransport(t, 0)
	k := tt.opts.PrivateKey.Bytes()
	private := hexOf(k)
	upper, b64 := strings.ToUpper(private), k.Base64()
	unpadded := strings.TrimSuffix(b64, "=")
	logger := tt.logger()
	logger.Errorf("the key is %s, or %s, or %s, or %s, or %s", private,
		upper, b64, unpadded, k.String())
	logger.Verbosef("the key is %s", private)
	got := tt.log.String()
	for _, form := range []string{private, upper, b64, unpadded} {
		if strings.Contains(got, form) {
			t.Errorf("the log has the private key:\n%s", got)
		}
	}
	if strings.Count(got, "(private key)") != 5 || strings.Count(got, "\n") != 1 {
		t.Errorf("the log is:\n%s\nwant one line with the key taken out five times", got)
	}
	// And the last error is what WireGuard said.
	if st := tt.Status(); st.Err == nil || !strings.Contains(st.Err.Error(), "(private key)") {
		t.Errorf("the status does not keep what WireGuard reported: %+v", st)
	}
}

// TestWhatWireGuardLogsWhileItClosesHasTheKeyTakenOut: WireGuard logs from
// its goroutines, and the one that reads the events of the adapter can log
// after Close returned (see Close). What it logs then has the private key
// taken out as before. The logger has the forms of the key for itself and
// reads nothing that Close changes; the race detector says so when it
// runs this.
func TestWhatWireGuardLogsWhileItClosesHasTheKeyTakenOut(t *testing.T) {
	tt := started(t, 0)
	private := hexOf(tt.opts.PrivateKey.Bytes())
	unpadded := strings.TrimSuffix(tt.opts.PrivateKey.Bytes().Base64(), "=")
	line := fmt.Sprintf("the key is %s, or %s", private, unpadded)
	var lines atomic.Int64
	quit, logged := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(logged)
		for {
			select {
			case <-quit:
				return
			default:
				tt.dev.logger.Errorf("%s", line)
				lines.Add(1)
			}
		}
	}()
	// WireGuard logs before the close, and goes on after it returned.
	for lines.Load() == 0 {
		runtime.Gosched()
	}
	before := lines.Load()
	if err := tt.Close(); err != nil {
		t.Fatal(err)
	}
	for lines.Load() == before {
		runtime.Gosched()
	}
	close(quit)
	<-logged
	got := tt.log.String()
	for _, form := range []string{private, unpadded} {
		if strings.Contains(got, form) {
			t.Errorf("the log has the private key:\n%s", got)
		}
	}
	if !strings.Contains(got, "(private key)") {
		t.Errorf("nothing was taken out of the log:\n%s", got)
	}
}

// TestCloseReturnsOnlyWhenTheDeviceIsClosed: WireGuard closes itself when
// it cannot read the adapter any more, from a goroutine of its own, and
// Close can come in the middle of that. The channel of the device says
// when it is closed for good. Close returns only then.
func TestCloseReturnsOnlyWhenTheDeviceIsClosed(t *testing.T) {
	tt := started(t, 0)
	closing := make(chan struct{})
	tt.dev.selfClosing = closing
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := tt.Close(); err != nil {
			t.Error(err)
		}
	}()
	<-closing
	select {
	case <-done:
		t.Fatal("Close returned while the device was still closing")
	case <-time.After(50 * time.Millisecond):
	}
	close(tt.dev.wait)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return once the device was closed")
	}
	if _, open := (<-tt.Done()); open {
		t.Error("Done is not closed after Close")
	}
}

// TestThePrivateKeyIsNotInAnError: WireGuard quotes a line of its
// configuration protocol in an error. WireGuard does not fail on a line
// with a whole key, so this is for the day something else does: what
// Start, SetPeers and Status give back must not carry the key.
func TestThePrivateKeyIsNotInAnError(t *testing.T) {
	for _, where := range []string{"start", "peers", "status"} {
		t.Run(where, func(t *testing.T) {
			tt := newTestTransport(t, 0)
			k := tt.opts.PrivateKey.Bytes()
			leak := fmt.Errorf("failed to parse line %q",
				"private_key="+hexOf(k))
			switch where {
			case "start":
				tt.dev.fail = map[int]error{1: leak}
			case "peers":
				if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
					t.Fatal(err)
				}
				tt.dev.fail = map[int]error{2: leak}
			case "status":
				if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
					t.Fatal(err)
				}
				tt.dev.getErr = leak
			}
			var err error
			switch where {
			case "start":
				err = tt.Start(&fakeAdapter{mtu: 1420})
			case "peers":
				err = setPeers(t, tt.Transport, aPeer(keyA, "", 0))
			case "status":
				err = tt.Status().Err
			}
			if err == nil {
				t.Fatal("the test made no error")
			}
			for _, form := range []string{k.String(), k.Base64()} {
				if strings.Contains(err.Error(), form) {
					t.Errorf("the error has the private key: %v", err)
				}
			}
			if !strings.Contains(err.Error(), "(private key)") ||
				!strings.Contains(err.Error(), "failed to parse line") {
				t.Errorf("the error lost what it said: %v", err)
			}
		})
	}
}

func TestCloseEndsTheTransportAndClearsTheKey(t *testing.T) {
	tt := started(t, 0)
	if err := tt.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tt.Done():
	default:
		t.Fatal("Done is not closed after Close")
	}
	if !tt.dev.closed {
		t.Error("the device of WireGuard is still running after Close")
	}
	if !tt.opts.PrivateKey.IsZero() {
		t.Error("the transport still has the private key after Close")
	}
	if err := tt.Close(); err != nil {
		t.Errorf("a second Close gave %v", err)
	}
	err := tt.Start(&fakeAdapter{mtu: 1420})
	if err == nil || !strings.Contains(err.Error(), "once") {
		t.Errorf("a closed transport was started again: %v", err)
	}
	// Status after Close says nothing, and ends without an error.
	if st := tt.Status(); st.Port != 0 || len(st.Peers) != 0 || st.Err != nil {
		t.Errorf("after Close the status is %+v", st)
	}
}

func TestDoneBeforeStartNeverEnds(t *testing.T) {
	tt := newTestTransport(t, 0)
	select {
	case <-tt.Done():
		t.Fatal("Done is closed before the transport is started")
	default:
	}
	if err := tt.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tt.Done():
		t.Fatal("Done is closed after Close of a transport that never ran")
	default:
	}
}

// TestCloseOfATransportThatNeverStartedClearsTheKey: a transport whose
// Start failed has no device, and Close gives its copy of the private key
// back all the same. The engine calls Close after a failed Start (rule C5).
func TestCloseOfATransportThatNeverStartedClearsTheKey(t *testing.T) {
	tt := newTestTransport(t, 0)
	if err := tt.Close(); err != nil {
		t.Fatal(err)
	}
	if !tt.opts.PrivateKey.IsZero() {
		t.Error("the transport still has the private key after Close")
	}
	if tt.secrets != nil {
		t.Error("the transport still has the forms of the private key after Close")
	}
	select {
	case <-tt.Done():
		t.Fatal("Done is closed after Close of a transport that never ran")
	default:
	}
}

func TestNewNeedsAPrivateKey(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New made a transport without a private key")
	}
}

func TestAPeerOfThePlanCannotEndALineOfTheProtocol(t *testing.T) {
	// What a peer gives WireGuard is checked or made before it is written
	// into a line of the configuration protocol. An endpoint cannot end a
	// line: it is an address and a port.
	_, err := resolveEndpoint(context.Background(), "192.0.2.1:51820\nremove=true",
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		})
	if err == nil {
		t.Fatal("an endpoint with a line break was taken")
	}
}

func hexOf(k key.Key) string { return hex.EncodeToString(k[:]) }
