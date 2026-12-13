package engine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
	"github.com/skycoin/tuntap/internal/transport/wg"
)

// memStore is a state folder in memory: what state.Store does, for a test.
// The logs of the CX instances are the only files: they are in a folder of
// their own, made by the functions of package state that Store uses.
type memStore struct {
	mu      sync.Mutex
	cfg     state.Config
	dir     string // where the logs of the CX instances are
	setUps  []bool // what SetUp was asked for, in order
	loadErr error
	setErr  error
	// ksAsks counts the calls of SetKillSwitch; the ksFailAt one, from 1,
	// is refused.
	ksAsks, ksFailAt int
	keyErr           error
	keyAsks          int // how often Private was asked
	private          key.Private
}

func newMemStore(t testing.TB, cfg state.Config) *memStore {
	t.Helper()
	private, err := key.Generate()
	if err != nil {
		panic(err)
	}
	return &memStore{cfg: cfg, dir: t.TempDir(), private: private}
}

func (s *memStore) Load() (state.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg, s.loadErr
}

func (s *memStore) SetUp(up bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setUps = append(s.setUps, up)
	if s.setErr != nil {
		return s.setErr
	}
	s.cfg.Up = up
	return nil
}

func (s *memStore) SetKillSwitch(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ksAsks++
	if s.setErr != nil {
		return s.setErr
	}
	if s.ksAsks == s.ksFailAt {
		return errDisk
	}
	s.cfg.KillSwitch = on
	return nil
}

func (s *memStore) SetPeers(peers []state.Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setErr != nil {
		return s.setErr
	}
	s.cfg.Peers = peers
	return nil
}

func (s *memStore) SetFilter(f state.Filter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setErr != nil {
		return s.setErr
	}
	s.cfg.Filter = f
	return nil
}

func (s *memStore) SetCX(instances []state.CXInstance) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setErr != nil {
		return s.setErr
	}
	s.cfg.CX.Instances = instances
	return nil
}

func (s *memStore) CXDir() string { return s.dir }

func (s *memStore) OpenCXLog(name string) (*state.Log, error) {
	return state.OpenLogFile(filepath.Join(s.dir, name+state.CXLogSuffix))
}

func (s *memStore) TailCXLog(name string, lines int) ([]string, error) {
	return state.TailLog(filepath.Join(s.dir, name+state.CXLogSuffix), lines)
}

func (s *memStore) RemoveCXLog(name string) error {
	log := filepath.Join(s.dir, name+state.CXLogSuffix)
	for _, path := range []string{log, log + ".1"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *memStore) Private() (key.Private, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyAsks++
	if s.keyErr != nil {
		return key.Private{}, s.keyErr
	}
	return s.private, nil
}

// privateKey is a copy of the private key of the machine of the test.
func (s *memStore) privateKey() key.Private {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.private
}

// publicKey is the public key of the machine of the test.
func (s *memStore) publicKey() key.Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.private.Public()
}

// askedKey is how often Private was asked.
func (s *memStore) askedKey() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyAsks
}

func (s *memStore) asked() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.setUps...)
}

// fakeDev is an adapter of the test. It records that it was closed.
//
// packets, when it is not nil, is what Read gives: one packet at a time,
// as the system gives them to a tunnel. What Write is given is kept in
// written, as it arrives: without the room in front.
type fakeDev struct {
	name   string
	mtu    int
	events chan tun.Event
	done   chan struct{}
	closed atomic.Bool

	packets chan []byte
	mu      sync.Mutex
	written [][]byte
}

func newFakeDev(name string, mtu int) *fakeDev {
	return &fakeDev{name: name, mtu: mtu, events: make(chan tun.Event, 8), done: make(chan struct{})}
}

func (d *fakeDev) File() *os.File           { return nil }
func (d *fakeDev) Events() <-chan tun.Event { return d.events }
func (d *fakeDev) BatchSize() int           { return 1 }
func (d *fakeDev) MTU() (int, error)        { return d.mtu, nil }
func (d *fakeDev) Name() (string, error)    { return d.name, nil }
func (d *fakeDev) Write(bufs [][]byte, offset int) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, buf := range bufs {
		d.written = append(d.written, bytes.Clone(buf[offset:]))
	}
	return len(bufs), nil
}

func (d *fakeDev) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if d.packets == nil {
		<-d.done
		return 0, os.ErrClosed
	}
	select {
	case <-d.done:
		return 0, os.ErrClosed
	default:
	}
	select {
	case <-d.done:
		return 0, os.ErrClosed
	case packet := <-d.packets:
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	}
}

// wrote is what Write was given since it was asked last.
func (d *fakeDev) wrote() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	written := d.written
	d.written = nil
	return written
}

// Close is as the adapters of package device are: a second close says
// nothing, for nothing is left to close. WireGuard closes the adapter
// when it closes, and the engine closes it again.
func (d *fakeDev) Close() error {
	if d.closed.Swap(true) {
		return nil
	}
	close(d.done)
	close(d.events)
	return nil
}

func (d *fakeDev) isClosed() bool { return d.closed.Load() }

// fakeTransport is a transport of the test: what the WireGuard transport
// does, without WireGuard. It notes what it was given, fails where the
// test says, and can stop by itself, as WireGuard does when it cannot
// read the adapter any more.
type fakeTransport struct {
	key  key.Private
	port uint16 // what it was made with
	done chan struct{}

	mu        sync.Mutex
	dev       tun.Device
	peers     []transport.Peer
	sets      [][]transport.Peer // what SetPeers was given, in order
	startErr  error
	peersErr  error
	failSets  map[int]error                   // which SetPeers fails, counted from 1
	handshake map[string]transport.PeerStatus // what Status says beyond the configured
	closes    int
	closed    bool
	// closeCalls is how often the engine called Close.
	closeCalls int
	stopped    error // why it stopped by itself
}

// Start hands the adapter over (see the Transport interface): when it
// fails, the adapter is closed before the error returns.
func (tr *fakeTransport) Start(dev tun.Device) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.startErr != nil {
		tr.closes++
		tr.closed = true
		dev.Close()
		return tr.startErr
	}
	tr.dev = dev
	return nil
}

func (tr *fakeTransport) SetPeers(_ context.Context,
	peers []transport.Peer) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.peersErr != nil {
		return tr.peersErr
	}
	if err, ok := tr.failSets[len(tr.sets)+1]; ok {
		return err
	}
	tr.sets = append(tr.sets, slices.Clone(peers))
	tr.peers = slices.Clone(peers)
	return nil
}

func (tr *fakeTransport) Status() transport.Status {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	st := transport.Status{Port: tr.port, Peers: []transport.PeerStatus{}}
	if tr.dev == nil {
		st.Port = 0 // not running
	}
	for _, p := range tr.peers {
		ps := transport.PeerStatus{PublicKey: p.PublicKey, Endpoint: p.Endpoint}
		if more, ok := tr.handshake[p.PublicKey]; ok {
			ps = more
			ps.PublicKey = p.PublicKey
		}
		st.Peers = append(st.Peers, ps)
	}
	st.Err = tr.stopped
	return st
}

func (tr *fakeTransport) Done() <-chan struct{} { return tr.done }

// Close does what the WireGuard transport does: it stops, and it closes
// the adapter with it. A second close is nothing.
func (tr *fakeTransport) Close() error {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.closeCalls++
	if tr.closed {
		return nil
	}
	tr.closed = true
	tr.closeLocked()
	return nil
}

func (tr *fakeTransport) closeLocked() {
	close(tr.done)
	if tr.dev != nil {
		tr.dev.Close() // nil: a second close of the adapter says nothing
		tr.dev = nil
	}
	tr.peers = nil
}

// stopByItself is what WireGuard does when it cannot read the adapter: it
// closes, with the adapter, and says why. After that it is closed for
// good, as a WireGuard device is.
func (tr *fakeTransport) stopByItself(reason error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.closed {
		return
	}
	tr.closes++
	tr.closed = true
	tr.stopped = reason
	tr.closeLocked()
}

func (tr *fakeTransport) isClosed() bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.closed
}

// closeCount is how often the engine called Close.
func (tr *fakeTransport) closeCount() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.closeCalls
}

func (tr *fakeTransport) setCount() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return len(tr.sets)
}

func (tr *fakeTransport) lastSet() []transport.Peer {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.sets) == 0 {
		return nil
	}
	return tr.sets[len(tr.sets)-1]
}

// fakeFirewall is what lets the UDP port of a hub through, what takes the
// rule away for a client, and what lets what arrives on the tunnel come in,
// in a test.
type fakeFirewall struct {
	mu        sync.Mutex
	ports     []uint16
	tcpPorts  []uint16 // the ports of AllowHubTCP
	removals  int
	err       error // what AllowHub gives
	removeErr error // what RemoveRule gives
	adapters  []string
	tunnelErr error  // what AllowTunnel gives
	onTunnel  func() // called by AllowTunnel before it answers
	// gone is how often the rule of the tunnel was taken away, and
	// goneRefused what RemoveTunnelRule gives.
	gone        int
	goneRefused error
}

func (f *fakeFirewall) AllowHub(port uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ports = append(f.ports, port)
	return f.err
}

func (f *fakeFirewall) AllowHubTCP(port uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tcpPorts = append(f.tcpPorts, port)
	return f.err
}

func (f *fakeFirewall) AllowTunnel(adapter string) error {
	f.mu.Lock()
	f.adapters = append(f.adapters, adapter)
	f.mu.Unlock()
	if f.onTunnel != nil {
		f.onTunnel()
	}
	return f.tunnelErr
}

func (f *fakeFirewall) RemoveRule() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removals++
	return f.removeErr
}

func (f *fakeFirewall) RemoveTunnelRule() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gone++
	return f.goneRefused
}

// tunnelGone is how often the rule of the tunnel was taken away.
func (f *fakeFirewall) tunnelGone() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gone
}

func (f *fakeFirewall) asked() []uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ports)
}

// tunnels is the adapters the rule of the tunnel was asked for.
func (f *fakeFirewall) tunnels() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.adapters)
}

// removed is how often the rule was taken away.
func (f *fakeFirewall) removed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.removals
}

// fakeNet is the network configuration of the test. It records what it
// was asked.
type fakeNet struct {
	mu       sync.Mutex
	applied  []netcfg.Config
	resets   []netcfg.Config
	applyErr error
	resetErr error
	// waits makes Apply end only when its context ends, as the network
	// configuration of Windows does after a boot. started is closed when
	// Apply was called; applyCtx is then what Apply saw of its context.
	waits    bool
	started  chan struct{}
	applyCtx error
}

func (n *fakeNet) Apply(ctx context.Context, _ tun.Device,
	cfg netcfg.Config) error {
	n.mu.Lock()
	n.applied = append(n.applied, cfg)
	waits, err := n.waits, n.applyErr
	if n.started != nil {
		close(n.started)
		n.started = nil
	}
	n.mu.Unlock()
	if waits {
		<-ctx.Done()
		n.mu.Lock()
		n.applyCtx = ctx.Err()
		n.mu.Unlock()
		return ctx.Err()
	}
	return err
}

// applySaw returns what Apply saw of its context.
func (n *fakeNet) applySaw() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.applyCtx
}

func (n *fakeNet) Reset(_ tun.Device, cfg netcfg.Config) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.resets = append(n.resets, cfg)
	return n.resetErr
}

func (n *fakeNet) calls() (applied, resets int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.applied), len(n.resets)
}

// syncBuffer is a buffer that more than one goroutine can write and read:
// the engine logs from the watcher of a transport while the test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// testEngine is an engine with fakes, and short waits for retries.
type testEngine struct {
	t     testing.TB
	e     *Engine
	store *memStore
	net   *fakeNet
	log   *syncBuffer

	mu       sync.Mutex
	devs     []*fakeDev       // every adapter that was made, in order
	opens    int              // how often Open was called
	fail     int              // let the next so many calls fail
	openErr  error            // what a failing Open gives; nil is a transient error
	block    chan struct{}    // when not nil, Open waits until it is closed
	trs      []*fakeTransport // every transport that was made, in order
	startErr error            // what the next transport gives at Start
	peersErr error            // what the next transport gives at SetPeers

	// wire says that the engine gets the real transport, of package wg.
	// openAdapter makes the adapter: te.open, or for the real transport
	// the channel adapter of WireGuard (tuns keeps them).
	wire        bool
	openAdapter func(name string, mtu int) (tun.Device, error)
	tuns        []*tuntest.ChannelTUN

	// stacks is what the engine gave the stack behind the adapter, for
	// each time it was made: the ID of the adapter and the options
	// (none_test.go). sockets changes the options first; stackErr makes
	// the next one fail.
	stacks   []stackAsk
	sockets  func(*forward.Options)
	stackErr error
}

// stackAsk is what the engine asked for the stack behind the adapter.
type stackAsk struct {
	tunnel  uint64
	options forward.Options
}

// errPermanent is what Open gives when the test says so. e.permanent
// knows it.
var errPermanent = errors.New("permanent")

func newTestEngine(t testing.TB, cfg state.Config) *testEngine {
	t.Helper()
	return newTestEngineCX(t, cfg, CXOptions{})
}

// newTestEngineCX is an engine with the CX manager as cx says (newCXSystem
// of cx_test.go); newTestEngine is one that was told nothing of cx.
func newTestEngineCX(t testing.TB, cfg state.Config, cx CXOptions) *testEngine {
	t.Helper()
	te := &testEngine{
		t:     t,
		store: newMemStore(t, cfg),
		net:   &fakeNet{},
		log:   &syncBuffer{},
	}
	t.Cleanup(func() {
		// What is up goes, and no watcher of a transport is left. The CX
		// manager ends its processes first: on Windows a log that is open
		// keeps its folder from going.
		if err := te.e.cx.Close(); err != nil {
			t.Errorf("closing the CX manager of the test: %v", err)
		}
		te.e.stopAdapter()
		te.e.watchers.Wait()
		if t.Failed() {
			t.Logf("the log of the engine:\n%s", te.log.String())
		}
	})
	te.openAdapter = te.open
	var err error
	te.e, err = New(Options{
		Store:     te.store,
		Open:      te.openByName,
		Network:   te.net,
		Transport: te.makeTransport,
		None:      te.makeStack,
		Logger:    log.New(te.log, "", 0),
		CX:        cx,
	})
	if err != nil {
		t.Fatal(err)
	}
	te.e.startRetry = retryPolicy{budget: 60 * time.Millisecond, min: time.Millisecond, max: 4 * time.Millisecond}
	te.e.apiRetry = retryPolicy{budget: 60 * time.Millisecond, min: time.Millisecond, max: 4 * time.Millisecond}
	te.e.permanent = func(err error) bool { return errors.Is(err, errPermanent) }
	return te
}

func (te *testEngine) openByName(name string, mtu int) (tun.Device, error) {
	return te.openAdapter(name, mtu)
}

// makeTransport is what the engine calls for a transport: the fake, or
// the real one when the test says so.
func (te *testEngine) makeTransport(private key.Private, port uint16) (
	transport.Transport, error) {
	if te.wire {
		return wg.New(wg.Options{PrivateKey: private, Port: port,
			Logf: func(format string, args ...any) {
				fmt.Fprintf(te.log, format+"\n", args...)
			}})
	}
	return te.transport(private, port)
}

// makeStack is what the engine calls for the stack behind the adapter of a
// machine with no transport: the transport of none.go, with the sockets of
// the system and those the test gives.
func (te *testEngine) makeStack(tunnel uint64, o forward.Options) (transport.Transport, error) {
	te.mu.Lock()
	te.stacks = append(te.stacks, stackAsk{tunnel, o})
	sockets, err := te.sockets, te.stackErr
	te.stackErr = nil
	te.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if sockets != nil {
		sockets(&o)
	}
	return newNone(o), nil
}

// newWireEngine is an engine with the real transport of package wg. Its
// adapters are the channel adapters of WireGuard: a packet that the
// transport delivers comes out of Inbound, as the system of a machine gets
// it, and a packet for Outbound goes into the tunnel, as the system gives
// one.
func newWireEngine(t testing.TB, cfg state.Config) *testEngine {
	t.Helper()
	return newWireEngineCX(t, cfg, CXOptions{})
}

func newWireEngineCX(t testing.TB, cfg state.Config, cx CXOptions) *testEngine {
	t.Helper()
	te := newTestEngineCX(t, cfg, cx)
	te.mu.Lock()
	te.wire = true
	te.openAdapter = func(string, int) (tun.Device, error) {
		c := tuntest.NewChannelTUN()
		te.tuns = append(te.tuns, c)
		return c.TUN(), nil
	}
	te.mu.Unlock()
	return te
}

// tunnel is the adapter of the real transport that was made last.
func (te *testEngine) tunnel() *tuntest.ChannelTUN {
	te.mu.Lock()
	defer te.mu.Unlock()
	if len(te.tuns) == 0 {
		te.t.Fatal("no adapter was made")
	}
	return te.tuns[len(te.tuns)-1]
}

func (te *testEngine) transport(private key.Private, port uint16) (transport.Transport, error) {
	te.mu.Lock()
	defer te.mu.Unlock()
	tr := &fakeTransport{key: private, port: port, done: make(chan struct{})}
	tr.startErr, tr.peersErr = te.startErr, te.peersErr
	te.trs = append(te.trs, tr)
	return tr, nil
}

// lastTransport returns the transport that was made last.
func (te *testEngine) lastTransport() *fakeTransport {
	te.mu.Lock()
	defer te.mu.Unlock()
	if len(te.trs) == 0 {
		return nil
	}
	return te.trs[len(te.trs)-1]
}

func (te *testEngine) open(name string, mtu int) (tun.Device, error) {
	te.mu.Lock()
	block := te.block
	failing := te.fail > 0
	if failing {
		te.fail--
	}
	te.opens++
	te.mu.Unlock()
	if block != nil {
		<-block
	}
	if failing {
		if te.openErr != nil {
			return nil, te.openErr
		}
		return nil, errors.New("Windows is not ready yet")
	}
	dev := newFakeDev(name, mtu)
	te.mu.Lock()
	te.devs = append(te.devs, dev)
	te.mu.Unlock()
	return dev, nil
}

// lastDev returns the adapter that was made last.
func (te *testEngine) lastDev() *fakeDev {
	te.mu.Lock()
	defer te.mu.Unlock()
	if len(te.devs) == 0 {
		return nil
	}
	return te.devs[len(te.devs)-1]
}

func (te *testEngine) count() (opens, devs int) {
	te.mu.Lock()
	defer te.mu.Unlock()
	return te.opens, len(te.devs)
}

func downConfig() state.Config {
	c := tunnelConfig()
	c.Up = false
	return c
}

// tunnelConfig is the config of a machine of a tunnel between machines, as
// a new installation had it before version 10: over WireGuard. Since
// M-Fixing (part 1) a new installation has no transport: none_test.go has
// the tests of that.
func tunnelConfig() state.Config {
	c := state.DefaultConfig()
	c.Transport = state.TransportWireGuard
	return c
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestStatusBeforeAnything(t *testing.T) {
	te := newTestEngine(t, downConfig())
	// Nothing was read yet: the status is empty, and says so.
	st := te.e.Status()
	if st.State != api.StateDown || st.Busy || st.Adapter != "" || st.Error != "" ||
		st.Role != "" || st.PublicKey != "" || st.UDPPort != 0 || st.Warning != "" ||
		st.Peers == nil || len(st.Peers) != 0 || st.Filter.Default != "" ||
		st.Filter.Allow == nil || st.Filter.Deny == nil ||
		len(st.Filter.Allow) != 0 || len(st.Filter.Deny) != 0 {
		t.Fatalf("got %+v", st)
	}
}

func TestUpMakesTheAdapterAndDownTakesItAway(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()

	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	opens, devs := te.count()
	if opens != 1 || devs != 1 {
		t.Fatalf("Open was called %d times and made %d adapters, want 1 and 1", opens, devs)
	}
	dev := te.lastDev()
	if dev.name != "tuntap" || dev.mtu != 1420 {
		t.Errorf("the adapter is %q with mtu %d, want \"tuntap\" and 1420", dev.name, dev.mtu)
	}
	applied, resets := te.net.calls()
	if applied != 1 || resets != 0 {
		t.Fatalf("the network was set %d times and reset %d times", applied, resets)
	}
	want := netcfg.Config{
		Address: netip.MustParsePrefix("10.10.0.2/32"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")},
		MTU:     1420,
	}
	if got := te.net.applied[0]; got.Address != want.Address || got.MTU != want.MTU || len(got.Routes) != 1 || got.Routes[0] != want.Routes[0] {
		t.Errorf("the network got %+v, want %+v", got, want)
	}
	if asked := te.store.asked(); len(asked) != 1 || !asked[0] {
		t.Errorf("SetUp was asked for %v, want [true]", asked)
	}
	st := te.e.Status()
	if st.State != api.StateUp || st.Adapter != "tuntap" || st.Address != "10.10.0.2" || st.MTU != 1420 || st.Error != "" {
		t.Errorf("after up the status is %+v", st)
	}

	// "up" again changes nothing.
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if opens, devs = te.count(); opens != 1 || devs != 1 {
		t.Fatalf("the second up made %d adapters in %d tries", devs, opens)
	}

	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if !dev.isClosed() {
		t.Error("the adapter was not closed")
	}
	if applied, resets = te.net.calls(); applied != 1 || resets != 1 {
		t.Errorf("after down the network was set %d times and reset %d times, want 1 and 1", applied, resets)
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true true false]" {
		t.Errorf("SetUp was asked for %v, want [true true false]", asked)
	}
	st = te.e.Status()
	if st.State != api.StateDown || st.Adapter != "" || st.Address != "10.10.0.2" || st.Error != "" {
		t.Errorf("after down the status is %+v: the config stays visible, the adapter is gone", st)
	}

	// "down" again only makes sure of the setting.
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, resets = te.net.calls(); resets != 1 {
		t.Errorf("the second down reset the network %d times in all, want once", resets)
	}
}

func TestUpTakesTheConfigOfTheFile(t *testing.T) {
	// An administrator changed config.json between two "up".
	te := newTestEngine(t, downConfig())
	changed := downConfig()
	changed.Address = netip.MustParseAddr("10.10.0.77")
	changed.MTU = 1300
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.store.cfg = changed
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dev := te.lastDev(); dev.mtu != 1300 || te.net.applied[1].Address.Addr().String() != "10.10.0.77" {
		t.Errorf("the second adapter has mtu %d and address %v; it must use what config.json says now", dev.mtu, te.net.applied[1].Address)
	}
}

func TestUpTriesAgainWhileWindowsIsNotReady(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.fail = 3
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatalf("up did not try again until it worked: %v", err)
	}
	if opens, devs := te.count(); opens != 4 || devs != 1 {
		t.Fatalf("Open was called %d times and made %d adapters, want 4 and 1", opens, devs)
	}
}

func TestUpStopsAtOnceWhenTryingAgainCannotHelp(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.openErr = fmt.Errorf("wintun.dll was not found: %w", errPermanent)
	te.fail = 1 << 30
	begin := time.Now()
	err := te.e.Up(context.Background())
	if err == nil || !errors.Is(err, errPermanent) {
		t.Fatalf("up gave %v", err)
	}
	if opens, _ := te.count(); opens != 1 {
		t.Errorf("Open was called %d times for an error that cannot go away", opens)
	}
	if time.Since(begin) > 500*time.Millisecond {
		t.Errorf("up took %v", time.Since(begin))
	}
}

// TestUpSaysAtOnceWhenThePortIsTaken: a hub whose UDP port another program
// has hears that at once. Trying again cannot help, and after a boot the
// engine would otherwise try for five minutes before it says so.
func TestUpSaysAtOnceWhenThePortIsTaken(t *testing.T) {
	te := newTestEngine(t, hubConfig(false))
	te.startErr = &transport.PortError{Port: hubPort,
		Err: errors.New("listen udp :51820: bind: address already in use")}
	begin := time.Now()
	err := te.e.Up(context.Background())
	var port *transport.PortError
	if err == nil || !errors.As(err, &port) || port.Port != hubPort {
		t.Fatalf("up gave %v, want the error of the UDP port %d", err, hubPort)
	}
	if len(te.trs) != 1 {
		t.Errorf("%d transports were made for a port that another program has, "+
			"want 1: trying again cannot help", len(te.trs))
	}
	// The transport of the failed Start is closed: Close gives back its
	// copy of the private key too.
	if tr := te.lastTransport(); tr == nil || !tr.isClosed() || tr.closeCount() != 1 {
		t.Errorf("the transport of the failed Start was not closed: %+v", tr)
	}
	if time.Since(begin) > 500*time.Millisecond {
		t.Errorf("up took %v", time.Since(begin))
	}
	if st := te.e.Status(); !strings.Contains(st.Error,
		"cannot listen on the UDP port") {
		t.Errorf("the status does not say that the port is taken: %q", st.Error)
	}
}

// TestUpSaysAtOnceWhenThePrivateKeyCannotBeRead: a key that is there and
// cannot be read is never replaced by the server, so trying again cannot
// help. After a boot the engine would otherwise try for five minutes before
// the status says why no tunnel can come up.
func TestUpSaysAtOnceWhenThePrivateKeyCannotBeRead(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.keyErr = errors.New("private.key: it does not hold a private key " +
		"as 64 hex characters")
	// Waits that would show: a second try would take at least 100 ms, and
	// the engine gives up only after two seconds.
	te.e.apiRetry = retryPolicy{budget: 2 * time.Second,
		min: 100 * time.Millisecond, max: time.Second}
	begin := time.Now()
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "reading the private key") ||
		!strings.Contains(err.Error(), "64 hex") {
		t.Fatalf("up gave %v", err)
	}
	if asked := te.store.askedKey(); asked != 1 {
		t.Errorf("the private key was read %d times; trying again cannot help, "+
			"want 1", asked)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made %d times although there is no key", opens)
	}
	if time.Since(begin) > 500*time.Millisecond {
		t.Errorf("up took %v", time.Since(begin))
	}
}

func TestUpGivesUpAfterItsBudget(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.fail = 1 << 30
	err := te.e.Up(context.Background())
	if err == nil {
		t.Fatal("up worked although the adapter cannot be made")
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]: the setting is as it was", asked)
	}
	st := te.e.Status()
	if st.State != api.StateDown || st.Error == "" {
		t.Errorf("after the failed up the status is %+v", st)
	}
}

func TestUpKeepsTheSettingWhenItSaidUpAlready(t *testing.T) {
	// After a boot: config.json says "up", and Windows does not let the
	// adapter through. The setting must stay "up", so that the next
	// start tries again.
	te := newTestEngine(t, tunnelConfig())
	te.fail = 1 << 30
	if err := te.e.Up(context.Background()); err == nil {
		t.Fatal("up worked although the adapter cannot be made")
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true]" {
		t.Errorf("SetUp was asked for %v, want [true]: the setting is not turned off", asked)
	}
}

func TestUpEndsWithTheContext(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.fail = 1 << 30
	te.e.apiRetry = retryPolicy{budget: time.Hour, min: time.Hour, max: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.e.Up(ctx) }()
	waitFor(t, "the first try", func() bool { opens, _ := te.count(); return opens == 1 })
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("up worked although the adapter cannot be made")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("up did not end when the context ended")
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
}

func TestUpRemovesTheAdapterWhenTheAddressCannotBeSet(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.net.applyErr = errors.New("setting the address: the address is in use")
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the address is in use") {
		t.Fatalf("up gave %v", err)
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Error("the adapter is still there although its address could not be set")
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Error == "" {
		t.Errorf("the status is %+v", st)
	}
}

func TestUpWithAConfigThatCannotBeUsed(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.loadErr = fmt.Errorf("%s: %w", state.ConfigFile, errors.Join(state.ErrInvalid, errors.New("it has version 3")))
	err := te.e.Up(context.Background())
	if !errors.Is(err, state.ErrInvalid) {
		t.Fatalf("up gave %v", err)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made although the config cannot be used")
	}
	if asked := te.store.asked(); len(asked) != 0 {
		t.Errorf("SetUp was asked for %v; nothing must be saved", asked)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Address != "" || !strings.Contains(st.Error, "version 3") {
		t.Errorf("the status is %+v", st)
	}
}

func TestUpWhenTheSettingCannotBeSaved(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.setErr = errors.New("the disk is full")
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the disk is full") {
		t.Fatalf("up gave %v", err)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made although the setting could not be saved")
	}
}

func TestFailedUpKeepsTheRunningAdapter(t *testing.T) {
	for _, operation := range []string{"load", "save"} {
		t.Run(operation, func(t *testing.T) {
			te := newTestEngine(t, downConfig())
			if err := te.e.Up(context.Background()); err != nil {
				t.Fatal(err)
			}
			dev := te.lastDev()
			applied := te.e.Status()
			wantErr := errors.New("config unavailable")
			te.store.cfg.Address = netip.MustParseAddr("10.10.0.77")
			switch operation {
			case "load":
				te.store.loadErr = wantErr
			case "save":
				te.store.setErr = wantErr
			}
			if err := te.e.Up(context.Background()); !errors.Is(err, wantErr) {
				t.Fatalf("up gave %v, want %v", err, wantErr)
			}
			if st := te.e.Status(); st.State != api.StateUp ||
				st.Address != applied.Address || !strings.Contains(st.Error, wantErr.Error()) {
				t.Errorf("up lost the applied state: %+v", st)
			}
			te.store.loadErr, te.store.setErr = nil, nil
			if err := te.e.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !dev.isClosed() {
				t.Error("down did not close the original adapter")
			}
		})
	}
}

func TestDownWhenTheSettingCannotBeSaved(t *testing.T) {
	te := newTestEngine(t, downConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.store.setErr = errors.New("the disk is full")
	err := te.e.Down(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the disk is full") {
		t.Fatalf("down gave %v", err)
	}
	if st := te.e.Status(); st.State != api.StateDown {
		t.Errorf("the adapter is still up although down was asked: %+v", st)
	}
	if st := te.e.Status(); !strings.Contains(st.Error, "the disk is full") {
		t.Errorf("the status does not say that the setting could not be saved: %+v", st)
	}
}

func TestDownErrorsAreNotDropped(t *testing.T) {
	te := newTestEngine(t, downConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.net.resetErr = errors.New("the route is gone already")
	err := te.e.Down(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the route is gone already") {
		t.Fatalf("down gave %v", err)
	}
	if !te.lastDev().isClosed() {
		t.Error("the adapter was not closed because the network could not be reset")
	}
}

func TestDownEndsAnUpThatWaitsForWindows(t *testing.T) {
	// After a boot, an "up" can wait for minutes. "down" must not wait
	// that long.
	te := newTestEngine(t, tunnelConfig())
	te.fail = 1 << 30
	te.e.apiRetry = retryPolicy{budget: time.Hour, min: time.Hour, max: time.Hour}
	upDone := make(chan error, 1)
	go func() { upDone <- te.e.Up(context.Background()) }()
	waitFor(t, "the first try", func() bool { opens, _ := te.count(); return opens == 1 })

	downDone := make(chan error, 1)
	go func() { downDone <- te.e.Down(context.Background()) }()
	select {
	case err := <-downDone:
		if err != nil {
			t.Fatalf("down gave %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("down waited for the up")
	}
	select {
	case <-upDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the up is still running")
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Busy {
		t.Errorf("the status is %+v", st)
	}
}

func TestUpAndDownAtOnceKeepOneAdapter(t *testing.T) {
	// More requests at the same time: one adapter, and no race.
	te := newTestEngine(t, downConfig())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				te.e.Up(context.Background())
			} else {
				te.e.Down(context.Background())
			}
			te.e.Status()
		}(i)
	}
	wg.Wait()
	// Either one adapter is open and the status says "up", or none is
	// and it says "down".
	open := 0
	for _, dev := range te.devs {
		if !dev.isClosed() {
			open++
		}
	}
	up := te.e.Status().State == api.StateUp
	if (open == 1) != up {
		t.Errorf("%d adapters are open and the status says up=%v", open, up)
	}
}

func TestRunBringsTheAdapterUpAsConfigSays(t *testing.T) {
	te := newTestEngine(t, tunnelConfig())
	client := runEngine(t, te)

	waitFor(t, "the adapter", func() bool { return te.e.Status().State == api.StateUp })
	st := statusOf(t, client)
	if st.State != api.StateUp || st.Adapter != "tuntap" || st.Version == "" {
		t.Errorf("the API says %+v", st)
	}
}

// TestTheLogSaysWhenTheAdapterIsUpAfterTheStart: after a boot the log said
// that the adapter was being brought up, and then nothing, although the
// adapter came up (R2-05). It says now when the tunnel began to work, also
// when the start had to try again, as after a boot.
func TestTheLogSaysWhenTheAdapterIsUpAfterTheStart(t *testing.T) {
	te := newTestEngine(t, tunnelConfig())
	te.fail = 2
	runEngine(t, te)

	waitFor(t, "the adapter", func() bool { return te.e.Status().State == api.StateUp })
	want := `the adapter "tuntap" is up (address 10.10.0.2, routes ` +
		`[10.10.0.0/24], mtu 1420)`
	got := te.log.String()
	if strings.Count(got, want) != 1 {
		t.Errorf("the log says %d times that the adapter is up, want once:\n%s",
			strings.Count(got, want), got)
	}
	if !strings.Contains(got, "trying again in") {
		t.Errorf("the test did not make the start try again:\n%s", got)
	}
}

func TestRunKeepsTheAdapterDownAsConfigSays(t *testing.T) {
	te := newTestEngine(t, downConfig())
	runEngine(t, te)

	// The start has read the config when the status shows it.
	waitFor(t, "the config", func() bool { return te.e.Status().MTU == 1420 })
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made although config.json says down")
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Address != "10.10.0.2" {
		t.Errorf("the status is %+v", st)
	}
	if asked := te.store.asked(); len(asked) != 0 {
		t.Errorf("SetUp was asked for %v; the start must not save when the adapter is down", asked)
	}
}

func TestRunKeepsTheAdapterWhenTheConfigCannotBeUsed(t *testing.T) {
	te := newTestEngine(t, tunnelConfig())
	te.store.loadErr = errors.New("config.json: invalid config: it has version 3")
	runEngine(t, te)

	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	st := te.e.Status()
	if st.State != api.StateDown || !strings.Contains(st.Error, "version 3") || st.Address != "" {
		t.Errorf("the status is %+v", st)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made although the config cannot be used")
	}
}

// TestStatusReadsConfigJSONAgainWhenItCouldNotBeRead: the server started
// with a config.json that could not be read, and an administrator
// corrects it while the server runs. Every status reads the file again:
// while it is still wrong the error says what is wrong now, and once it
// can be read the status shows what it holds. The adapter stays down,
// also when the file says it should be up: "up" brings it up.
func TestStatusReadsConfigJSONAgainWhenItCouldNotBeRead(t *testing.T) {
	cfg := downConfig()
	te := newTestEngine(t, cfg)
	te.store.loadErr = errors.New("config.json: invalid config: it has version 3")
	runEngine(t, te)

	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	// Still wrong, in another way: the status says that, and not what
	// was wrong at the start.
	te.store.mu.Lock()
	te.store.loadErr = errors.New("config.json: unexpected end of JSON input")
	te.store.mu.Unlock()
	st := te.e.Status()
	if st.State != api.StateDown || st.Error != "config.json: unexpected end of JSON input" ||
		st.Address != "" {
		t.Fatalf("while the file is still wrong the status is %+v", st)
	}

	// Corrected, and saying the adapter should be up.
	fixed := cfg
	fixed.Up = true
	te.store.mu.Lock()
	te.store.cfg, te.store.loadErr = fixed, nil
	te.store.mu.Unlock()
	st = te.e.Status()
	if st.State != api.StateDown || st.Error != "" || st.Address != "10.10.0.2" ||
		st.Role != "client" || st.MTU != 1420 || st.Busy {
		t.Errorf("after the file was corrected the status is %+v", st)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("%d adapters were made by a status", opens)
	}
	if asked := te.store.asked(); len(asked) != 0 {
		t.Errorf("SetUp was asked for %v; a status must not save", asked)
	}
	if got := te.log.String(); strings.Count(got, "are read again") != 1 ||
		!strings.Contains(got, "the adapter is down: \"up\" brings it up") {
		t.Errorf("the log does not say once that the file was read again:\n%s", got)
	}
	// "up" brings the adapter up with what the file holds.
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.State != api.StateUp || st.Address != "10.10.0.2" {
		t.Errorf("after \"up\" the status is %+v", st)
	}

	// The file is not read again from now on: an edit by hand applies as
	// it always did, at "down" and "up", or at the next start.
	te.store.mu.Lock()
	te.store.loadErr = errors.New("config.json: broken by hand after that")
	te.store.mu.Unlock()
	if st := te.e.Status(); st.State != api.StateUp || st.Error != "" {
		t.Errorf("a status read config.json again after it was read: %+v", st)
	}
}

// TestStatusReadsThePrivateKeyAgainWhenItCouldNotBeRead: as for
// config.json. Once the key can be read, the status has the public key.
func TestStatusReadsThePrivateKeyAgainWhenItCouldNotBeRead(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.keyErr = errors.New("private.key: this is not a key")
	runEngine(t, te)

	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	if st := te.e.Status(); st.PublicKey != "" {
		t.Fatalf("the status has the key %s although it cannot be read", st.PublicKey)
	}
	te.store.mu.Lock()
	te.store.keyErr = nil
	te.store.mu.Unlock()
	st := te.e.Status()
	if st.PublicKey != te.store.privateKey().Public().String() || st.Error != "" {
		t.Errorf("after the key could be read the status is %+v", st)
	}
}

// TestTheCXInstancesOfACorrectedConfigJSONAreGivenToTheManager: the server
// started with a config.json that could not be read, so the manager has
// no instance. When the file is read again, the instances are given to
// the manager, and those with autostart are started, as at the start.
func TestTheCXInstancesOfACorrectedConfigJSONAreGivenToTheManager(t *testing.T) {
	cfg := downConfig()
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("second", "b.cx", func(i *state.CXInstance) { i.Autostart = true }),
		cxInstance("manual", "c.cx"),
	}
	cx, system := newCXSystem(t, "b.cx", "c.cx")
	te := newTestEngineCX(t, cfg, cx)
	te.store.loadErr = errors.New("config.json: invalid config: it has version 3")
	runEngine(t, te)

	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	if got := namesOfCX(te.e.CXList()); len(got) != 0 {
		t.Fatalf("the manager has %q although config.json could not be read", got)
	}
	if started := system.started(); started != 0 {
		t.Fatalf("%d processes were started", started)
	}

	te.store.mu.Lock()
	te.store.loadErr = nil
	te.store.mu.Unlock()
	te.e.Status()
	if got := namesOfCX(te.e.CXList()); !slices.Equal(got, []string{"manual", "second"}) {
		t.Errorf("after the file was read again the instances are %q", got)
	}
	if started := system.started(); started != 1 {
		t.Errorf("%d processes were started, want the one with autostart", started)
	}
}

// TestAStatusDoesNotWaitForAChangeThatReadsTheFile: while a change holds
// the engine and reads config.json, a status answers at once, with what it
// had. The next status reads the file again.
func TestAStatusDoesNotWaitForAChangeThatReadsTheFile(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.loadErr = errors.New("config.json: invalid config: it has version 3")
	runEngine(t, te)

	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	te.store.mu.Lock()
	te.store.loadErr = nil
	te.store.mu.Unlock()
	// From here every Load of the engine waits until the test lets it go.
	entered, release := make(chan struct{}), make(chan struct{})
	te.e.opts.Store = &slowStore{StateStore: te.store, entered: entered, release: release}

	upDone := make(chan error, 1)
	go func() { upDone <- te.e.Up(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("\"up\" did not read config.json")
	}

	answered := make(chan api.Status, 1)
	go func() { answered <- te.e.Status() }()
	select {
	case st := <-answered:
		if st.Error != "config.json: invalid config: it has version 3" {
			t.Errorf("while \"up\" reads the file the status is %+v", st)
		}
	case <-time.After(time.Second):
		t.Fatal("the status waited for the \"up\"")
	}

	close(release)
	if err := <-upDone; err != nil {
		t.Fatal(err)
	}
	te.e.opts.Store = te.store
	if st := te.e.Status(); st.State != api.StateUp || st.Error != "" {
		t.Errorf("after the \"up\" the status is %+v", st)
	}
}

// slowStore is the store of a test whose Load says that it was asked, and
// then waits until release is closed.
type slowStore struct {
	StateStore
	entered chan struct{}
	release chan struct{}
}

func (s *slowStore) Load() (state.Config, error) {
	close(s.entered)
	<-s.release
	return s.StateStore.Load()
}

// runEngine starts Run with a listener and returns a client for the API.
// The engine stops when the test ends.
func runEngine(t *testing.T, te *testEngine) *api.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.e.Run(ctx, ln) }()
	d := &net.Dialer{}
	client := api.NewClient(func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run gave %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not return when the context ended")
		}
		client.Close()
	})
	return client
}

func statusOf(t *testing.T, c *api.Client) api.Status {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestRunTakesTheAdapterAwayWhenTheServerStops(t *testing.T) {
	// The setting in config.json stays "up": after a reboot the adapter
	// is back.
	te := newTestEngine(t, tunnelConfig())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.e.Run(ctx, ln) }()
	waitFor(t, "the adapter", func() bool { return te.e.Status().State == api.StateUp })
	dev := te.lastDev()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run gave %v when the context ended", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return when the context ended")
	}
	if !dev.isClosed() {
		t.Error("the adapter is still there after Run returned")
	}
	if _, resets := te.net.calls(); resets != 1 {
		t.Errorf("the network was reset %d times, want once before the adapter closed", resets)
	}
	if !te.store.cfg.Up {
		t.Error("the stop of the server turned the setting off")
	}
	if asked := te.store.asked(); len(asked) != 0 {
		t.Errorf("SetUp was asked for %v; startup and shutdown must not save", asked)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Busy {
		t.Errorf("after Run returned the status is %+v", st)
	}
}

func TestRunReturnsWhenTheListenerFails(t *testing.T) {
	te := newTestEngine(t, tunnelConfig())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- te.e.Run(context.Background(), ln) }()
	waitFor(t, "the adapter", func() bool { return te.e.Status().State == api.StateUp })

	ln.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned nil although the listener stopped")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return when the listener stopped")
	}
	if !te.lastDev().isClosed() {
		t.Error("the adapter is still there after Run returned")
	}
	if te.e.Status().State != api.StateDown {
		t.Errorf("the status is %+v after Run returned", te.e.Status())
	}
	if !te.store.cfg.Up {
		t.Error("the setting in config.json was turned off by the stop of the server")
	}
}

func TestAPIThroughTheEngine(t *testing.T) {
	te := newTestEngine(t, downConfig())
	client := runEngine(t, te)
	ctx := context.Background()

	st := statusOf(t, client)
	if st.State != api.StateDown {
		t.Fatalf("the status is %+v", st)
	}
	st, err := client.Up(ctx)
	if err != nil || st.State != api.StateUp {
		t.Fatalf("up through the API: %+v, %v", st, err)
	}
	if !te.store.cfg.Up {
		t.Error("up through the API did not save the setting")
	}
	st, err = client.Down(ctx)
	if err != nil || st.State != api.StateDown {
		t.Fatalf("down through the API: %+v, %v", st, err)
	}
	if te.store.cfg.Up {
		t.Error("down through the API did not save the setting")
	}
}

func TestAPIAnswersWhileAnUpWaitsForWindows(t *testing.T) {
	te := newTestEngine(t, tunnelConfig())
	te.fail = 1 << 30
	te.e.startRetry = retryPolicy{budget: time.Hour, min: time.Hour, max: time.Hour}
	client := runEngine(t, te)

	waitFor(t, "the first try", func() bool { opens, _ := te.count(); return opens == 1 })
	st := statusOf(t, client)
	if st.State != api.StateDown || !st.Busy {
		t.Errorf("while the up waits, the status is %+v", st)
	}
}

func TestNewNeedsAStore(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without a store worked")
	}
}

func TestUpAndDownWhileTheStartReadsTheConfig(t *testing.T) {
	// "up" and "down" must not race with the start, which reads the
	// config in its own goroutine. The race detector sees it.
	for i := 0; i < 20; i++ {
		te := newTestEngine(t, downConfig())
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- te.e.Run(ctx, ln) }()
		var wg sync.WaitGroup
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func(up bool) {
				defer wg.Done()
				if up {
					te.e.Up(context.Background())
				} else {
					te.e.Down(context.Background())
				}
				te.e.Status()
			}(j%2 == 0)
		}
		wg.Wait()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run gave %v", err)
		}
	}
}

func TestUpWhileTheAdapterIsUpKeepsWhatTheAdapterHas(t *testing.T) {
	// An administrator edits config.json while the adapter is up and
	// runs "up". The adapter is not made again, so status must say what
	// it has, and not what the file says now.
	te := newTestEngine(t, downConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	// With the file as it was, "up" says nothing.
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(te.log.String(), "config.json says something else") {
		t.Errorf("the log says that config.json changed although it did not")
	}

	changed := downConfig()
	changed.Address = netip.MustParseAddr("10.10.0.77")
	changed.MTU = 1300
	te.store.mu.Lock()
	te.store.cfg = changed
	te.store.mu.Unlock()

	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := te.e.Status()
	if st.State != api.StateUp || st.Address != "10.10.0.2" || st.MTU != 1420 {
		t.Errorf("after up the status is %+v; it must say what the adapter has", st)
	}
	if applied, _ := te.net.calls(); applied != 1 {
		t.Errorf("the network was set %d times; an adapter that is up is left alone", applied)
	}
	if _, devs := te.count(); devs != 1 {
		t.Errorf("%d adapters were made, want 1", devs)
	}
	if !strings.Contains(te.log.String(), `"down" and "up" apply it`) {
		t.Errorf("the log does not say how the change is applied:\n%s", te.log.String())
	}

	// "down" and "up" apply the change.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.State != api.StateUp || st.Address != "10.10.0.77" || st.MTU != 1300 {
		t.Errorf("after down and up the status is %+v", st)
	}
}

func TestSameNetwork(t *testing.T) {
	a := tunnelConfig()
	other := tunnelConfig()
	other.Address = netip.MustParseAddr("10.10.0.3")
	routes := tunnelConfig()
	routes.Routes = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	mtu := tunnelConfig()
	mtu.MTU++
	setting := tunnelConfig()
	setting.Up = !setting.Up
	tests := []struct {
		name string
		b    state.Config
		want bool
	}{
		{"the same", a, true},
		{"another address", other, false},
		{"other routes", routes, false},
		{"another mtu", mtu, false},
		// Whether the adapter should be up is not on the adapter.
		{"the up setting", setting, true},
	}
	for _, tt := range tests {
		if got := sameNetwork(a, tt.b); got != tt.want {
			t.Errorf("%s: sameNetwork gives %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestDownEndsTheUpOfTheStart(t *testing.T) {
	// After a boot the start of the server can wait for minutes for
	// Windows. "down" through the API ends that wait.
	te := newTestEngine(t, tunnelConfig())
	te.fail = 1 << 30
	te.e.startRetry = retryPolicy{budget: time.Hour, min: time.Hour, max: time.Hour}
	client := runEngine(t, te)
	waitFor(t, "the first try of the start", func() bool { opens, _ := te.count(); return opens == 1 })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.Down(ctx); err != nil {
		t.Fatalf("down gave %v", err)
	}
	if st := statusOf(t, client); st.State != api.StateDown || st.Busy || st.Error != "" {
		t.Errorf("after down the status is %+v", st)
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[false]" {
		t.Errorf("SetUp was asked for %v, want [false]", asked)
	}
	if cfg, _ := te.store.Load(); cfg.Up {
		t.Error("the setting is still up after down")
	}
	// The "up" of the start was ended on purpose. That is no failure.
	if strings.Contains(te.log.String(), "did not come up") {
		t.Errorf("the log calls the ended start a failure:\n%s", te.log.String())
	}
}

func TestRunEndsAtOnceWhileTheStartWaitsForWindows(t *testing.T) {
	// The server stops while the start still waits for Windows. Run
	// must not wait for the budget of the start, and the setting in
	// config.json must stay as it was.
	te := newTestEngine(t, tunnelConfig())
	te.fail = 1 << 30
	te.e.startRetry = retryPolicy{budget: time.Hour, min: time.Hour, max: time.Hour}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.e.Run(ctx, ln) }()
	waitFor(t, "the first try of the start", func() bool { opens, _ := te.count(); return opens == 1 })

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run gave %v when the context ended", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run waited for the start instead of ending it")
	}
	if asked := te.store.asked(); len(asked) != 0 {
		t.Errorf("SetUp was asked for %v; startup should leave the setting alone", asked)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Busy {
		t.Errorf("after Run the status is %+v", st)
	}
	if strings.Contains(te.log.String(), "did not come up") {
		t.Errorf("the log calls the ended start a failure:\n%s", te.log.String())
	}
}

// TestRunWaitsForTheCallThatMakesTheAdapter: the server stops while the
// start is inside the call that makes the adapter. Such a call cannot be
// ended from outside, as a call into the driver of Windows cannot: it ends
// when it ends. Run returns only once it returned, and what it made is gone
// by then (rule C3). Whether the address is set after the call or the call
// is all there is, makes no difference.
func TestRunWaitsForTheCallThatMakesTheAdapter(t *testing.T) {
	for _, tt := range []struct {
		name string
		// addressEndsWithContext: setting the address and the routes
		// ends at once with the context, as the network configuration
		// of Windows does. Otherwise it goes through.
		addressEndsWithContext bool
	}{
		{name: "the address is set after the call"},
		{name: "the address is not set, the context ended", addressEndsWithContext: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			te := newTestEngine(t, tunnelConfig())
			te.block = make(chan struct{})
			te.net.waits = tt.addressEndsWithContext
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- te.e.Run(ctx, ln) }()
			waitFor(t, "the call that makes the adapter", func() bool {
				opens, _ := te.count()
				return opens == 1
			})

			cancel()
			select {
			case err := <-done:
				t.Fatalf("Run returned (%v) while the adapter was still being made", err)
			case <-time.After(300 * time.Millisecond):
			}
			close(te.block)
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Run gave %v when the context ended", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return after the call ended")
			}
			if dev := te.lastDev(); dev == nil || !dev.isClosed() {
				t.Error("the adapter that the call made is still there after Run returned")
			}
			if st := te.e.Status(); st.State != api.StateDown || st.Busy {
				t.Errorf("after Run the status is %+v", st)
			}
			// The stop of the server changes nothing in config.json.
			if !te.store.cfg.Up {
				t.Error("the stop of the server turned the setting off")
			}
			if asked := te.store.asked(); len(asked) != 0 {
				t.Errorf("SetUp was asked for %v; startup and shutdown must not save", asked)
			}
			if strings.Contains(te.log.String(), "did not come up") {
				t.Errorf("the log calls the ended start a failure:\n%s", te.log.String())
			}
		})
	}
}

func TestUpEndsWhileTheAddressIsBeingSet(t *testing.T) {
	// After a boot, setting the address waits for seconds until Windows
	// is ready. A "down", or the stop of the server, must not wait for
	// that: the wait ends with the context of the "up".
	te := newTestEngine(t, downConfig())
	te.net.waits = true
	started := make(chan struct{}) // closed when the address is being set
	te.net.started = started
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.e.Up(ctx) }()
	<-started

	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("up worked although it was ended")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("up waited for the address instead of ending")
	}
	if te.net.applySaw() == nil {
		t.Error("the network configuration was not told to end")
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Error("the adapter is still there although the up was ended")
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
}

// The tests below are of M2: the transport with the adapter, the private
// key of this machine, and a transport that stops by itself. The peers
// are in peers_test.go.

// aKey is a public key of another machine, made up: 32 bytes of n.
func aKey(n byte) string { return strings.Repeat(fmt.Sprintf("%02x", n), 32) }

// hubKey is the public key of the hub in the tests.
var hubKey = aKey(0x22)

// hubAddress is the address of the hub in the tunnel.
const (
	hubAddress = "10.10.0.1"
	hubPort    = 51820
)

// hexOf is a key as the config has it.
func hexOf(k key.Key) string { return hex.EncodeToString(k[:]) }

// clientConfig is a client at 10.10.0.2 whose one peer is the hub, which
// it reaches at 192.0.2.1:51820.
func clientConfig(up bool) state.Config {
	c := tunnelConfig()
	c.Up = up
	c.Peers = []state.Peer{{PublicKey: hubKey,
		Address:  netip.MustParseAddr(hubAddress),
		Endpoint: "192.0.2.1:51820"}}
	return c
}

// hubConfig is a hub at 10.10.0.1 that listens on 51820, with peers.
func hubConfig(up bool, peers ...state.Peer) state.Config {
	c := tunnelConfig()
	c.Up, c.Role, c.Port = up, state.RoleHub, hubPort
	c.Address = netip.MustParseAddr(hubAddress)
	c.Peers = peers
	return c
}

// sameTransportPeers says whether the transport got exactly these peers.
func sameTransportPeers(got, want []transport.Peer) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		a, b := got[i], want[i]
		if a.PublicKey != b.PublicKey || a.Address != b.Address ||
			a.Endpoint != b.Endpoint || a.Keepalive != b.Keepalive ||
			!slices.Equal(a.AllowedIPs, b.AllowedIPs) {
			return false
		}
	}
	return true
}

// peersOf is what config.json keeps as peers now.
func peersOf(t *testing.T, s *memStore) []state.Peer {
	t.Helper()
	cfg, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Peers
}

// apiCode is the code of the error of a request: 0 when it is no *api.Error.
func apiCode(err error) int {
	var e *api.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

// watchersEnded fails the test when a watcher of a transport is left in
// the engine (rule C3).
func watchersEnded(t *testing.T, e *Engine) {
	t.Helper()
	ended := make(chan struct{})
	go func() {
		e.watchers.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Error("a watcher of a transport is left in the engine")
	}
}

// assertNoPrivateKey fails when the private key k is in any of texts, in
// any form a program may print it (rule C5).
func assertNoPrivateKey(t *testing.T, k key.Private, texts ...string) {
	t.Helper()
	b := k.Bytes()
	for _, form := range []string{hexOf(b), strings.ToUpper(hexOf(b)), b.Base64()} {
		for _, text := range texts {
			if strings.Contains(text, form) {
				t.Errorf("a private key is in what the engine says: %q", text)
			}
		}
	}
}

// TestUpStartsTheTransportWithTheKeyOfThisMachine: the transport is made
// with the private key of this machine, and with no port, as a client. It
// gets the peers as the transport takes them. The status says the public
// key, and the private key is in nothing the engine says (rule C5).
func TestUpStartsTheTransportWithTheKeyOfThisMachine(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	private := te.store.privateKey()
	tr := te.lastTransport()
	if tr.key.Bytes() != private.Bytes() || tr.port != 0 {
		t.Errorf("the transport was made with another key than that of this "+
			"machine, or with the port %d", tr.port)
	}
	// A client reaches everything it routes through the hub, and the hub
	// at its address. It keeps the connection alive: it reaches the hub
	// at an endpoint, as it does behind a translation.
	want := []transport.Peer{{
		PublicKey: hubKey, Address: netip.MustParseAddr(hubAddress),
		Endpoint: "192.0.2.1:51820",
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.10.0.0/24"),
			netip.MustParsePrefix(hubAddress + "/32")},
		Keepalive: 25 * time.Second,
	}}
	if !sameTransportPeers(tr.lastSet(), want) {
		t.Errorf("the transport got %+v, want %+v", tr.lastSet(), want)
	}

	st := te.e.Status()
	wantPeers := []api.PeerStatus{{PublicKey: hubKey,
		Address: hubAddress, Endpoint: "192.0.2.1:51820"}}
	if st.State != api.StateUp || st.Role != "client" || st.UDPPort != 0 ||
		st.PublicKey != private.Public().String() ||
		!samePeers(st.Peers, wantPeers) {
		t.Errorf("the status is %+v, want the role client, the public key of "+
			"this machine and the peer %+v", st, wantPeers[0])
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPrivateKey(t, private, string(data), te.log.String())
}

// TestAHubListensOnItsPortAndItsFirewallRuleIsMade: a hub gets its port
// from config.json. Its peers need no endpoint: it learns where a client
// is when the first packet of the client comes. A peer that has an
// endpoint keeps the connection alive, and may only be its address.
func TestAHubListensOnItsPortAndItsFirewallRuleIsMade(t *testing.T) {
	te := newTestEngine(t, hubConfig(true,
		state.Peer{PublicKey: aKey(1), Address: netip.MustParseAddr("10.10.0.2")},
		state.Peer{PublicKey: aKey(2),
			Address:  netip.MustParseAddr("10.10.0.3"),
			Endpoint: "192.0.2.9:51820"}))
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	if tr.port != hubPort {
		t.Errorf("the transport was made with the port %d, want %d", tr.port, hubPort)
	}
	one := func(addr string) []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix(addr + "/32")}
	}
	want := []transport.Peer{
		{PublicKey: aKey(1), Address: netip.MustParseAddr("10.10.0.2"),
			AllowedIPs: one("10.10.0.2")},
		{PublicKey: aKey(2), Address: netip.MustParseAddr("10.10.0.3"),
			Endpoint: "192.0.2.9:51820", AllowedIPs: one("10.10.0.3"),
			Keepalive: 25 * time.Second},
	}
	if !sameTransportPeers(tr.lastSet(), want) {
		t.Errorf("the transport got %+v, want %+v", tr.lastSet(), want)
	}
	if st := te.e.Status(); st.Role != "hub" || st.UDPPort != hubPort ||
		st.PublicKey != te.store.publicKey().String() || len(st.Peers) != 2 {
		t.Errorf("the status is %+v", st)
	}
	// The firewall rule is made for the port, once.
	if asked := firewall.asked(); !slices.Equal(asked, []uint16{hubPort}) {
		t.Errorf("the firewall was asked for %v, want [%d]", asked, hubPort)
	}
}

// TestAFirewallRuleThatCannotBeMadeIsAWarning: the adapter comes up all
// the same. The status says what went wrong, and so does the log: an
// administrator must see that nobody reaches the hub.
func TestAFirewallRuleThatCannotBeMadeIsAWarning(t *testing.T) {
	te := newTestEngine(t, hubConfig(true))
	firewall := &fakeFirewall{err: errors.New("access is denied")}
	te.e.opts.Firewall = firewall
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatalf("the adapter did not come up because of the firewall rule: %v", err)
	}
	st := te.e.Status()
	for _, want := range []string{"firewall rule", "UDP port 51820", "access is denied"} {
		if !strings.Contains(st.Warning, want) {
			t.Errorf("the warning %q does not say %q", st.Warning, want)
		}
		if !strings.Contains(te.log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, te.log.String())
		}
	}
	// The warning goes with the adapter.
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.Warning != "" {
		t.Errorf("after down the warning is %q", st.Warning)
	}
}

// TestAClientHasNoFirewallRule: a client is not a hub. The server takes
// away the rule of a hub when it comes up, so that no port stays open
// after a machine is made a client.
func TestAClientHasNoFirewallRule(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if asked := firewall.asked(); len(asked) != 0 {
		t.Errorf("the firewall was asked for the ports %v, want none", asked)
	}
	if removed := firewall.removed(); removed != 1 {
		t.Errorf("the rule of a hub was taken away %d times, want once", removed)
	}
	if st := te.e.Status(); st.Warning != "" {
		t.Errorf("a client has the warning %q", st.Warning)
	}
}

// TestAServerThatStartsWithAClientRemovesTheHubRule: the rule is taken
// away at the start, also when config.json says that the adapter stays
// down. A machine that was a hub and is a client now does not keep its
// port open.
func TestAServerThatStartsWithAClientRemovesTheHubRule(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	runEngine(t, te)
	waitFor(t, "the rule of the hub to be taken away", func() bool {
		return firewall.removed() == 1
	})
	if asked := firewall.asked(); len(asked) != 0 {
		t.Errorf("the firewall was asked for the ports %v, want none", asked)
	}
	// The rule of the tunnel is made when the adapter comes up, and the
	// adapter stays down here.
	if asked := firewall.tunnels(); len(asked) != 0 {
		t.Errorf("the rule of the tunnel was asked for %v while the adapter is down, want none", asked)
	}
}

// TestTheRuleOfTheTunnelIsMadeWhenTheAdapterComesUp: on a client as on a
// hub, and only once the adapter is there, since the rule is for the adapter
// by its name. It stays when the adapter goes down, and is made sure of
// again when the adapter comes up (R2-02).
func TestTheRuleOfTheTunnelIsMadeWhenTheAdapterComesUp(t *testing.T) {
	for _, role := range []struct {
		name string
		cfg  state.Config
	}{{"a client", clientConfig(false)}, {"a hub", hubConfig(false)}} {
		t.Run(role.name, func(t *testing.T) {
			te := newTestEngine(t, role.cfg)
			firewall := &fakeFirewall{}
			te.e.opts.Firewall = firewall
			// What the status said of the adapter each time the rule was
			// asked for. Up runs in the goroutine of the test, so this is
			// read after it wrote.
			var adapterWhenAsked []string
			firewall.onTunnel = func() {
				adapterWhenAsked = append(adapterWhenAsked, te.e.Status().Adapter)
			}
			ctx := context.Background()
			if err := te.e.Up(ctx); err != nil {
				t.Fatal(err)
			}
			want := []string{te.e.adapter}
			if asked := firewall.tunnels(); !slices.Equal(asked, want) {
				t.Errorf("the rule of the tunnel was asked for %v, want %v once", asked, want)
			}
			if !slices.Equal(adapterWhenAsked, want) {
				t.Errorf("when the rule was asked for, the status said the adapter "+
					"%q: the adapter must be up then, or the rule is for nothing",
					adapterWhenAsked)
			}

			// Down: the rule stays. Up again: it is made sure of.
			if err := te.e.Down(ctx); err != nil {
				t.Fatal(err)
			}
			if asked := firewall.tunnels(); len(asked) != 1 {
				t.Errorf("after down the rule of the tunnel was asked for %v, want once still", asked)
			}
			if err := te.e.Up(ctx); err != nil {
				t.Fatal(err)
			}
			if asked := firewall.tunnels(); !slices.Equal(asked, []string{te.e.adapter, te.e.adapter}) {
				t.Errorf("after down and up the rule of the tunnel was asked for %v, want twice", asked)
			}
		})
	}
}

// TestARuleOfTheTunnelThatCannotBeMadeIsAWarning: as for the rule of a hub.
// The adapter comes up all the same, and the status says what went wrong: an
// administrator must see that nothing comes in through the tunnel.
func TestARuleOfTheTunnelThatCannotBeMadeIsAWarning(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	firewall := &fakeFirewall{tunnelErr: errors.New("access is denied")}
	te.e.opts.Firewall = firewall
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatalf("the adapter did not come up because of the firewall rule: %v", err)
	}
	st := te.e.Status()
	for _, want := range []string{"firewall rule", `tunnel adapter "tuntap"`, "access is denied"} {
		if !strings.Contains(st.Warning, want) {
			t.Errorf("the warning %q does not say %q", st.Warning, want)
		}
		if !strings.Contains(te.log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, te.log.String())
		}
	}
	// The warning goes with the adapter.
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.Warning != "" {
		t.Errorf("after down the warning is %q", st.Warning)
	}
}

// TestBothRulesThatCannotBeMadeAreOneWarning: the status says both, in one
// line, and in the order in which they are made.
func TestBothRulesThatCannotBeMadeAreOneWarning(t *testing.T) {
	te := newTestEngine(t, hubConfig(false))
	firewall := &fakeFirewall{err: errors.New("the port is refused"),
		tunnelErr: errors.New("the adapter is refused")}
	te.e.opts.Firewall = firewall
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatalf("the adapter did not come up because of the firewall rules: %v", err)
	}
	want := "the firewall rule for the tunnel adapter \"tuntap\" could not be made: " +
		"the adapter is refused; the firewall rule for the UDP port 51820 of the hub " +
		"could not be made: the port is refused"
	if st := te.e.Status(); st.Warning != want {
		t.Errorf("the warning is %q, want %q", st.Warning, want)
	}
}

// TestAFirewallRuleThatCannotBeTakenAwayIsAWarning: the adapter is up,
// the status says that the old rule is still there, and the log says it
// too. An administrator must see that a port of a hub is still open.
func TestAFirewallRuleThatCannotBeTakenAwayIsAWarning(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	firewall := &fakeFirewall{removeErr: errors.New("access is denied")}
	te.e.opts.Firewall = firewall
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatalf("the adapter did not come up because of the firewall rule: %v", err)
	}
	st := te.e.Status()
	for _, want := range []string{"firewall rule", "taken away", "access is denied"} {
		if !strings.Contains(st.Warning, want) {
			t.Errorf("the warning %q does not say %q", st.Warning, want)
		}
		if !strings.Contains(te.log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, te.log.String())
		}
	}
}

func TestDownStopsTheTransportAndClosesTheAdapter(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev, tr := te.lastDev(), te.lastTransport()
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if !tr.isClosed() || !dev.isClosed() {
		t.Errorf("after down the transport is closed: %v, the adapter: %v",
			tr.isClosed(), dev.isClosed())
	}
	if _, resets := te.net.calls(); resets != 1 {
		t.Errorf("the network was reset %d times, want once", resets)
	}
	watchersEnded(t, te.e)
}

// TestUpRemovesTheAdapterWhenTheTransportCannotStart: what was made is
// gone again, and the setting is as it was. WireGuard closes the adapter
// when it closes, so there is no address to take off.
func TestUpRemovesTheAdapterWhenTheTransportCannotStart(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.startErr = errors.New("the driver of the adapter is gone")
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "starting the transport") ||
		!strings.Contains(err.Error(), "driver") {
		t.Fatalf("up gave %v", err)
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Error("the adapter is still there although its transport could not start")
	}
	if !te.lastTransport().isClosed() {
		t.Error("the transport is not closed after it could not start")
	}
	if _, resets := te.net.calls(); resets != 0 {
		t.Errorf("the network was reset %d times; the adapter is gone with the transport", resets)
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
	if st := te.e.Status(); st.State != api.StateDown || !strings.Contains(st.Error, "driver") {
		t.Errorf("the status is %+v", st)
	}
}

// TestUpRemovesTheAdapterWhenThePeersAreRefused: the transport runs
// already, and the adapter has its address. So that is taken off first.
func TestUpRemovesTheAdapterWhenThePeersAreRefused(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	te.peersErr = errors.New(`looking up the name of the endpoint: no such host`)
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "giving the peers to the transport") ||
		!strings.Contains(err.Error(), "no such host") {
		t.Fatalf("up gave %v", err)
	}
	// The engine tried again, as for any "up" that fails, and every try
	// made an adapter and took it away with its address and its routes.
	applied, resets := te.net.calls()
	_, devs := te.count()
	if devs == 0 || applied != devs || resets != devs {
		t.Errorf("%d adapters were made, the network was set %d times and reset %d times",
			devs, applied, resets)
	}
	for _, dev := range te.devs {
		if !dev.isClosed() {
			t.Error("an adapter is still there although its peers were refused")
		}
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
}

// TestUpFailsWhenThePrivateKeyCannotBeRead: no key, no tunnel. No adapter
// is made without a key, and the status says the public key of nothing.
func TestUpFailsWhenThePrivateKeyCannotBeRead(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.keyErr = errors.New("private.key is not a key in 64 hex characters")
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "reading the private key") ||
		!strings.Contains(err.Error(), "64 hex") {
		t.Fatalf("up gave %v", err)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made %d times although there is no key", opens)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.PublicKey != "" ||
		!strings.Contains(st.Error, "private key") {
		t.Errorf("the status is %+v", st)
	}
	// With the key back, up works.
	te.store.keyErr = nil
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatalf("up gave %v with the key back", err)
	}
	if st := te.e.Status(); st.State != api.StateUp ||
		st.PublicKey != te.store.publicKey().String() {
		t.Errorf("the status is %+v", st)
	}
}

// TestUpRefusesAPeerWithThePublicKeyOfThisMachine: such a peer is no
// other machine. It is refused before anything is made, and for good:
// another second does not make another key of this machine.
func TestUpRefusesAPeerWithThePublicKeyOfThisMachine(t *testing.T) {
	te := newTestEngine(t, downConfig())
	cfg := clientConfig(false)
	cfg.Peers[0].PublicKey = te.store.publicKey().String()
	te.store.mu.Lock()
	te.store.cfg = cfg
	te.store.mu.Unlock()
	err := te.e.Up(context.Background())
	if err == nil || !errors.Is(err, state.ErrInvalid) ||
		!strings.Contains(err.Error(), "public key of this machine") {
		t.Fatalf("up gave %v", err)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made %d times for a config that cannot be used", opens)
	}
	if asked := te.store.asked(); fmt.Sprint(asked) != "[true false]" {
		t.Errorf("SetUp was asked for %v, want [true false]", asked)
	}
}

// errReadFailure is why a transport of the test stops by itself: it
// could not read the adapter any more.
var errReadFailure = errors.New(
	"the adapter is no longer there to read from")

// TestATransportThatStoppedByItselfTakesTheAdapterDown: WireGuard closes
// when it cannot read the adapter, and it closes the adapter with it. The
// engine must not go on saying that the adapter is up. The setting says
// "up" still, and "up" makes the adapter again.
func TestATransportThatStoppedByItselfTakesTheAdapterDown(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.e.restartAfter = time.Hour // up for too short a time to come back by itself
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev, tr := te.lastDev(), te.lastTransport()

	tr.stopByItself(errReadFailure)
	// The status says down at once; the engine takes the rest down and
	// logs why a moment later.
	waitFor(t, "the engine to take note", func() bool {
		return strings.Contains(te.log.String(), "tuntap up")
	})
	st := te.e.Status()
	if !strings.Contains(st.Error, "the transport stopped by itself") ||
		!strings.Contains(st.Error, "no longer there") || st.Adapter != "" {
		t.Errorf("the status is %+v", st)
	}
	if !dev.isClosed() {
		t.Error("the adapter is still open after the transport stopped")
	}
	// The address and the routes went with the adapter: nothing is reset.
	if _, resets := te.net.calls(); resets != 0 {
		t.Errorf("the network was reset %d times; the adapter is gone with the transport", resets)
	}
	// Nothing is brought up again.
	if _, devs := te.count(); devs != 1 {
		t.Errorf("%d adapters were made; the engine must not bring the adapter up again", devs)
	}
	// The setting says "up" still: the adapter is back at the next start.
	if cfg, _ := te.store.Load(); !cfg.Up {
		t.Error("the setting was turned off by the transport stopping")
	}
	for _, want := range []string{"the transport stopped by itself", "no longer there"} {
		if !strings.Contains(te.log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, te.log.String())
		}
	}
	// The watcher of the transport that stopped ended (rule C3).
	watchersEnded(t, te.e)

	// "up" makes the adapter again, and the error goes.
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.State != api.StateUp || st.Error != "" ||
		len(te.devs) != 2 || te.lastDev().isClosed() || te.lastTransport() == tr {
		t.Errorf("after up the status is %+v with %d adapters", st, len(te.devs))
	}
}

// TestTheAdapterComesBackWhenTheTransportStoppedAfterAWhile: a transport
// that ran for a while and stopped is most likely to work again, as after
// a boot. The engine brings the adapter up again on its own, with a new
// transport.
func TestTheAdapterComesBackWhenTheTransportStoppedAfterAWhile(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.e.restartAfter = 0
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, old := te.lastDev(), te.lastTransport()
	old.stopByItself(errReadFailure)
	waitFor(t, "the adapter to come back", func() bool {
		_, devs := te.count()
		return devs == 2 && te.e.Status().State == api.StateUp
	})
	if st := te.e.Status(); st.Error != "" {
		t.Errorf("after the adapter came back the status still says %q", st.Error)
	}
	if !first.isClosed() || te.lastDev().isClosed() {
		t.Error("the first adapter is not closed, or the new one is")
	}
	if tr := te.lastTransport(); tr == old || tr.isClosed() {
		t.Error("the transport that stopped was used again")
	}
	// The watcher of the transport that stopped ended; one runs for the
	// new adapter.
	if !strings.Contains(te.log.String(), "bringing the adapter up again") {
		t.Errorf("the log does not say that the adapter is brought up again:\n%s", te.log.String())
	}
}

// TestTheStatusSaysDownAtOnceWhenTheTransportStopped: WireGuard closed
// the adapter, and the engine takes note when it has opMu. Until then the
// status must not say that the adapter is up.
func TestTheStatusSaysDownAtOnceWhenTheTransportStopped(t *testing.T) {
	te := newTestEngine(t, downConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Another change of the adapter holds the engine, as "down" can.
	te.e.opMu.Lock()
	defer te.e.opMu.Unlock()
	te.lastTransport().stopByItself(errReadFailure)
	st := te.e.Status()
	if st.State != api.StateDown ||
		!strings.Contains(st.Error, "the transport stopped by itself") {
		t.Errorf("the status is %+v although the transport stopped", st)
	}
}

// TestRunReturnsAfterATransportStoppedByItself: the watcher of the
// transport is a goroutine of the engine. Run returns only once it ended
// (rule C3), also when the engine was bringing the adapter up again at
// that moment.
func TestRunReturnsAfterATransportStoppedByItself(t *testing.T) {
	for i := 0; i < 10; i++ {
		te := newTestEngine(t, tunnelConfig())
		te.e.restartAfter = 0
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- te.e.Run(ctx, ln) }()
		waitFor(t, "the adapter", func() bool {
			return te.e.Status().State == api.StateUp
		})

		te.lastTransport().stopByItself(errReadFailure)
		// The server stops at once: while the engine brings the adapter
		// up again, or just before, or just after.
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run gave %v when the context ended", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return when the context ended")
		}
		te.mu.Lock()
		devs := slices.Clone(te.devs)
		te.mu.Unlock()
		for _, dev := range devs {
			if !dev.isClosed() {
				t.Error("an adapter is still open after Run returned")
			}
		}
		watchersEnded(t, te.e)
	}
}

// TestRunLeavesTheAdapterThatCameUpBeforeTheServer: an "up" can come
// before the server starts (the API cannot do it, since its socket is
// made in Run: a test or the engine's owner can). The start of the server
// must leave that adapter alone. A second one over it left the first
// behind, with nobody to close it, and Run never returned (rule C3).
func TestRunLeavesTheAdapterThatCameUpBeforeTheServer(t *testing.T) {
	te := newTestEngine(t, tunnelConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev, tr := te.lastDev(), te.lastTransport()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.e.Run(ctx, ln) }()
	d := &net.Dialer{}
	client := api.NewClient(func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer client.Close()
	if st := statusOf(t, client); st.State != api.StateUp {
		t.Errorf("the API says %+v with the adapter that came up before", st)
	}
	// The start of the server saw the adapter and left it. It made no
	// second one.
	waitFor(t, "the start to have looked", func() bool {
		return strings.Contains(te.log.String(), "up already")
	})
	if _, devs := te.count(); devs != 1 {
		t.Errorf("%d adapters were made; the one that is up must be left alone", devs)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run gave %v when the context ended", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return when the context ended")
	}
	if !dev.isClosed() || !tr.isClosed() {
		t.Error("the adapter that came up before the server is still there after Run returned")
	}
}

// TestRunSaysThePublicKeyBeforeAnyUp: the key is made at the first start.
// An administrator reads it before there is any adapter, to give it to
// the hub.
func TestRunSaysThePublicKeyBeforeAnyUp(t *testing.T) {
	te := newTestEngine(t, downConfig())
	client := runEngine(t, te)
	waitFor(t, "the key", func() bool {
		return statusOf(t, client).PublicKey != ""
	})
	st := statusOf(t, client)
	if st.State != api.StateDown || st.PublicKey != te.store.publicKey().String() {
		t.Errorf("the API says %+v", st)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("%d adapters were made although config.json says down", opens)
	}
}

// TestRunSaysWhenThePrivateKeyCannotBeRead: the server starts all the
// same, and the API says why no tunnel can come up.
func TestRunSaysWhenThePrivateKeyCannotBeRead(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.store.keyErr = errors.New("private.key: this is not a key")
	client := runEngine(t, te)
	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	st := statusOf(t, client)
	if st.State != api.StateDown || st.PublicKey != "" ||
		!strings.Contains(st.Error, "this is not a key") {
		t.Errorf("the API says %+v", st)
	}
	if !strings.Contains(te.log.String(), "private key cannot be read") {
		t.Errorf("the log does not say that the key cannot be read:\n%s", te.log.String())
	}
}

// freeUDPPort is a port that nothing listens on at this moment.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("this system gives no UDP socket to test with: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}

// TestTwoEnginesTalkOverWireGuard: two engines with the real transport,
// as two machines are: a hub that listens on a port, and a client that
// reaches it there. A packet that the system of one gives to its tunnel
// comes out of the tunnel of the other, in both directions. Each status
// says that they shook hands, and counts what went over the tunnel.
func TestTwoEnginesTalkOverWireGuard(t *testing.T) {
	// The hub listens on a port nothing else has.
	port := freeUDPPort(t)
	hubCfg := hubConfig(false)
	hubCfg.Port = port
	// This test is of the transport: the lists let everything through.
	// The lists are in lists_test.go.
	hubCfg.Filter.Default = state.DefaultAllow
	hub := newWireEngine(t, hubCfg)
	ctx := context.Background()
	if err := hub.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// The client reaches the hub on this machine, at that port, and
	// knows it by the public key that the hub got at its first start.
	clientCfg := clientConfig(false)
	clientCfg.Filter.Default = state.DefaultAllow
	clientCfg.Peers[0].PublicKey = hub.e.Status().PublicKey
	clientCfg.Peers[0].Endpoint = fmt.Sprintf("127.0.0.1:%d", port)
	client := newWireEngine(t, clientCfg)
	if err := client.e.Up(ctx); err != nil {
		t.Fatal(err)
	}

	// The client is a peer of the hub, added as the CLI adds it.
	err := hub.e.AddPeer(ctx, api.PeerConfig{
		PublicKey: client.e.Status().PublicKey, Address: "10.10.0.2"})
	if err != nil {
		t.Fatalf("adding the client as a peer of the hub: %v", err)
	}

	// From the client to the hub, and back.
	out := tuntest.Ping(netip.MustParseAddr(hubAddress), netip.MustParseAddr("10.10.0.2"))
	client.tunnel().Outbound <- out
	select {
	case got := <-hub.tunnel().Inbound:
		if !bytes.Equal(got, out) {
			t.Fatalf("the hub got another packet than the client sent:\n%x\n%x", got, out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no packet came out of the tunnel at the hub")
	}
	back := tuntest.Ping(netip.MustParseAddr("10.10.0.2"), netip.MustParseAddr(hubAddress))
	hub.tunnel().Outbound <- back
	select {
	case got := <-client.tunnel().Inbound:
		if !bytes.Equal(got, back) {
			t.Fatalf("the client got another packet than the hub sent:\n%x\n%x", got, back)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no packet came out of the tunnel at the client")
	}

	// Each status says what its transport knows of the other.
	shook := func(p api.PeerStatus) bool {
		return p.LastHandshake != "" && p.TxBytes > 0 && p.RxBytes > 0
	}
	waitFor(t, "the handshakes and the counters", func() bool {
		cs, hs := client.e.Status(), hub.e.Status()
		return len(cs.Peers) == 1 && shook(cs.Peers[0]) &&
			len(hs.Peers) == 1 && shook(hs.Peers[0])
	})
	cs, hs := client.e.Status(), hub.e.Status()
	if got := cs.Peers[0]; got.PublicKey != hs.PublicKey ||
		got.Address != hubAddress || got.Endpoint != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Errorf("the client says of its hub %+v", got)
	}
	if got := hs.Peers[0]; got.PublicKey != cs.PublicKey ||
		got.Address != "10.10.0.2" || got.Endpoint == "" {
		t.Errorf("the hub says of its client %+v; it must have learned where the client is", got)
	}
	if hs.UDPPort != port {
		t.Errorf("the hub says it listens on %d, want %d", hs.UDPPort, port)
	}
	for _, p := range []api.PeerStatus{cs.Peers[0], hs.Peers[0]} {
		if _, err := time.Parse(time.RFC3339, p.LastHandshake); err != nil {
			t.Errorf("the time of the last handshake %q is not RFC 3339: %v", p.LastHandshake, err)
		}
	}
	// The private key of either machine is in no status and no log
	// (rule C5).
	for _, te := range []*testEngine{hub, client} {
		data, err := json.Marshal(te.e.Status())
		if err != nil {
			t.Fatal(err)
		}
		assertNoPrivateKey(t, te.store.privateKey(), string(data), te.log.String())
	}
}
