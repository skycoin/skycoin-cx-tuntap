package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/state"
)

// memStore is a config store in memory: what state.Store does, for a test.
type memStore struct {
	mu      sync.Mutex
	cfg     state.Config
	setUps  []bool // what SetUp was asked for, in order
	loadErr error
	setErr  error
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

func (s *memStore) asked() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.setUps...)
}

// fakeDev is an adapter of the test. It records that it was closed.
type fakeDev struct {
	name   string
	mtu    int
	events chan tun.Event
	done   chan struct{}
	closed atomic.Bool
}

func newFakeDev(name string, mtu int) *fakeDev {
	return &fakeDev{name: name, mtu: mtu, events: make(chan tun.Event, 8), done: make(chan struct{})}
}

func (d *fakeDev) File() *os.File                   { return nil }
func (d *fakeDev) Events() <-chan tun.Event         { return d.events }
func (d *fakeDev) BatchSize() int                   { return 1 }
func (d *fakeDev) MTU() (int, error)                { return d.mtu, nil }
func (d *fakeDev) Name() (string, error)            { return d.name, nil }
func (d *fakeDev) Write([][]byte, int) (int, error) { return 0, nil }
func (d *fakeDev) Read([][]byte, []int, int) (int, error) {
	<-d.done
	return 0, os.ErrClosed
}

func (d *fakeDev) Close() error {
	if d.closed.Swap(true) {
		return errors.New("the adapter was closed already")
	}
	close(d.done)
	close(d.events)
	return nil
}

func (d *fakeDev) isClosed() bool { return d.closed.Load() }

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

// testEngine is an engine with fakes, and short waits for retries.
type testEngine struct {
	t     *testing.T
	e     *Engine
	store *memStore
	net   *fakeNet
	log   *bytes.Buffer

	mu      sync.Mutex
	devs    []*fakeDev    // every adapter that was made, in order
	opens   int           // how often Open was called
	fail    int           // let the next so many calls fail
	openErr error         // what a failing Open gives; nil is a transient error
	block   chan struct{} // when not nil, Open waits until it is closed
}

// errPermanent is what Open gives when the test says so. e.permanent
// knows it.
var errPermanent = errors.New("permanent")

func newTestEngine(t *testing.T, cfg state.Config) *testEngine {
	t.Helper()
	te := &testEngine{
		t:     t,
		store: &memStore{cfg: cfg},
		net:   &fakeNet{},
		log:   &bytes.Buffer{},
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the log of the engine:\n%s", te.log.String())
		}
	})
	var err error
	te.e, err = New(Options{
		Store:   te.store,
		Open:    te.open,
		Network: te.net,
		Logger:  log.New(te.log, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	te.e.startRetry = retryPolicy{budget: 60 * time.Millisecond, min: time.Millisecond, max: 4 * time.Millisecond}
	te.e.apiRetry = retryPolicy{budget: 60 * time.Millisecond, min: time.Millisecond, max: 4 * time.Millisecond}
	te.e.permanent = func(err error) bool { return errors.Is(err, errPermanent) }
	return te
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
	c := state.DefaultConfig()
	c.Up = false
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
	if st.State != api.StateDown || st.Busy || st.Adapter != "" || st.Error != "" {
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
	te := newTestEngine(t, state.DefaultConfig())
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
	te.store.loadErr = fmt.Errorf("%s: %w", state.ConfigFile, errors.Join(state.ErrInvalid, errors.New("it has version 2")))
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
	if st := te.e.Status(); st.State != api.StateDown || st.Address != "" || !strings.Contains(st.Error, "version 2") {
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
	te := newTestEngine(t, state.DefaultConfig())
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
	te := newTestEngine(t, state.DefaultConfig())
	client := runEngine(t, te)

	waitFor(t, "the adapter", func() bool { return te.e.Status().State == api.StateUp })
	st := statusOf(t, client)
	if st.State != api.StateUp || st.Adapter != "tuntap" || st.Version == "" {
		t.Errorf("the API says %+v", st)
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
	te := newTestEngine(t, state.DefaultConfig())
	te.store.loadErr = errors.New("config.json: invalid config: it has version 2")
	runEngine(t, te)

	waitFor(t, "the error", func() bool { return te.e.Status().Error != "" })
	st := te.e.Status()
	if st.State != api.StateDown || !strings.Contains(st.Error, "version 2") || st.Address != "" {
		t.Errorf("the status is %+v", st)
	}
	if opens, _ := te.count(); opens != 0 {
		t.Errorf("the adapter was made although the config cannot be used")
	}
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
	te := newTestEngine(t, state.DefaultConfig())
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
	te := newTestEngine(t, state.DefaultConfig())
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
	te := newTestEngine(t, state.DefaultConfig())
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
	a := state.DefaultConfig()
	other := state.DefaultConfig()
	other.Address = netip.MustParseAddr("10.10.0.3")
	routes := state.DefaultConfig()
	routes.Routes = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	mtu := state.DefaultConfig()
	mtu.MTU++
	setting := state.DefaultConfig()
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
	te := newTestEngine(t, state.DefaultConfig())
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
	te := newTestEngine(t, state.DefaultConfig())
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
			te := newTestEngine(t, state.DefaultConfig())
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
