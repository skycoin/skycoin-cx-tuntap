package engine

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/svc"
	"github.com/skycoin/tuntap/internal/transport"
)

// The events of the CX programs (docs/design/CX-and-the-tunnel.md,
// section 4).

// allKinds are the three kinds, as the manager gives them.
var allKinds = []string{cxmgr.EventTunnel, cxmgr.EventPeers, cxmgr.EventConns}

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, len(list))
	for n, a := range list {
		out[n] = netip.MustParseAddr(a)
	}
	return out
}

// linesOf are the lines of the events, with the kind in front.
func linesOf(events []cxmgr.Event) []string {
	out := make([]string, len(events))
	for n, e := range events {
		out[n] = e.Kind + ": " + e.Line
	}
	return out
}

// TestEventLinesSayHowThingsAreAndWhatChanged: the lines a program reads
// first say the tunnel and the peers that are online, and no connection;
// the lines after say what is different, for each kind that was looked at
// both times.
func TestEventLinesSayHowThingsAreAndWhatChanged(t *testing.T) {
	a := "allow in tcp 10.10.0.2 51691 10.10.0.1 7007"
	b := "allow out tcp 10.10.0.1 7007 10.10.0.2 51691"
	c := "deny in udp 10.10.0.3 53 10.10.0.1 53"
	tests := []struct {
		name          string
		before, now   picture
		state, change []string
	}{
		{
			name: "the first look",
			now: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2", "10.10.0.3"), conns: []string{a, b}},
			state: []string{"tunnel: event tunnel up",
				"peers: event peer online 10.10.0.2", "peers: event peer online 10.10.0.3"},
		},
		{
			name: "nothing is different",
			before: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2"), conns: []string{a}},
			now: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2"), conns: []string{a}},
			state: []string{"tunnel: event tunnel up", "peers: event peer online 10.10.0.2"},
		},
		{
			name: "a peer went and one came, a connection left and one is new",
			before: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2", "10.10.0.3"), conns: []string{a, b}},
			now: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.3", "10.10.0.4"), conns: []string{b, c}},
			state: []string{"tunnel: event tunnel up",
				"peers: event peer online 10.10.0.3", "peers: event peer online 10.10.0.4"},
			change: []string{"peers: event peer offline 10.10.0.2",
				"peers: event peer online 10.10.0.4",
				"conns: event conn close " + a, "conns: event conn open " + c},
		},
		{
			name: "the tunnel went down, and all with it",
			before: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2"), conns: []string{a}},
			now:   picture{kinds: allKinds},
			state: []string{"tunnel: event tunnel down"},
			change: []string{"tunnel: event tunnel down",
				"peers: event peer offline 10.10.0.2", "conns: event conn close " + a},
		},
		{
			name:   "a kind that was not looked at before has no change",
			before: picture{kinds: []string{cxmgr.EventTunnel}},
			now: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2"), conns: []string{a}},
			state:  []string{"tunnel: event tunnel up", "peers: event peer online 10.10.0.2"},
			change: []string{"tunnel: event tunnel up"},
		},
		{
			name: "a kind that is not looked at now says nothing",
			before: picture{kinds: allKinds, up: true,
				online: addrs("10.10.0.2"), conns: []string{a}},
			now:    picture{kinds: []string{cxmgr.EventPeers}, up: true},
			state:  nil,
			change: []string{"peers: event peer offline 10.10.0.2"},
		},
	}
	for _, tt := range tests {
		state, changes := eventLines(tt.before, tt.now)
		if got := linesOf(state); !slices.Equal(got, tt.state) {
			t.Errorf("%s: how things are is said as\n %q\nwant\n %q", tt.name, got, tt.state)
		}
		if got := linesOf(changes); !slices.Equal(got, tt.change) {
			t.Errorf("%s: what changed is said as\n %q\nwant\n %q", tt.name, got, tt.change)
		}
		for _, e := range append(state, changes...) {
			if len(e.Line) > cxmgr.MaxLine || strings.ContainsAny(e.Line, "\r\n") {
				t.Errorf("%s: %q is no line that a program can be told", tt.name, e.Line)
			}
		}
	}
}

// TestOnlinePeersAreThoseOfStatus: a peer is online as "status" says it,
// and is named by its address in the tunnel.
func TestOnlinePeersAreThoseOfStatus(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cfg := hubConfig(true,
		state.Peer{PublicKey: aKey(3), Address: netip.MustParseAddr("10.10.0.3")},
		state.Peer{PublicKey: aKey(2), Address: netip.MustParseAddr("10.10.0.2"),
			SecondAddress: netip.MustParseAddr("fd00::2")},
		state.Peer{PublicKey: aKey(4), Address: netip.MustParseAddr("10.10.0.4")},
		state.Peer{PublicKey: aKey(5), Address: netip.MustParseAddr("10.10.0.5")})
	live := []transport.PeerStatus{
		{PublicKey: aKey(3), LastHandshake: now.Add(-time.Minute)},
		{PublicKey: aKey(2), LastHandshake: now.Add(-time.Second)},
		{PublicKey: aKey(4), LastHandshake: now.Add(-time.Hour)}, // long ago
		{PublicKey: aKey(9), LastHandshake: now},                 // not of config.json
	}
	got := onlinePeers(cfg, live, now)
	if want := addrs("10.10.0.2", "10.10.0.3"); !slices.Equal(got, want) {
		t.Errorf("the peers online are %v, want %v", got, want)
	}
	if got := onlinePeers(cfg, nil, now); len(got) != 0 {
		t.Errorf("with a transport that says nothing the peers online are %v", got)
	}
}

// TestTheEngineLooksAtWhatStatusAndConnsRead: the picture is of the
// adapter, the handshakes and the connection table, only for the kinds
// that were asked for. Nothing is looked at while no program is told.
func TestTheEngineLooksAtWhatStatusAndConnsRead(t *testing.T) {
	cfg := clientConfig(false)
	cfg.Filter.Allow = []state.Rule{aRule(hubAddress)}
	te := newTestEngine(t, cfg)

	if got := te.e.look(allKinds); got.up || len(got.online) != 0 || len(got.conns) != 0 {
		t.Fatalf("with the adapter down the picture is %+v", got)
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	tr.mu.Lock()
	tr.handshake = map[string]transport.PeerStatus{hubKey: {LastHandshake: time.Now()}}
	tr.mu.Unlock()
	dev, flt := te.lastDev(), filterOf(t, te)
	dev.packets = make(chan []byte, 2)
	dev.packets <- ping(hubAddress, "10.10.0.2")
	readThrough(t, flt)
	dev.packets <- ping(otherAddress, "10.10.0.2")
	readThrough(t, flt)

	got := te.e.look(allKinds)
	wantConns := []string{
		"allow out icmp 10.10.0.2 0 10.10.0.1 0",
		"deny out icmp 10.10.0.2 0 10.10.0.3 0",
	}
	if !got.up || !slices.Equal(got.online, addrs(hubAddress)) || !slices.Equal(got.conns, wantConns) {
		t.Errorf("the picture is %+v; want the tunnel up, the hub online, and the connections %q",
			got, wantConns)
	}
	// Only what was asked for is looked at.
	if got := te.e.look([]string{cxmgr.EventTunnel}); !got.up || got.online != nil || got.conns != nil {
		t.Errorf("the picture for the tunnel alone is %+v", got)
	}
	// No program runs that is told anything: nothing is looked at, and
	// what was seen before is forgotten.
	if got := te.e.tellEvents(got); got.kinds != nil || got.up || got.online != nil || got.conns != nil {
		t.Errorf("with no program to tell, the engine kept the picture %+v", got)
	}

	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := te.e.look(allKinds); got.up || len(got.online) != 0 || len(got.conns) != 0 {
		t.Errorf("after down the picture is %+v", got)
	}
}

// TestACXProgramIsToldOfTheTunnel: a program whose instance names the
// events reads them on its standard input, from the start of the server
// on: how things are first, and then what changes. The process is a real
// one, started as the server starts it.
func TestACXProgramIsToldOfTheTunnel(t *testing.T) {
	programs := t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "listen.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := clientConfig(false)
	cfg.Filter.Allow = []state.Rule{aRule(hubAddress)}
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("watch", "listen.cx", func(i *state.CXInstance) {
			i.Autostart, i.Events = true, allKinds
		}),
		cxInstance("tunnel", "listen.cx", func(i *state.CXInstance) {
			i.Autostart, i.Events = true, []string{cxmgr.EventTunnel}
		}),
		cxInstance("plain", "listen.cx", func(i *state.CXInstance) { i.Autostart = true }),
	}
	te := newTestEngineCX(t, cfg, CXOptions{Program: exe, Programs: programs,
		System: svc.CXProcesses{}})
	te.e.tellEvery = 10 * time.Millisecond
	stop := runServer(t, te)
	waitFor(t, "the three instances to run", func() bool {
		list := te.e.CXList()
		return len(list) == 3 && list[0].PID != 0 && list[1].PID != 0 && list[2].PID != 0
	})

	// read waits until the program of the instance read these lines, and
	// nothing else.
	read := func(name string, want ...string) {
		t.Helper()
		var got []string
		deadline := time.Now().Add(10 * time.Second)
		for {
			log, err := te.e.CXLogs(name, 100)
			if err != nil {
				t.Fatal(err)
			}
			got = got[:0]
			for _, line := range log {
				if text, ok := strings.CutPrefix(line, "read: "); ok {
					got = append(got, text)
				}
			}
			if slices.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s read\n %q\nwant\n %q", name, got, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// At its start a program reads how things are: the adapter is down.
	read("watch", "event tunnel down")
	read("tunnel", "event tunnel down")

	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	read("watch", "event tunnel down", "event tunnel up")

	tr := te.lastTransport()
	tr.mu.Lock()
	tr.handshake = map[string]transport.PeerStatus{hubKey: {LastHandshake: time.Now()}}
	tr.mu.Unlock()
	read("watch", "event tunnel down", "event tunnel up", "event peer online 10.10.0.1")

	dev, flt := te.lastDev(), filterOf(t, te)
	dev.packets = make(chan []byte, 1)
	dev.packets <- ping(hubAddress, "10.10.0.2")
	readThrough(t, flt)
	conn := "allow out icmp 10.10.0.2 0 10.10.0.1 0"
	read("watch", "event tunnel down", "event tunnel up", "event peer online 10.10.0.1",
		"event conn open "+conn)

	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	read("watch", "event tunnel down", "event tunnel up", "event peer online 10.10.0.1",
		"event conn open "+conn,
		"event tunnel down", "event peer offline 10.10.0.1", "event conn close "+conn)
	// An instance reads the lines of its kinds, and no other; one that
	// names none reads nothing.
	read("tunnel", "event tunnel down", "event tunnel up", "event tunnel down")
	read("plain")

	if err := stop(); err != nil {
		t.Fatalf("Run gave %v when the context ended", err)
	}
}
