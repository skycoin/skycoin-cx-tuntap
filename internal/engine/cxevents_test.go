package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The events of the CX programs (docs/design/CX-and-the-tunnel.md,
// section 4).

// allKinds are the two kinds, as the manager gives them.
var allKinds = []string{cxmgr.EventTunnel, cxmgr.EventConns}

// linesOf are the lines of the events, with the kind in front.
func linesOf(events []cxmgr.Event) []string {
	out := make([]string, len(events))
	for n, e := range events {
		out[n] = e.Kind + ": " + e.Line
	}
	return out
}

// TestEventLinesSayHowThingsAreAndWhatChanged: the line a program reads
// first says how the adapter is, and no connection; the lines after say
// what is different, for each kind that was looked at both times.
func TestEventLinesSayHowThingsAreAndWhatChanged(t *testing.T) {
	// The connections of a picture are as look gives them: sorted.
	a := "allow out tcp 10.10.0.2 51691 10.10.0.1 7007"
	b := "allow in tcp 10.10.0.1 7007 10.10.0.2 51691"
	c := "deny out udp 10.10.0.2 53001 10.10.0.3 53"
	tests := []struct {
		name          string
		before, now   picture
		state, change []string
	}{
		{
			name:  "the first look",
			now:   picture{kinds: allKinds, up: true, conns: []string{b, a}},
			state: []string{"tunnel: event tunnel up"},
		},
		{
			name: "nothing is different",
			before: picture{kinds: allKinds, up: true,
				conns: []string{a}},
			now: picture{kinds: allKinds, up: true,
				conns: []string{a}},
			state: []string{"tunnel: event tunnel up"},
		},
		{
			name: "a connection left and one is new",
			before: picture{kinds: allKinds, up: true,
				conns: []string{b, a}},
			now: picture{kinds: allKinds, up: true,
				conns: []string{b, c}},
			state:  []string{"tunnel: event tunnel up"},
			change: []string{"conns: event conn close " + a, "conns: event conn open " + c},
		},
		{
			name: "the adapter went down, and all with it",
			before: picture{kinds: allKinds, up: true,
				conns: []string{a}},
			now:    picture{kinds: allKinds},
			state:  []string{"tunnel: event tunnel down"},
			change: []string{"tunnel: event tunnel down", "conns: event conn close " + a},
		},
		{
			name:   "a kind that was not looked at before has no change",
			before: picture{kinds: []string{cxmgr.EventTunnel}},
			now: picture{kinds: allKinds, up: true,
				conns: []string{a}},
			state:  []string{"tunnel: event tunnel up"},
			change: []string{"tunnel: event tunnel up"},
		},
		{
			name: "a kind that is not looked at now says nothing",
			before: picture{kinds: allKinds, up: true,
				conns: []string{a}},
			now:    picture{kinds: []string{cxmgr.EventConns}, up: true},
			state:  nil,
			change: []string{"conns: event conn close " + a},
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

// TestTheEngineLooksAtWhatStatusAndConnsRead: the picture is of the
// adapter and the connection table, only for the kinds that were asked
// for. Nothing is looked at while no program is told.
func TestTheEngineLooksAtWhatStatusAndConnsRead(t *testing.T) {
	cfg := downConfig()
	cfg.Filter.Allow = []state.Rule{aRule(hubAddress)}
	te := newTestEngine(t, cfg)

	if got := te.e.look(allKinds); got.up || len(got.conns) != 0 {
		t.Fatalf("with the adapter down the picture is %+v", got)
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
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
	if !got.up || !slices.Equal(got.conns, wantConns) {
		t.Errorf("the picture is %+v; want the adapter up, and the connections %q",
			got, wantConns)
	}
	// Only what was asked for is looked at.
	if got := te.e.look([]string{cxmgr.EventTunnel}); !got.up || got.conns != nil {
		t.Errorf("the picture for the tunnel alone is %+v", got)
	}
	// No program runs that is told anything: nothing is looked at, and
	// what was seen before is forgotten.
	if got := te.e.tellEvents(got); got.kinds != nil || got.up || got.conns != nil {
		t.Errorf("with no program to tell, the engine kept the picture %+v", got)
	}

	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := te.e.look(allKinds); got.up || len(got.conns) != 0 {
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
	cfg := downConfig()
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

	dev, flt := te.lastDev(), filterOf(t, te)
	dev.packets = make(chan []byte, 1)
	dev.packets <- ping(hubAddress, "10.10.0.2")
	readThrough(t, flt)
	conn := "allow out icmp 10.10.0.2 0 10.10.0.1 0"
	read("watch", "event tunnel down", "event tunnel up",
		"event conn open "+conn)

	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	read("watch", "event tunnel down", "event tunnel up",
		"event conn open "+conn,
		"event tunnel down", "event conn close "+conn)
	// An instance reads the lines of its kinds, and no other; one that
	// names none reads nothing.
	read("tunnel", "event tunnel down", "event tunnel up", "event tunnel down")
	read("plain")

	if err := stop(); err != nil {
		t.Fatalf("Run gave %v when the context ended", err)
	}
}
