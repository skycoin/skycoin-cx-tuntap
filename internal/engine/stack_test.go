package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The adapter ends in the program: what enters it comes to the stack of
// the program itself, and nothing goes to another machine (M-Fixing, part
// 1; docs/design/M-Fixing.md, sections 2.1 to 2.5).

var (
	me  = netip.MustParseAddr("10.10.0.2")   // this machine in the adapter
	web = netip.MustParseAddr("203.0.113.5") // somewhere on the internet
	lan = netip.MustParseAddr("10.10.0.3")   // another address of the network of the adapter
)

// capture is a machine that captures: the route to everything next to the
// network of the adapter, as the file has it under the command "capture"
// (part 5).
func capture(killSwitch bool) state.Config {
	c := downConfig()
	c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("10.10.0.0/24")}
	c.KillSwitch = killSwitch
	return c
}

// segment is a packet of IPv4 with TCP in it, from src to dst, with the
// checksums that the stack checks.
func segment(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32,
	flags byte, payload []byte) []byte {
	sum := func(parts ...[]byte) uint16 {
		var total uint32
		for _, part := range parts {
			for i := 0; i+1 < len(part); i += 2 {
				total += uint32(part[i])<<8 | uint32(part[i+1])
			}
			if len(part)%2 == 1 {
				total += uint32(part[len(part)-1]) << 8
			}
		}
		for total>>16 != 0 {
			total = total&0xffff + total>>16
		}
		return ^uint16(total)
	}
	from, to := src.As4(), dst.As4()
	b := make([]byte, 40+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	copy(b[12:16], from[:])
	copy(b[16:20], to[:])
	check := sum(b[:20])
	binary.BigEndian.PutUint16(b[10:12], check)
	s := b[20:]
	binary.BigEndian.PutUint16(s[0:2], srcPort)
	binary.BigEndian.PutUint16(s[2:4], dstPort)
	binary.BigEndian.PutUint32(s[4:8], seq)
	binary.BigEndian.PutUint32(s[8:12], ack)
	s[12], s[13] = 5<<4, flags
	binary.BigEndian.PutUint16(s[14:16], 0xffff)
	copy(b[40:], payload)
	check = sum(from[:], to[:], []byte{0, 6, byte(len(s) >> 8), byte(len(s))}, s)
	binary.BigEndian.PutUint16(s[16:18], check)
	return b
}

// tcpPart is where a packet that was written to the adapter says it comes
// from and goes to, and its flags and what it carries.
type tcpPart struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	seq              uint32 // where the sender is
	flags            byte
	payload          []byte
}

func readSegment(t *testing.T, raw []byte) tcpPart {
	t.Helper()
	if len(raw) < 40 || raw[0]>>4 != 4 || raw[9] != 6 {
		t.Fatalf("not a packet of IPv4 with TCP: % x", raw)
	}
	hdr := int(raw[32]>>4) * 4 // the length of the header, with its options
	return tcpPart{
		src:     netip.AddrFrom4([4]byte(raw[12:16])),
		dst:     netip.AddrFrom4([4]byte(raw[16:20])),
		srcPort: binary.BigEndian.Uint16(raw[20:22]),
		dstPort: binary.BigEndian.Uint16(raw[22:24]),
		seq:     binary.BigEndian.Uint32(raw[24:28]),
		flags:   raw[33],
		payload: raw[20+hdr:],
	}
}

// icmpOf is a packet of IPv4 with a message of ICMP that is no echo
// request: a destination unreachable, as a router sends it.
func icmpOf(src, dst netip.Addr) []byte {
	b := make([]byte, 28)
	b[0], b[8], b[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(b[2:4], 28)
	from, to := src.As4(), dst.As4()
	copy(b[12:16], from[:])
	copy(b[16:20], to[:])
	b[20], b[21] = 3, 3 // destination unreachable, port unreachable
	return b
}

// noICMP is the socket of the pings where the system gives none.
func noICMP(string, string) (net.PacketConn, error) {
	return nil, errors.New("a test has no socket of ICMP")
}

// TestUpPutsTheStackOfTheProgramBehindTheAdapter: "up" puts the stack of
// the program behind the adapter, with the addresses of the machine on the
// adapter. No port is opened, whatever old config.json said, and the rule
// of the adapter is made, as for every adapter.
func TestUpPutsTheStackOfTheProgramBehindTheAdapter(t *testing.T) {
	cfg := downConfig()
	te := newTestEngine(t, cfg)
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	var routes6 int
	te.e.opts.Routes6 = func() ([]netip.Prefix, error) {
		routes6++
		return nil, nil
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	if dev == nil || dev.isClosed() {
		t.Fatalf("the adapter was not made, or is closed")
	}
	if len(te.asks) != 1 {
		t.Fatalf("the stack behind the adapter was made %d times; want once", len(te.asks))
	}
	asked := te.asks[0]
	if asked.tunnel != 0 {
		t.Errorf("the stack was given the adapter %d; want 0: an adapter of a test has no ID", asked.tunnel)
	}
	if !slices.Equal(asked.options.Local, cfg.Addresses()) {
		t.Errorf("the stack was given the addresses %v; want those of the machine on the adapter", asked.options.Local)
	}
	// What is not sent on to is the network of the adapter, and not the
	// routes of the file: under capture those have the route to
	// everything.
	if nets := asked.options.Adapter; len(nets) != 1 || nets[0].String() != "10.10.0.0/24" {
		t.Errorf("the stack was given %v as the network of the adapter; want 10.10.0.0/24 alone", nets)
	}
	if asked.options.MTU != uint32(cfg.MTU) {
		t.Errorf("the stack was given the MTU %d; want %d", asked.options.MTU, cfg.MTU)
	}
	// The networks of IPv6 that the machine has a route to are asked as
	// the engine has them (Options.Routes6).
	if asked.options.Routes == nil {
		t.Error("the stack was given no way to ask for the routes of IPv6")
	} else {
		before := routes6
		asked.options.Routes()
		if routes6 != before+1 {
			t.Error("the stack asks for the routes of IPv6 somewhere else than in the engine")
		}
	}
	// No rule of a hub's port is asked about at an "up": it is taken away
	// at a start of the server. The rule of the adapter is made.
	if firewall.removed() != 0 {
		t.Error("the rule of a hub's port was asked about at an up")
	}
	if got := firewall.tunnels(); !slices.Equal(got, []string{te.e.adapter}) {
		t.Errorf("the rule of the adapter was made for %v; want %q", got, te.e.adapter)
	}
	// The routes are those of the file.
	applied := te.net.applied[0]
	if !slices.Equal(applied.Routes, cfg.Routes) {
		t.Errorf("the adapter got the routes %v; want those of the file", applied.Routes)
	}
	st := te.e.Status()
	if st.State != api.StateUp || st.Adapter != te.e.adapter || st.Address != "10.10.0.2" ||
		st.MTU != 1420 || st.Lock || st.LockError != "" || st.Capture ||
		st.Error != "" || st.Warning != "" {
		t.Errorf("the status is %+v; want up, the address of the machine, no lock", st)
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !dev.isClosed() || te.e.theStack() != nil || firewall.tunnelGone() != 1 {
		t.Errorf("after \"down\": the adapter closed %v, what stands behind it %v, "+
			"the rule of the adapter taken away %d times; want true, nil, once",
			dev.isClosed(), te.e.theStack(), firewall.tunnelGone())
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Adapter != "" {
		t.Errorf("after \"down\" the status is %+v; want down", st)
	}
}

// TestAPacketOfTheMachineCrossesTheStackAndItsAnswerComesBack: a program
// of the machine makes a connection through the adapter. The stack ends it
// and makes another to the internet, and the answers go back to the
// adapter. "conns" has the connection once in each way, and what the stack
// does not carry is in no table.
func TestAPacketOfTheMachineCrossesTheStackAndItsAnswerComesBack(t *testing.T) {
	cfg := downConfig()
	cfg.Filter.Default = state.DefaultAllow
	te := newRealEngine(t, cfg)
	heard := make(chan net.Conn, 4)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			heard <- c
		}
	}()
	var dials int
	te.mu.Lock()
	te.sockets = func(o *forward.Options) {
		o.Dial = func(ctx context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
			te.mu.Lock()
			dials++
			te.mu.Unlock()
			return net.Dial("tcp", server.Addr().String())
		}
		o.ListenEcho = noICMP
		o.Way6 = func() error { return errors.New("no IPv6 on the machine of a test") }
		o.Own = func() ([]netip.Addr, error) { return nil, nil }
		o.Broadcasts = func() ([]netip.Addr, error) { return nil, nil }
	}
	te.mu.Unlock()
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	var (
		mu  sync.Mutex
		out [][]byte
	)
	go func() {
		for raw := range adapter.Inbound {
			mu.Lock()
			out = append(out, raw)
			mu.Unlock()
		}
	}()
	sent := func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(out)
	}
	const first = 1000
	adapter.Outbound <- segment(me, web, 40000, 80, first, 0, 0x02, nil)
	waitFor(t, "the answer of the internet", func() bool { return len(sent()) > 0 })
	answer := readSegment(t, sent()[0])
	if answer.src != web || answer.srcPort != 80 || answer.dst != me || answer.dstPort != 40000 ||
		answer.flags != 0x12 || len(answer.payload) != 0 {
		t.Fatalf("the machine got %+v; want the answer of %s:80 to %s:40000, SYN and ACK", answer, web, me)
	}
	// The connection is made: the machine says yes to the answer, with the
	// number after where the internet started.
	start := answer.seq
	adapter.Outbound <- segment(me, web, 40000, 80, first+1, start+1, 0x10, nil)
	var upstream net.Conn
	select {
	case upstream = <-heard:
	case <-time.After(5 * time.Second):
		t.Fatal("the internet was not dialed for a connection that is made")
	}
	defer upstream.Close()
	adapter.Outbound <- segment(me, web, 40000, 80, first+1, start+1, 0x18, []byte("ping\n"))
	got := make([]byte, 5)
	upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(upstream, got); err != nil || string(got) != "ping\n" {
		t.Fatalf("the internet got %q, %v; want \"ping\\n\"", got, err)
	}
	if _, err := upstream.Write([]byte("pong\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the data of the internet", func() bool {
		for _, raw := range sent() {
			if string(readSegment(t, raw).payload) == "pong\n" {
				return true
			}
		}
		return false
	})

	// What the stack does not carry crosses nothing: it is not in the
	// table, and nothing comes back for it (non-echo ICMP, adapter broadcast).
	// A TCP SYN to another address of the adapter network (10.10.0.3) IS
	// carried to Decide in part 4 (so CX can process or forward it), is never
	// dialed on accept, and gets a TCP reset with verdict deny.
	adapter.Outbound <- segment(me, web, 40000, 80, first+6, start+6, 0x10, nil)
	time.Sleep(100 * time.Millisecond)
	before := len(sent())
	adapter.Outbound <- icmpOf(me, web)
	adapter.Outbound <- segment(me, netip.MustParseAddr("10.10.0.255"), 40003, 80, first, 0, 0x02, nil)
	time.Sleep(200 * time.Millisecond)
	for _, raw := range sent()[before:] {
		t.Errorf("something came back for what crosses nothing: % x", raw)
	}
	adapter.Outbound <- segment(me, lan, 40002, 80, first, 0, 0x02, nil)
	time.Sleep(300 * time.Millisecond)
	te.mu.Lock()
	dialed := dials
	te.mu.Unlock()
	if dialed != 1 {
		t.Errorf("the internet was dialed %d times; want once, for the connection that was made", dialed)
	}
	var said []string
	for _, c := range te.e.Conns() {
		said = append(said, fmt.Sprintf("%s %s %s %s:%d->%s:%d x%d", c.Verdict, c.Direction,
			c.Protocol, c.Src, c.SrcPort, c.Dst, c.DstPort, c.Packets))
	}
	// One entry for the connection, with what was decided of it and by
	// whom, and the packets of both ways counted into it (M-Fixing, part
	// 3, section 4.6).
	for _, line := range []string{"allow out tcp 10.10.0.2:40000->203.0.113.5:80 x6"} {
		if !hasLine(said, line) {
			t.Errorf("the table has no line %q: %v", line, said)
		}
	}
	for _, line := range []string{"icmp", "10.10.0.255"} {
		if hasLine(said, line) {
			t.Errorf("the table has %q, which crosses nothing: %v", line, said)
		}
	}
	if !hasLine(said, "deny out tcp 10.10.0.2:40002->10.10.0.3:80") {
		t.Errorf("10.10.0.3 was not refused as deny (accept has nowhere to go in the adapter network): %v", said)
	}
}

// hasLine says whether one of the lines has what in it.
func hasLine(lines []string, what string) bool {
	for _, line := range lines {
		if strings.Contains(line, what) {
			return true
		}
	}
	return false
}

// TestCaptureLocksAndLetsTheProgramThrough: under capture the lock goes on
// before the adapter is made and again before its routes, as in M6. The
// lock permits no address of another machine: nothing is to reach another
// machine through the adapter, and the program itself is let through, by
// the sockets it binds to the network card.
func TestCaptureLocksAndLetsTheProgramThrough(t *testing.T) {
	te := newTestEngine(t, capture(true))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	on := l.on()
	if len(on) != 2 {
		t.Fatalf("the lock was asked %v; want twice", on)
	}
	// (A device of a test has no identifier, so the lock is asked with 0
	// both times, also when the adapter is there for the second one.)
	for i, o := range on {
		if o.Tunnel != 0 || !o.Stay {
			t.Errorf("the %d time, the lock was asked %+v; want no adapter of its own, "+
				"and staying, as the kill switch is on", i+1, o)
		}
	}
	var dns []string
	for _, server := range te.net.applied[0].DNS {
		dns = append(dns, server.String())
	}
	if !slices.Equal(dns, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("the DNS servers of the adapter are %v; want the defaults of IPv4", dns)
	}
	st := te.e.Status()
	if !st.Capture || !st.KillSwitch || !st.Lock || st.LockError != "" ||
		!slices.Equal(st.DNS, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("the status says capture %v, kill switch %v, lock %v %q, DNS %v; "+
			"want on, on, on, the defaults of IPv4",
			st.Capture, st.KillSwitch, st.Lock, st.LockError, st.DNS)
	}
	// An administrator leaves the tunnel: the lock goes with it.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.off() != 1 || l.isOn() {
		t.Errorf("the lock was taken off %d times and is on %v; want once and off", l.off(), l.isOn())
	}
}

// TestTheKillSwitchLocksWhileTheAdapterShouldBeUp: the kill switch is
// turned on while the adapter should be up and is not: the lock goes on,
// with no adapter to let through. And when the firewall takes the rules
// off behind the engine's back, the lock is put on again (S6-12).
func TestTheKillSwitchLocksWhileTheAdapterShouldBeUp(t *testing.T) {
	cfg := capture(false)
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	// The adapter should be down: the kill switch is only saved.
	if len(l.on()) != 0 {
		t.Errorf("the lock was asked %v while the adapter should be down; want never", l.on())
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.e.askEvery = 10 * time.Millisecond
	runEngine(t, te)
	// The firewall ends the session that holds the rules, and nobody asks
	// it to: the watcher of the server finds that, and puts the lock on
	// again.
	takeTheRulesOff(l)
	waitFor(t, "the lock on again", func() bool { return len(l.on()) == 3 })
	if on := l.on(); on[2].Tunnel != 0 {
		t.Errorf("the lock was put on again with %+v; want no adapter of its own", on[2])
	}
}

// TestTheAdapterThatCanBeReadNoMoreIsTakenDownWithTheStack: the adapter
// goes, as when the system takes it away. What stands behind it learns it
// from its read, takes the adapter with it, and the owner learns of that:
// "status" says down at once, and the rest is taken away. The adapter is
// not made again at once: it was up for less than a minute.
func TestTheAdapterThatCanBeReadNoMoreIsTakenDownWithTheStack(t *testing.T) {
	te := newTestEngine(t, downConfig())
	// What stands behind the adapter is the real stack here: only a read
	// of the adapter that fails makes it stop by itself, and only the
	// real one reads. The adapter of a test survives the closes: the one
	// of the stack that stopped, and the one of the engine after it.
	te.mu.Lock()
	te.real = true
	te.mu.Unlock()
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev, stack := te.lastDev(), te.e.theStack()
	if stack == nil {
		t.Fatal("nothing stands behind the adapter: the stack was not made")
	}
	dev.Close()
	select {
	case <-stack.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the stack did not say that the adapter can be read no more")
	}
	waitFor(t, "the rest taken away", func() bool { return te.e.theStack() == nil })
	if st := te.e.Status(); st.State != api.StateDown || st.Adapter != "" ||
		!strings.Contains(st.Error, "stopped by itself") {
		t.Errorf("the status is %+v; want down, and that the stack stopped by itself", st)
	}
	if opens, devs := te.count(); opens != 1 || devs != 1 {
		t.Errorf("%d adapters were asked for and %d made; want one: it is not brought up again at once", opens, devs)
	}
}

// TestAStackThatCannotBeMadeFailsTheUp: the adapter is gone again, and the
// setting is as it was.
func TestAStackThatCannotBeMadeFailsTheUp(t *testing.T) {
	te := newTestEngine(t, downConfig())
	te.mu.Lock()
	te.stackErr = errors.New("the stack is not made")
	te.mu.Unlock()
	// Trying again cannot help here, so the "up" is not tried again.
	te.e.permanent = func(error) bool { return true }
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "making the stack behind the adapter") ||
		!strings.Contains(err.Error(), "the stack is not made") {
		t.Fatalf("Up gave %v; want that the stack behind the adapter was not made", err)
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Errorf("the adapter is not gone after the stack behind it could not be made")
	}
	if asked := te.store.asked(); !slices.Equal(asked, []bool{true, false}) {
		t.Errorf("SetUp was asked %v; want up, then down again", asked)
	}
}

// TestAStartWithTheAdapterUpTakesTheRuleOfAHubsPortAway: a machine that was
// a hub has nothing that listens on a port any more. At a start where the
// adapter comes up too, the rule of a hub's port is taken away, before the
// API answers: no port stays open with nothing behind it. No port is
// opened for the adapter, and its rule is made, as for every adapter.
func TestAStartWithTheAdapterUpTakesTheRuleOfAHubsPortAway(t *testing.T) {
	te := newTestEngine(t, upConfig())
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	if removed := firewall.removed(); removed != 1 {
		t.Errorf("the rule of a hub's port was asked to go %d times at a start where the adapter came up; want once",
			removed)
	}
	if got := firewall.tunnels(); !slices.Equal(got, []string{te.e.adapter}) {
		t.Errorf("the rule of the adapter was made for %v; want %q", got, te.e.adapter)
	}
	if st := te.e.Status(); st.Warning != "" {
		t.Errorf("the start left the warning %q", st.Warning)
	}
}

// TestTheLogSaysOnceWhatAnOldFileSaidOfTheTunnel: config.json of a version
// with the tunnel between machines is read, and the log says once what was
// left out (M-Fixing, part 6): at the start of the server, and once more
// when a file that could not be read at the start can be. A file of this
// version says nothing of it, and nothing is said. What is said is what
// the file said, in `Config.LeftOut`, and no more: a status, an "up" and a
// "down" do not say it again.
func TestTheLogSaysOnceWhatAnOldFileSaidOfTheTunnel(t *testing.T) {
	const said = "config.json is of a version with the tunnel between machines, " +
		"which the program no longer has. What the file says of it was left out: " +
		`role ("client"), port (51820), peers (1)`

	// A file of this version: nothing is left out, and nothing is said.
	te := newTestEngine(t, downConfig())
	runEngine(t, te)
	started(t, te)
	_ = te.e.Status()
	if got := te.log.String(); strings.Contains(got, "left out") {
		t.Errorf("the log says that something was left out of a file of this version:\n%s", got)
	}

	// A file of a version with the tunnel, at the start of the server.
	cfg := downConfig()
	cfg.LeftOut = []string{`role ("client")`, `port (51820)`, `peers (1)`}
	old := newTestEngine(t, cfg)
	runEngine(t, old)
	started(t, old)
	if got := old.log.String(); strings.Count(got, said) != 1 {
		t.Errorf("the log does not say once, at the start, what the old file said of the tunnel:\n%s", got)
	}
	// A status, an "up" and a "down" do not say it again.
	_ = old.e.Status()
	_ = old.e.Status()
	if err := old.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := old.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := old.log.String(); strings.Count(got, said) != 1 {
		t.Errorf("the log says what was left out %d times; want once, at the start:\n%s",
			strings.Count(got, said), got)
	}

	// A file that could not be read at the start: nothing is said of a
	// file that was not read. Read again and good: said once then, and
	// once only, however many statuses follow.
	late := newTestEngine(t, cfg)
	late.store.mu.Lock()
	late.store.loadErr = errors.New("config.json cannot be read")
	late.store.mu.Unlock()
	runEngine(t, late)
	waitFor(t, "the start of the server, with a file that cannot be read", func() bool {
		return strings.Contains(late.log.String(), "config.json cannot be used")
	})
	if got := late.log.String(); strings.Contains(got, "left out") {
		t.Errorf("the log says what a file left out that could not be read:\n%s", got)
	}
	late.store.mu.Lock()
	late.store.loadErr = nil
	late.store.mu.Unlock()
	_ = late.e.Status()
	waitFor(t, "the file read again", func() bool {
		return strings.Contains(late.log.String(), "is read again")
	})
	_ = late.e.Status()
	if got := late.log.String(); strings.Count(got, said) != 1 {
		t.Errorf("the log says what the old file left out %d times after it was read again; want once:\n%s",
			strings.Count(got, said), got)
	}
}

// started waits until the server of the test said how the adapter is at
// its start: before that the log says nothing of it.
func started(t *testing.T, te *testEngine) {
	t.Helper()
	waitFor(t, "the start of the server", func() bool {
		return strings.Contains(te.log.String(), "as config.json says")
	})
}
