package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/state"
)

// The adapter ends in the program: config.json says "transport": "none"
// (M-Fixing, part 1; docs/design/M-Fixing.md, sections 2.1 to 2.5).

var (
	me  = netip.MustParseAddr("10.10.0.2")   // this machine in the adapter
	web = netip.MustParseAddr("203.0.113.5") // somewhere on the internet
	lan = netip.MustParseAddr("10.10.0.3")   // another machine of the network of the adapter
)

// noneConfig is a machine whose adapter ends in the program, as a new
// installation has it.
func noneConfig(up bool) state.Config {
	c := state.DefaultConfig()
	c.Up = up
	return c
}

// captureNone is a machine that captures, with no transport: the route to
// everything next to the network of the adapter, as the file has it until
// the command "capture" (part 5).
func captureNone(killSwitch bool) state.Config {
	c := noneConfig(false)
	c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("10.10.0.0/24")}
	c.KillSwitch = killSwitch
	return c
}

// packetDev makes the adapter of the test give the packets a test sends
// to dev.packets, as the system gives them to a tunnel.
func packetDev(te *testEngine) {
	te.mu.Lock()
	te.openAdapter = func(name string, mtu int) (tun.Device, error) {
		dev := newFakeDev(name, mtu)
		dev.packets = make(chan []byte, 16)
		te.devs = append(te.devs, dev)
		return dev, nil
	}
	te.mu.Unlock()
}

// sent is everything that was written to the adapter so far.
func (d *fakeDev) sent() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.written)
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

// TestAMachineWithoutTransportComesUpWithNoKeyAndNoPort: "up" reads no
// private key, makes no transport of a tunnel and no port, and puts the
// stack of the program behind the adapter. What the file says of the role
// and the port is not asked of anything.
func TestAMachineWithoutTransportComesUpWithNoKeyAndNoPort(t *testing.T) {
	cfg := noneConfig(false)
	cfg.Role, cfg.Port = state.RoleHub, 51822
	te := newTestEngine(t, cfg)
	fw := &fakeFirewall{}
	te.e.opts.Firewall = fw
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	if dev == nil || dev.isClosed() {
		t.Fatalf("the adapter was not made, or is closed")
	}
	if te.lastTransport() != nil {
		t.Errorf("a transport of a tunnel was made for a machine without transport")
	}
	if te.store.askedKey() != 0 {
		t.Errorf("the private key was read %d times; want never", te.store.askedKey())
	}
	if len(te.stacks) != 1 {
		t.Fatalf("the stack behind the adapter was made %d times; want once", len(te.stacks))
	}
	asked := te.stacks[0]
	if asked.tunnel != 0 {
		t.Errorf("the stack was given the adapter %d; want 0: an adapter of a test has no ID", asked.tunnel)
	}
	if !slices.Equal(asked.options.Local, cfg.Addresses()) {
		t.Errorf("the stack was given the addresses %v; want those of the machine in the adapter", asked.options.Local)
	}
	// What is not sent on to is the network of the adapter, and not the
	// routes of the file: under capture those have the route to
	// everything.
	if nets := asked.options.Tunnel; len(nets) != 1 || nets[0].String() != "10.10.0.0/24" {
		t.Errorf("the stack was given %v as the network of the adapter; want 10.10.0.0/24 alone", nets)
	}
	if asked.options.MTU != uint32(cfg.MTU) {
		t.Errorf("the stack was given the MTU %d; want %d", asked.options.MTU, cfg.MTU)
	}
	// No port of a hub is opened, whatever the file says; the rule of the
	// tunnel is made, as for every adapter.
	if ports := append(fw.asked(), fw.tcpPorts...); len(ports) != 0 {
		t.Errorf("a port of a hub was opened in the firewall: %v", ports)
	}
	if fw.removed() != 1 {
		t.Errorf("the rule of a hub was taken away %d times; want once", fw.removed())
	}
	if got := fw.tunnels(); !slices.Equal(got, []string{te.e.adapter}) {
		t.Errorf("the rule of the tunnel was made for %v; want %q", got, te.e.adapter)
	}
	// The routes are those of the file, and nothing is kept outside by a
	// route of one address.
	applied := te.net.applied[0]
	if !slices.Equal(applied.Routes, cfg.Routes) || len(applied.Outside) != 0 {
		t.Errorf("the adapter got the routes %v and %v kept outside; want those of the file and nothing",
			applied.Routes, applied.Outside)
	}
	st := te.e.Status()
	if st.State != api.StateUp || st.Adapter != te.e.adapter || st.Transport != "none" ||
		st.PublicKey != "" || st.UDPPort != 0 || st.TCPPort != 0 || len(st.Peers) != 0 ||
		st.Lock || st.LockError != "" || st.FullTunnel || st.Error != "" || st.Warning != "" {
		t.Errorf("the status is %+v; want up, the transport none, no key, no port, no peers", st)
	}
	if strings.Contains(te.log.String(), "private key") {
		t.Errorf("the log speaks of the private key:\n%s", te.log.String())
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !dev.isClosed() || te.e.transport() != nil || fw.tunnelGone() != 1 {
		t.Errorf("after \"down\": the adapter closed %v, the transport %v, the rule of the tunnel taken away %d times; want true, nil, once",
			dev.isClosed(), te.e.transport(), fw.tunnelGone())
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
	cfg := noneConfig(false)
	cfg.Filter.Default = state.DefaultAllow
	te := newTestEngine(t, cfg)
	packetDev(te)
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
	dev := te.lastDev()
	const first = 1000
	dev.packets <- segment(me, web, 40000, 80, first, 0, 0x02, nil)
	waitFor(t, "the answer of the internet", func() bool { return len(dev.sent()) > 0 })
	answer := readSegment(t, dev.sent()[0])
	if answer.src != web || answer.srcPort != 80 || answer.dst != me || answer.dstPort != 40000 ||
		answer.flags != 0x12 || len(answer.payload) != 0 {
		t.Fatalf("the machine got %+v; want the answer of %s:80 to %s:40000, SYN and ACK", answer, web, me)
	}
	// The connection is made: the machine says yes to the answer, with the
	// number after where the internet started.
	start := answer.seq
	dev.packets <- segment(me, web, 40000, 80, first+1, start+1, 0x10, nil)
	var upstream net.Conn
	select {
	case upstream = <-heard:
	case <-time.After(5 * time.Second):
		t.Fatal("the internet was not dialed for a connection that is made")
	}
	defer upstream.Close()
	dev.packets <- segment(me, web, 40000, 80, first+1, start+1, 0x18, []byte("ping\n"))
	got := make([]byte, 5)
	upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(upstream, got); err != nil || string(got) != "ping\n" {
		t.Fatalf("the internet got %q, %v; want \"ping\\n\"", got, err)
	}
	if _, err := upstream.Write([]byte("pong\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the data of the internet", func() bool {
		for _, raw := range dev.sent() {
			if string(readSegment(t, raw).payload) == "pong\n" {
				return true
			}
		}
		return false
	})

	// What the stack does not carry crosses nothing: it is not in the
	// table, and nothing comes back for it. So it is for another machine
	// of the network of the adapter: the stack sends nothing on there.
	// It is dialed for neither.
	// The machine says that it got the data: nothing of that connection
	// comes again.
	dev.packets <- segment(me, web, 40000, 80, first+6, start+6, 0x10, nil)
	time.Sleep(100 * time.Millisecond)
	before := len(dev.sent())
	dev.packets <- icmpOf(me, web)
	dev.packets <- segment(me, lan, 40002, 80, first, 0, 0x02, nil)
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
	for _, line := range []string{"allow out tcp 10.10.0.2:40000->203.0.113.5:80",
		"allow in tcp 203.0.113.5:80->10.10.0.2:40000"} {
		if !hasLine(said, line) {
			t.Errorf("the table has no line %q: %v", line, said)
		}
	}
	for _, line := range []string{"icmp", "10.10.0.3"} {
		if hasLine(said, line) {
			t.Errorf("the table has %q, which crosses nothing: %v", line, said)
		}
	}
	for _, raw := range dev.sent()[before:] {
		t.Errorf("something came back for what crosses nothing: % x", raw)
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

// TestCaptureWithoutATransportLocksWithoutAHub: under capture the lock
// goes on before the adapter is made and again before its routes, as in
// M6. No hub is looked for, and the permit of the lock names none: the
// program itself is let through.
func TestCaptureWithoutATransportLocksWithoutAHub(t *testing.T) {
	te := newTestEngine(t, captureNone(true))
	l, f := &fakeLock{}, newFinder()
	wire(te, l, f)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 0 {
		t.Errorf("a hub was looked for, %v; want not: there is none", f.asked)
	}
	on := l.on()
	if len(on) != 2 {
		t.Fatalf("the lock was asked %v; want twice", on)
	}
	for i, o := range on {
		if !o.NoHub || o.Hub.IsValid() || !o.Stay || o.TCP {
			t.Errorf("the %d time, the lock was asked %+v; want no hub, and staying, as the kill switch is on", i+1, o)
		}
	}
	if len(te.net.applied[0].Outside) != 0 {
		t.Errorf("%v is kept outside the capture by a route of one address; want nothing: tuntap leaves by the card by its sockets",
			addresses(te.net.applied[0].Outside))
	}
	st := te.e.Status()
	if !st.FullTunnel || !st.KillSwitch || !st.Lock || st.LockError != "" ||
		!slices.Equal(st.DNS, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("the status says full tunnel %v, kill switch %v, lock %v %q, DNS %v; want on, on, on, the defaults of IPv4",
			st.FullTunnel, st.KillSwitch, st.Lock, st.LockError, st.DNS)
	}
	// An administrator leaves the tunnel: the lock goes with it.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.off() != 1 || l.isOn() {
		t.Errorf("the lock was taken off %d times and is on %v; want once and off", l.off(), l.isOn())
	}
}

// TestTheKillSwitchWithoutATransportNeedsNoHub: the kill switch is turned
// on while the tunnel should be up and is not: the lock goes on, and no
// hub is looked for. And when the firewall takes the rules off behind the
// engine's back, the lock is put on again (S6-12), with no hub.
func TestTheKillSwitchWithoutATransportNeedsNoHub(t *testing.T) {
	cfg := captureNone(false)
	te := newTestEngine(t, cfg)
	l, f := &fakeLock{}, newFinder()
	wire(te, l, f)
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	// The tunnel should be down: the kill switch is only saved.
	if len(l.on()) != 0 || len(f.asked) != 0 {
		t.Errorf("the lock was asked %v and the hub looked for %v while the adapter should be down; want neither", l.on(), f.asked)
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
	if on := l.on(); !on[2].NoHub || on[2].Hub.IsValid() {
		t.Errorf("the lock was put on again with %+v; want no hub", on[2])
	}
	if len(f.asked) != 0 {
		t.Errorf("a hub was looked for, %v; want not", f.asked)
	}
}

// TestWithoutATunnelTheCommandsOfATunnelSaySo: "peer", "cx open", "cx
// close" and "cx remote" answer that there is no tunnel between machines,
// and "status" names no peer, whatever the file says. No key is read.
func TestWithoutATunnelTheCommandsOfATunnelSaySo(t *testing.T) {
	cfg := noneConfig(false)
	cfg.Peers = []state.Peer{{PublicKey: hubKey, Address: netip.MustParseAddr(hubAddress)}}
	te := newTestEngine(t, cfg)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, c := range []struct {
		what string
		ask  func() error
	}{
		{"peer add", func() error {
			return te.e.AddPeer(ctx, api.PeerConfig{PublicKey: aKey(0x44),
				Address: "10.10.0.4"})
		}},
		{"peer remove", func() error { return te.e.RemovePeer(ctx, hubKey) }},
		{"cx open", func() error {
			_, err := te.e.CXOpen(ctx, "worker", []string{"any"})
			return err
		}},
		{"cx close", func() error {
			_, err := te.e.CXClose(ctx, "worker", nil)
			return err
		}},
		{"cx remote", func() error {
			_, err := te.e.CXRemote(ctx, api.CXRemote{Address: hubAddress, Command: "list"})
			return err
		}},
	} {
		e := theError(t, c.ask(), http.StatusConflict)
		if !strings.Contains(e.Message, `"transport": "none"`) || !strings.Contains(e.Message, "no tunnel between machines") {
			t.Errorf("%s answers %q; want that there is no tunnel between machines", c.what, e.Message)
		}
	}
	if te.store.askedKey() != 0 {
		t.Errorf("the private key was read %d times; want never", te.store.askedKey())
	}
	if peers := te.store.cfg.Peers; len(peers) != 1 || peers[0].PublicKey != hubKey {
		t.Errorf("the peers of the file were changed: %v", peers)
	}
	if st := te.e.Status(); len(st.Peers) != 0 || st.PublicKey != "" {
		t.Errorf("the status names the peers %v and the key %q; want none", st.Peers, st.PublicKey)
	}
}

// TestTheAdapterThatCanBeReadNoMoreIsTakenDownWithTheStack: the adapter
// goes, as when the system takes it away. The stack learns it, takes the
// adapter with it, and the owner learns of that: "status" says down at
// once, and the rest is taken away. The adapter is not made again at once:
// it was up for less than a minute.
func TestTheAdapterThatCanBeReadNoMoreIsTakenDownWithTheStack(t *testing.T) {
	te := newTestEngine(t, noneConfig(false))
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev, tr := te.lastDev(), te.e.transport()
	if tr == nil {
		t.Fatal("the engine has no transport: the stack was not made")
	}
	dev.Close()
	select {
	case <-tr.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the stack did not say that the adapter can be read no more")
	}
	waitFor(t, "the rest taken away", func() bool { return te.e.transport() == nil })
	if st := te.e.Status(); st.State != api.StateDown || st.Adapter != "" ||
		!strings.Contains(st.Error, "stopped by itself") {
		t.Errorf("the status is %+v; want down, and that the transport stopped by itself", st)
	}
	if opens, devs := te.count(); opens != 1 || devs != 1 {
		t.Errorf("%d adapters were asked for and %d made; want one: it is not brought up again at once", opens, devs)
	}
}

// TestAStackThatCannotBeMadeFailsTheUp: the adapter is gone again, and the
// setting is as it was.
func TestAStackThatCannotBeMadeFailsTheUp(t *testing.T) {
	te := newTestEngine(t, noneConfig(false))
	te.mu.Lock()
	te.stackErr = errors.New("the stack is not made")
	te.mu.Unlock()
	// Trying again cannot help here, so the "up" is not tried again.
	te.e.permanent = func(error) bool { return true }
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "making the stack behind the adapter") ||
		!strings.Contains(err.Error(), "the stack is not made") {
		t.Fatalf("Up gave %v; want that the stack was not made", err)
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Errorf("the adapter is not gone after the stack was not made")
	}
	if asked := te.store.asked(); !slices.Equal(asked, []bool{true, false}) {
		t.Errorf("SetUp was asked %v; want up, then down again", asked)
	}
}

// TestRunWithoutTransportReadsNoKey: at the start of the server the private
// key is read for "status", as it is for a tunnel. With no transport it is
// not, and no key is made.
func TestRunWithoutTransportReadsNoKey(t *testing.T) {
	te := newTestEngine(t, noneConfig(true))
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	if te.store.askedKey() != 0 {
		t.Errorf("the private key was read %d times at the start; want never", te.store.askedKey())
	}
	if st := te.e.Status(); st.PublicKey != "" || st.Transport != "none" {
		t.Errorf("the status says the key %q and the transport %q; want none", st.PublicKey, st.Transport)
	}
}

// TestTheRoleOfAFileWithoutTransportIsNotAskedOfTheStart: a machine that
// was a hub has its rule of the port taken away at the start, also when
// its file says hub and up, since it has no transport now.
func TestTheRoleOfAFileWithoutTransportIsNotAskedOfTheStart(t *testing.T) {
	cfg := noneConfig(true)
	cfg.Role, cfg.Port = state.RoleHub, 51822
	te := newTestEngine(t, cfg)
	fw := &fakeFirewall{}
	te.e.opts.Firewall = fw
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	if len(fw.asked()) != 0 || len(fw.tcpPorts) != 0 {
		t.Errorf("a port of a hub was opened for a machine without transport: %v %v", fw.asked(), fw.tcpPorts)
	}
	if fw.removed() == 0 {
		t.Errorf("the rule of a hub was never taken away")
	}
}
