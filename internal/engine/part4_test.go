package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun/tuntest"
)

// Tests of M-Fixing, part 4: process, forward, open ports, own-port checks,
// list changes over forwarded connections, and fuzzing of answers and port
// commands (docs/design/M-Fixing.md, sections 4.1, 4.4, 5, 14).

// scriptedTree wraps a real svc.CXProcesses tree (with real OS stdin/stdout
// pipes connected to standInCX's part4.cx) and adds programmable PortOwner
// checks plus interactive stdin/stdout helpers.
type scriptedTree struct {
	cxmgr.Tree
	name string

	mu        sync.Mutex
	conn      net.Conn
	lines     chan string
	onListen  func(proto string, port uint16) (bool, error)
	onTCPPeer func(ownPort, clientPort uint16) (bool, error)
}

func (s *scriptedTree) OwnsListener(proto string, port uint16) (bool, error) {
	s.mu.Lock()
	fn := s.onListen
	s.mu.Unlock()
	if fn == nil {
		return false, nil
	}
	return fn(proto, port)
}

func (s *scriptedTree) OwnsTCPPeer(ownPort, clientPort uint16) (bool, error) {
	s.mu.Lock()
	fn := s.onTCPPeer
	s.mu.Unlock()
	if fn == nil {
		return false, nil
	}
	return fn(ownPort, clientPort)
}

func (s *scriptedTree) say(line string) {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		_, _ = fmt.Fprintln(c, line)
	}
}

func (s *scriptedTree) exitSelf() {
	s.say("__EXIT__")
}

// expectStdin waits until a line on stdin contains substr and returns it.
func (s *scriptedTree) expectStdin(t testing.TB, substr string, within time.Duration) string {
	t.Helper()
	deadline := time.After(within)
	var seen []string
	for {
		select {
		case line, ok := <-s.lines:
			if !ok {
				t.Fatalf("%s: stdin ended before seeing %q (saw %q)", s.name, substr, seen)
			}
			seen = append(seen, line)
			if strings.Contains(line, substr) {
				return line
			}
		case <-deadline:
			t.Fatalf("%s: timed out waiting for %q on stdin (saw %q)", s.name, substr, seen)
			return ""
		}
	}
}

// waitAsk reads the next "ask <num> ..." line from stdin and returns its question number.
func (s *scriptedTree) waitAsk(t testing.TB, within time.Duration) uint64 {
	t.Helper()
	line := s.expectStdin(t, "ask ", within)
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("%s: malformed ask line %q", s.name, line)
	}
	var num uint64
	if _, err := fmt.Sscan(fields[1], &num); err != nil {
		t.Fatalf("%s: bad ask number in %q: %v", s.name, line, err)
	}
	return num
}

// scriptedSystem wraps svc.CXProcesses so each started part4.cx connects back
// to a per-instance control listener, providing real stdin/stdout pipes and
// programmable PortOwner checks.
type scriptedSystem struct {
	t       testing.TB
	base    svc.CXProcesses
	mu      sync.Mutex
	trees   map[string][]*scriptedTree
	onStart func(name string, tree *scriptedTree)
}

func newScriptedSystem(t testing.TB) *scriptedSystem {
	return &scriptedSystem{t: t, trees: map[string][]*scriptedTree{}}
}

func (s *scriptedSystem) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	// Replace any placeholder ctl arg with this run's fresh control address.
	run.Args = append(slices.Clone(run.Args), "++"+ln.Addr().String())
	realTree, err := s.base.Start(run)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := ln.Accept()
	_ = ln.Close()
	if err != nil {
		_ = realTree.Kill()
		_ = realTree.Wait()
		return nil, fmt.Errorf("part4.cx did not connect back: %w", err)
	}
	st := &scriptedTree{
		Tree:  realTree,
		name:  run.Name,
		conn:  conn,
		lines: make(chan string, 128),
	}
	s.t.Cleanup(func() { _ = conn.Close() })
	go func() {
		defer close(st.lines)
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			select {
			case st.lines <- sc.Text():
			default:
			}
		}
	}()
	s.mu.Lock()
	s.trees[run.Name] = append(s.trees[run.Name], st)
	cb := s.onStart
	s.mu.Unlock()
	if cb != nil {
		cb(run.Name, st)
	}
	return st, nil
}

func (s *scriptedSystem) latest(name string) *scriptedTree {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.trees[name]
	if len(list) == 0 {
		return nil
	}
	return list[len(list)-1]
}

// part4Engine sets up an Engine with the real stack (channel adapter),
// scriptedSystem, real loopback dialer/listener, and configurable Own/Broadcasts.
func part4Engine(t testing.TB, cfg state.Config, sys *scriptedSystem) (*testEngine, func()) {
	t.Helper()
	programs := t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "part4.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	te := newRealEngineCX(t, cfg, CXOptions{
		Program:  exe,
		Programs: programs,
		System:   sys,
	})
	te.mu.Lock()
	te.sockets = func(o *forward.Options) {
		o.Dial = func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			d.Timeout = 5 * time.Second
			return d.DialContext(ctx, network, addr.String())
		}
		o.ListenPacket = func(network string, addr *net.UDPAddr, _ netip.Addr) (net.PacketConn, error) {
			return net.ListenUDP(network, addr)
		}
		o.ListenEcho = noICMP
		o.Own = func() ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("::1"),
				netip.MustParseAddr("198.51.100.2"),
			}, nil
		}
		o.Broadcasts = func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.15")}, nil
		}
	}
	te.mu.Unlock()
	stop := runServer(t, te)
	return te, func() { _ = stop() }
}

// tcpHandshakeAndExchange performs a full IPv4 TCP handshake + payload exchange
// through the channel adapter and returns the response payload (or rst=true if
// the stack reset the connection).
func tcpHandshakeAndExchange(t *testing.T, adapter *tuntest.ChannelTUN,
	src, dst netip.Addr, srcPort, dstPort uint16, send []byte) (reply []byte, rst bool) {
	t.Helper()
	const firstSeq uint32 = 1000
	adapter.Outbound <- segment(src, dst, srcPort, dstPort, firstSeq, 0, 0x02, nil)
	deadline := time.After(5 * time.Second)
	var synAck tcpPart
	for {
		select {
		case raw := <-adapter.Inbound:
			if len(raw) < 40 || raw[0]>>4 != 4 || raw[9] != 6 {
				continue
			}
			seg := readSegment(t, raw)
			if seg.src != dst || seg.srcPort != dstPort || seg.dstPort != srcPort {
				continue
			}
			if seg.flags&0x04 != 0 {
				return nil, true // RST
			}
			if seg.flags&0x12 == 0x12 {
				synAck = seg
				goto handshook
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SYN-ACK or RST from %s:%d", dst, dstPort)
		}
	}
handshook:
	// ACK the SYN-ACK and send payload.
	adapter.Outbound <- segment(src, dst, srcPort, dstPort, firstSeq+1, synAck.seq+1, 0x10, nil)
	if len(send) > 0 {
		adapter.Outbound <- segment(src, dst, srcPort, dstPort, firstSeq+1, synAck.seq+1, 0x18, send)
	}
	// Read data until FIN or RST or timeout.
	clientSeq := firstSeq + 1 + uint32(len(send))
	serverSeq := synAck.seq + 1
	readDeadline := time.After(5 * time.Second)
	for {
		select {
		case raw := <-adapter.Inbound:
			if len(raw) < 40 || raw[0]>>4 != 4 || raw[9] != 6 {
				continue
			}
			seg := readSegment(t, raw)
			if seg.src != dst || seg.srcPort != dstPort || seg.dstPort != srcPort {
				continue
			}
			if len(seg.payload) > 0 {
				reply = append(reply, seg.payload...)
				serverSeq = seg.seq + uint32(len(seg.payload))
				adapter.Outbound <- segment(src, dst, srcPort, dstPort, clientSeq, serverSeq, 0x10, nil)
			}
			if seg.flags&0x04 != 0 {
				return reply, len(reply) == 0
			}
			if seg.flags&0x01 != 0 {
				adapter.Outbound <- segment(src, dst, srcPort, dstPort, clientSeq, serverSeq+1, 0x11, nil)
				return reply, false
			}
		case <-readDeadline:
			return reply, false
		}
	}
}

// startEchoTCP starts a real 127.0.0.1 TCP server that reads one chunk, replies
// with replyText, and closes the connection.
func startEchoTCP(t *testing.T, network, addr, replyText string) (uint16, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, replyText)
			}(c)
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	return port, &hits, func() { _ = ln.Close() }
}

// startEchoUDP starts a real 127.0.0.1 UDP socket that echoes "<prefix><data>".
func startEchoUDP(t *testing.T, network string, laddr *net.UDPAddr, prefix string) (uint16, *atomic.Int32, chan uint16, func()) {
	t.Helper()
	pc, err := net.ListenUDP(network, laddr)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	fromPorts := make(chan uint16, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			select {
			case fromPorts <- uint16(from.Port):
			default:
			}
			_, _ = pc.WriteToUDP(append([]byte(prefix), buf[:n]...), from)
		}
	}()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	return port, &hits, fromPorts, func() { _ = pc.Close() }
}

// readUDPReply waits for a UDP IPv4 packet from dst:dstPort to src:srcPort.
func readUDPReply(t testing.TB, adapter *tuntest.ChannelTUN, dst netip.Addr, dstPort, srcPort uint16, within time.Duration) ([]byte, bool) {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case raw := <-adapter.Inbound:
			if len(raw) < 28 || raw[0]>>4 != 4 || raw[9] != 17 {
				continue
			}
			s := netip.AddrFrom4([4]byte(raw[12:16]))
			sp := binary.BigEndian.Uint16(raw[20:22])
			dp := binary.BigEndian.Uint16(raw[22:24])
			if s == dst && sp == dstPort && dp == srcPort {
				return slices.Clone(raw[28:]), true
			}
		case <-deadline:
			return nil, false
		}
	}
}

// tcp6Seg builds an IPv6 TCP packet from src to dst with valid checksum.
func tcp6Seg(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) []byte {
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
	from, to := src.As16(), dst.As16()
	seg := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12], seg[13] = 5<<4, flags
	binary.BigEndian.PutUint16(seg[14:16], 0xffff)
	copy(seg[20:], payload)
	var ph [8]byte
	binary.BigEndian.PutUint32(ph[0:4], uint32(len(seg)))
	ph[7] = 6
	binary.BigEndian.PutUint16(seg[16:18], sum(from[:], to[:], ph[:], seg))

	pkt := make([]byte, 40+len(seg))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(seg)))
	pkt[6], pkt[7] = 6, 64
	copy(pkt[8:24], from[:])
	copy(pkt[24:40], to[:])
	copy(pkt[40:], seg)
	return pkt
}

// TestPart4ProcessTCP tests "process <own port>" for TCP:
//   - own port (in adapter network and external) succeeds, data flows, conns shows To
//   - port of another program is refused, 0 connections reach it
//   - port where nobody listens is refused
//   - port that changes owner between pre-connect check and post-connect peer check
//     is reset immediately with 0 bytes transferred
//   - ping answered with process is refused and gets default
func TestPart4ProcessTCP(t *testing.T) {
	ownPort, ownHits, closeOwn := startEchoTCP(t, "tcp4", "127.0.0.1:0", "owned-reply")
	defer closeOwn()
	otherPort, otherHits, closeOther := startEchoTCP(t, "tcp4", "127.0.0.1:0", "other-reply")
	defer closeOther()
	// Listener used for the owner-change TOCTOU test: counts accepted conns
	// and bytes read.
	raceLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raceLn.Close()
	racePort := uint16(raceLn.Addr().(*net.TCPAddr).Port)
	var raceBytes atomic.Int64
	go func() {
		for {
			c, err := raceLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				n, _ := io.Copy(io.Discard, c)
				raceBytes.Add(n)
			}(c)
		}
	}()

	// Pick an unused port where nobody listens.
	freeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nobodyPort := uint16(freeLn.Addr().(*net.TCPAddr).Port)
	_ = freeLn.Close()

	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = 1500
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("proc", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide, cxmgr.ControlProcess}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "proc instance running", func() bool { return sys.latest("proc") != nil })
	tree := sys.latest("proc")

	// Set ownership policy: ownPort owned (both listener & peer); racePort
	// passes listener check but FAILS post-connect peer check (owner changed!);
	// otherPort and nobodyPort fail listener check.
	tree.onListen = func(proto string, port uint16) (bool, error) {
		return proto == "tcp" && (port == ownPort || port == racePort), nil
	}
	tree.onTCPPeer = func(p, _ uint16) (bool, error) {
		return p == ownPort, nil
	}

	rawEcho := newRawWays()
	te.mu.Lock()
	prevSockets := te.sockets
	te.sockets = func(o *forward.Options) {
		prevSockets(o)
		o.ListenEcho = func(string, string) (net.PacketConn, error) { return rawEcho, nil }
	}
	te.mu.Unlock()
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()

	// Helper to answer the next question once it actually arrives on stdin,
	// returning a channel closed once the answer has been written (so the
	// caller does not race with waitAsk on tree.lines).
	answerNext := func(answer string) <-chan struct{} {
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			num := tree.waitAsk(t, 3*time.Second)
			tree.say(fmt.Sprintf("@tuntap answer %d %s", num, answer))
		}()
		return sent
	}

	// 1. Own port on adapter address 10.10.0.9:8080 -> succeeds!
	sent1 := answerNext(fmt.Sprintf("process %d", ownPort))
	reply, rst := tcpHandshakeAndExchange(t, adapter, me, netip.MustParseAddr("10.10.0.9"), 41001, 8080, []byte("hello"))
	<-sent1
	if rst || string(reply) != "owned-reply" {
		t.Fatalf("own port TCP: reply=%q rst=%v; want owned-reply, false", reply, rst)
	}
	if ownHits.Load() != 1 {
		t.Errorf("own listener got %d hits; want 1", ownHits.Load())
	}
	// Verify "process 1 <port>" arrived on the program's stdin!
	tree.expectStdin(t, "process 1 ", 3*time.Second)
	// Verify conns records By="proc" and To="127.0.0.1:<ownPort>".
	wantTo := fmt.Sprintf("127.0.0.1:%d", ownPort)
	foundConn := false
	for _, c := range te.e.Conns() {
		if c.Dst == "10.10.0.9" && c.DstPort == 8080 && c.By == "proc" && c.To == wantTo && c.Verdict == api.VerdictAllow {
			foundConn = true
		}
	}
	if !foundConn {
		t.Errorf("conns missing process entry with To=%q: %+v", wantTo, te.e.Conns())
	}

	// 2. Port of another program -> refused, client gets RST, other program untouched.
	sent2 := answerNext(fmt.Sprintf("process %d", otherPort))
	_, rst = tcpHandshakeAndExchange(t, adapter, me, netip.MustParseAddr("10.10.0.9"), 41002, 8080, []byte("secret"))
	<-sent2
	if !rst {
		t.Error("process to another program's port was not reset")
	}
	tree.expectStdin(t, "refused answer 2 ", 3*time.Second)
	if otherHits.Load() != 0 {
		t.Errorf("another program's listener got %d connections; want 0", otherHits.Load())
	}

	// 3. Port where nobody listens -> refused, client gets RST.
	sent3 := answerNext(fmt.Sprintf("process %d", nobodyPort))
	_, rst = tcpHandshakeAndExchange(t, adapter, me, netip.MustParseAddr("10.10.0.9"), 41003, 8080, nil)
	<-sent3
	if !rst {
		t.Error("process to port with nobody listening was not reset")
	}
	tree.expectStdin(t, "refused answer 3 ", 3*time.Second)

	// 4. Port changes owner between pre-connect check and established TCP peer check ->
	// client gets RST before handshake completes and 0 bytes reach the new owner!
	sent4 := answerNext(fmt.Sprintf("process %d", racePort))
	_, rst = tcpHandshakeAndExchange(t, adapter, me, netip.MustParseAddr("10.10.0.9"), 41004, 8080, []byte("must-not-arrive"))
	<-sent4
	if !rst {
		t.Error("process to port whose owner changed was not reset")
	}
	time.Sleep(100 * time.Millisecond)
	if raceBytes.Load() != 0 {
		t.Errorf("%d bytes reached listener after owner change; want 0", raceBytes.Load())
	}

	// 5. Ping answered with process -> refused, gets default deny (never sent).
	sent5 := answerNext(fmt.Sprintf("process %d", ownPort))
	adapter.Outbound <- echoOfMachine(me, web, 0x2222, 1)
	<-sent5
	tree.expectStdin(t, "refused answer 5 ", 3*time.Second)
	waitConns(t, te, 2*time.Second, "default")
	rawEcho.mu.Lock()
	sentPings := len(rawEcho.sent)
	rawEcho.mu.Unlock()
	if sentPings != 0 {
		t.Errorf("%d pings went out after refused process; want 0", sentPings)
	}
}

// TestPart4ProcessUDP tests "process <own port>" for UDP:
//   - own port receives datagram and reply returns from original destination
//   - port of another program and unused port are refused (0 datagrams)
//   - port that changes owner after decision check and before send sends 0 datagrams
func TestPart4ProcessUDP(t *testing.T) {
	ownPort, ownHits, ownFromPorts, closeOwn := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "udp-own:")
	defer closeOwn()
	otherPort, otherHits, _, closeOther := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "udp-other:")
	defer closeOther()
	racePort, raceHits, _, closeRace := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "udp-race:")
	defer closeRace()

	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = 1500
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("proc", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide, cxmgr.ControlProcess}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "proc running", func() bool { return sys.latest("proc") != nil })
	tree := sys.latest("proc")

	var raceChecks atomic.Int32
	tree.onListen = func(proto string, port uint16) (bool, error) {
		if proto != "udp" {
			return false, nil
		}
		if port == ownPort {
			return true, nil
		}
		if port == racePort {
			// Pass first check (at Decide), fail second check (before send) to
			// simulate port changing owner between decision and send!
			return raceChecks.Add(1) == 1, nil
		}
		return false, nil
	}

	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	dst := netip.MustParseAddr("10.10.0.9")

	answerNext := func(answer string) <-chan struct{} {
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			num := tree.waitAsk(t, 3*time.Second)
			tree.say(fmt.Sprintf("@tuntap answer %d %s", num, answer))
		}()
		return sent
	}

	// 1. Own UDP port -> datagram echoed back from 10.10.0.9:5353, and
	// "process 1 <ephemeralPort>" matches the exact sender port seen by UDP!
	sent1 := answerNext(fmt.Sprintf("process %d", ownPort))
	adapter.Outbound <- udpTo(dst, me, 42001, 5353, []byte("ping-udp"))
	got, ok := readUDPReply(t, adapter, dst, 5353, 42001, 3*time.Second)
	<-sent1
	if !ok || string(got) != "udp-own:ping-udp" {
		t.Fatalf("UDP process reply = %q (ok=%v); want udp-own:ping-udp", got, ok)
	}
	if ownHits.Load() != 1 {
		t.Errorf("own UDP socket hits = %d; want 1", ownHits.Load())
	}
	seenPort := <-ownFromPorts
	tree.expectStdin(t, fmt.Sprintf("process 1 %d", seenPort), 3*time.Second)

	// 2. Port of another program -> refused, 0 datagrams.
	sent2 := answerNext(fmt.Sprintf("process %d", otherPort))
	adapter.Outbound <- udpTo(dst, me, 42002, 5353, []byte("nope"))
	<-sent2
	tree.expectStdin(t, "refused answer 2 ", 3*time.Second)
	if _, ok := readUDPReply(t, adapter, dst, 5353, 42002, 200*time.Millisecond); ok {
		t.Error("got reply from another program's UDP port")
	}
	if otherHits.Load() != 0 {
		t.Errorf("other UDP socket received %d datagrams; want 0", otherHits.Load())
	}

	// 3. Port changes owner between Decide check and pre-send check -> 0 datagrams!
	sent3 := answerNext(fmt.Sprintf("process %d", racePort))
	adapter.Outbound <- udpTo(dst, me, 42003, 5353, []byte("raced"))
	<-sent3
	if _, ok := readUDPReply(t, adapter, dst, 5353, 42003, 300*time.Millisecond); ok {
		t.Error("got reply after UDP port changed owner")
	}
	if raceHits.Load() != 0 {
		t.Errorf("raced UDP socket received %d datagrams; want 0", raceHits.Load())
	}
}

// TestPart4Forward tests forward:
//   - every refused target (adapter network, port 0, broadcasts, multicast,
//     link-local, unspecified, machine's own IP, zone, 4-in-6, ping)
//   - forward to loopback (TCP and UDP, plus IPv4 -> IPv6 ::1 family change)
//   - deny list over the new place (at start AND after list change while open)
func TestPart4Forward(t *testing.T) {
	loopTCPPort, _, closeTCP := startEchoTCP(t, "tcp4", "127.0.0.1:0", "fwd-tcp-ok")
	defer closeTCP()
	loopUDPPort, _, _, closeUDP := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "fwd-udp:")
	defer closeUDP()

	// Also start a long-lived TCP server on 127.0.0.1 for testing reask()
	// closing an open forwarded connection when a deny rule is added.
	holdLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holdLn.Close()
	holdPort := uint16(holdLn.Addr().(*net.TCPAddr).Port)
	holdAccepted := make(chan net.Conn, 1)
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			holdAccepted <- c
		}
	}()

	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = 1500
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("fwd", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide, cxmgr.ControlForward}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "fwd running", func() bool { return sys.latest("fwd") != nil })
	tree := sys.latest("fwd")

	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	dst := netip.MustParseAddr("10.10.0.9")

	answerNext := func(answer string) {
		go func() {
			n := tree.waitAsk(t, 3*time.Second)
			tree.say(fmt.Sprintf("@tuntap answer %d %s", n, answer))
		}()
	}

	// 1. Every place that is refused for forward.
	refusedTargets := []struct {
		name   string
		target string
	}{
		{"adapter network", "10.10.0.9 80"},
		{"tuntap address in adapter network", "10.10.0.1 80"},
		{"port 0", "192.0.2.7 0"},
		{"limited broadcast", "255.255.255.255 80"},
		{"subnet .255 broadcast", "192.0.2.255 80"},
		{"directed interface broadcast", "198.51.100.15 80"},
		{"loopback .255 broadcast", "127.255.255.255 80"},
		{"IPv4 multicast", "224.0.0.1 80"},
		{"IPv6 multicast", "ff02::1 80"},
		{"IPv4 link-local", "169.254.1.1 80"},
		{"IPv6 link-local", "fe80::1 80"},
		{"IPv4 unspecified", "0.0.0.0 80"},
		{"IPv6 unspecified", ":: 80"},
		{"machine own non-loopback address", "198.51.100.2 80"},
		{"address with zone", "fe80::1%eth0 80"},
		{"IPv4-in-IPv6", "::ffff:192.0.2.7 80"},
	}
	for i, tc := range refusedTargets {
		answerNext("forward " + tc.target)
		_, rst := tcpHandshakeAndExchange(t, adapter, me, dst, uint16(43000+i), 8080, nil)
		if !rst {
			t.Errorf("forward to %s (%s) was not refused", tc.name, tc.target)
		}
	}

	// 2. Forward TCP to loopback (127.0.0.1) succeeds and conns shows To!
	answerNext(fmt.Sprintf("forward 127.0.0.1 %d", loopTCPPort))
	reply, rst := tcpHandshakeAndExchange(t, adapter, me, dst, 43100, 8080, []byte("hi"))
	if rst || string(reply) != "fwd-tcp-ok" {
		t.Fatalf("forward TCP to loopback: reply=%q rst=%v; want fwd-tcp-ok, false", reply, rst)
	}
	wantTCPTo := fmt.Sprintf("127.0.0.1:%d", loopTCPPort)
	foundTCP := false
	for _, c := range te.e.Conns() {
		if c.SrcPort == 43100 && c.By == "fwd" && c.To == wantTCPTo {
			foundTCP = true
		}
	}
	if !foundTCP {
		t.Errorf("conns missing forwarded TCP entry with To=%q: %+v", wantTCPTo, te.e.Conns())
	}

	// 3. Forward UDP to loopback (127.0.0.1) succeeds and conns shows To!
	answerNext(fmt.Sprintf("forward 127.0.0.1 %d", loopUDPPort))
	adapter.Outbound <- udpTo(dst, me, 43101, 9090, []byte("hello-udp"))
	gotUDP, ok := readUDPReply(t, adapter, dst, 9090, 43101, 3*time.Second)
	if !ok || string(gotUDP) != "fwd-udp:hello-udp" {
		t.Fatalf("forward UDP to loopback: reply=%q ok=%v; want fwd-udp:hello-udp", gotUDP, ok)
	}

	// 4. Forward IPv4 connection to IPv6 loopback (::1) — family change works!
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		port6 := uint16(ln6.Addr().(*net.TCPAddr).Port)
		go func() {
			if c, err := ln6.Accept(); err == nil {
				defer c.Close()
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "fwd-v6-ok")
			}
		}()
		answerNext(fmt.Sprintf("forward ::1 %d", port6))
		reply6, rst6 := tcpHandshakeAndExchange(t, adapter, me, dst, 43102, 8080, []byte("v4-to-v6"))
		_ = ln6.Close()
		if rst6 || string(reply6) != "fwd-v6-ok" {
			t.Errorf("IPv4->IPv6 loopback forward: reply=%q rst=%v; want fwd-v6-ok, false", reply6, rst6)
		}
	}

	// 5. Deny list over the NEW place at start refuses the forward!
	denyRule := fmt.Sprintf("127.0.0.1 tcp %d", loopTCPPort)
	if err := te.e.AddRule(context.Background(), api.ListDeny, denyRule); err != nil {
		t.Fatal(err)
	}
	answerNext(fmt.Sprintf("forward 127.0.0.1 %d", loopTCPPort))
	_, rst = tcpHandshakeAndExchange(t, adapter, me, dst, 43103, 8080, nil)
	if !rst {
		t.Error("forward to a destination named by the deny list was not refused")
	}

	// 6. Deny list changed WHILE a forwarded connection is open -> reask()
	// checks the forwarded destination and closes the connection immediately!
	answerNext(fmt.Sprintf("forward 127.0.0.1 %d", holdPort))
	const holdSeq uint32 = 2000
	adapter.Outbound <- segment(me, dst, 43104, 8080, holdSeq, 0, 0x02, nil)
	var synAck tcpPart
	waitFor(t, "SYN-ACK for open forwarded connection", func() bool {
		select {
		case raw := <-adapter.Inbound:
			if len(raw) >= 40 && raw[0]>>4 == 4 && raw[9] == 6 {
				seg := readSegment(t, raw)
				if seg.srcPort == 8080 && seg.dstPort == 43104 && seg.flags&0x12 == 0x12 {
					synAck = seg
					return true
				}
			}
		default:
		}
		return false
	})
	adapter.Outbound <- segment(me, dst, 43104, 8080, holdSeq+1, synAck.seq+1, 0x10, nil)
	var upstream net.Conn
	select {
	case upstream = <-holdAccepted:
	case <-time.After(5 * time.Second):
		t.Fatal("forwarded hold connection was not dialed")
	}
	defer upstream.Close()
	closedCh := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, upstream)
		close(closedCh)
	}()
	// Now deny the NEW place (127.0.0.1 tcp holdPort); original destination
	// 10.10.0.9:8080 is NOT denied!
	if err := te.e.AddRule(context.Background(), api.ListDeny, fmt.Sprintf("127.0.0.1 tcp %d", holdPort)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("open forwarded connection was not closed when deny list named its new destination")
	}
	// Verify conns updated the entry to deny.
	waitFor(t, "forwarded entry marked deny after reask", func() bool {
		for _, c := range te.e.Conns() {
			if c.SrcPort == 43104 && c.Verdict == api.VerdictDeny && c.By == cxmgr.ByDeny {
				return true
			}
		}
		return false
	})
}

// TestPart4AnswerWithoutWord tests that an instance with decide (and without
// forward or process) has forward/process answers refused and the connection
// gets the default of the lists.
func TestPart4AnswerWithoutWord(t *testing.T) {
	loopPort, hits, closeLoop := startEchoTCP(t, "tcp4", "127.0.0.1:0", "should-not-run")
	defer closeLoop()

	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = 1500
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("dec", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide} // neither forward nor process!
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "dec running", func() bool { return sys.latest("dec") != nil })
	tree := sys.latest("dec")
	tree.onListen = func(string, uint16) (bool, error) { return true, nil }
	tree.onTCPPeer = func(uint16, uint16) (bool, error) { return true, nil }

	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	dst := netip.MustParseAddr("10.10.0.9")

	// Try forward without forward word -> refused, default deny (RST).
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		n := tree.waitAsk(t, 3*time.Second)
		tree.say(fmt.Sprintf("@tuntap answer %d forward 127.0.0.1 %d", n, loopPort))
	}()
	_, rst := tcpHandshakeAndExchange(t, adapter, me, dst, 44001, 8080, nil)
	<-done1
	if !rst {
		t.Error("forward without forward word was not refused")
	}
	tree.expectStdin(t, "refused answer 1 ", 3*time.Second)

	// Try process without process word -> refused, default deny (RST).
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		n := tree.waitAsk(t, 3*time.Second)
		tree.say(fmt.Sprintf("@tuntap answer %d process %d", n, loopPort))
	}()
	_, rst = tcpHandshakeAndExchange(t, adapter, me, dst, 44002, 8080, nil)
	<-done2
	if !rst {
		t.Error("process without process word was not refused")
	}
	tree.expectStdin(t, "refused answer 2 ", 3*time.Second)
	if hits.Load() != 0 {
		t.Errorf("loopback listener got %d hits; want 0", hits.Load())
	}
}

// TestPart4OpenPorts tests every requirement of section 5.3:
//   - port open (TCP & UDP), port list, port close
//   - connecting at tuntap's IPv4 (10.10.0.1) and IPv6 (fd00::1) address
//   - no question asked of a running decider instance
//   - 17th port refused
//   - port of another instance refused (open & close, hidden from list)
//   - unowned port refused
//   - port not open refused at once (TCP RST, no question, no conns entry)
//   - deny list over an open port
//   - ports closed automatically at process exit, at cx stop, and at cx restart
func TestPart4OpenPorts(t *testing.T) {
	tcpOwn, _, closeTCP := startEchoTCP(t, "tcp4", "127.0.0.1:0", "open-port-tcp")
	defer closeTCP()
	udpOwn, _, _, closeUDP := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "open-port-udp:")
	defer closeUDP()

	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.SecondAddress = netip.MustParseAddr("fd00::2")
	cfg.Routes = []netip.Prefix{
		netip.MustParsePrefix("10.10.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
	}
	cfg.CX.AskMs = 1500
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("dec", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide}
			i.Autostart = true
		}),
		cxInstance("p1", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlPorts}
			i.Autostart = true
		}),
		cxInstance("p2", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlPorts}
			i.Autostart = true
		}),
	}
	// Configure PortOwner checks on every newly started tree of p1/p2.
	sys.onStart = func(name string, tree *scriptedTree) {
		switch name {
		case "p1":
			tree.onListen = func(proto string, port uint16) (bool, error) {
				return (proto == "tcp" && port == tcpOwn) || (proto == "udp" && port == udpOwn), nil
			}
			tree.onTCPPeer = func(ownPort, _ uint16) (bool, error) {
				return ownPort == tcpOwn, nil
			}
		case "p2":
			tree.onListen = func(proto string, port uint16) (bool, error) {
				return proto == "tcp" && port == tcpOwn, nil
			}
			tree.onTCPPeer = func(ownPort, _ uint16) (bool, error) {
				return ownPort == tcpOwn, nil
			}
		}
	}

	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "all three instances running", func() bool {
		return sys.latest("dec") != nil && sys.latest("p1") != nil && sys.latest("p2") != nil
	})

	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	tuntap4 := netip.MustParseAddr("10.10.0.1")
	tuntap6 := netip.MustParseAddr("fd00::1")
	me6 := netip.MustParseAddr("fd00::2")

	// Helper to invoke Engine.control directly as a running instance's current process.
	cmdAs := func(inst, text string) string {
		t.Helper()
		// Grab the current procID from cxmgr via a real running process: we
		// pass ProcID: 0 only when testing non-process commands, OR get real
		// ProcID through actual stdout command! Let's get the real procID by
		// running through p1's stdout? Even simpler: inspect through Engine's
		// own control with the instance's real control words! Wait: to test
		// automatic cleanup on exit/stop/restart with real ProcID, send
		// "@tuntap port ..." through tree.say(...) and wait until the port
		// appears in Engine.ports!
		return te.e.control(cxmgr.Command{Instance: inst, May: []string{cxmgr.ControlPorts}, Text: text})
	}
	sayPort := func(inst, text string) {
		t.Helper()
		sys.latest(inst).say("@tuntap " + text)
	}
	hasOpenPort := func(proto uint8, port uint16, inst string) bool {
		te.e.portsMu.Lock()
		defer te.e.portsMu.Unlock()
		e, ok := te.e.ports[portKey{proto: proto, port: port}]
		return ok && e.instance == inst
	}

	// 1. Open TCP 8080 and UDP 8081 via p1's real stdout command path!
	sayPort("p1", fmt.Sprintf("port open tcp 8080 %d", tcpOwn))
	sayPort("p1", fmt.Sprintf("port open udp 8081 %d", udpOwn))
	waitFor(t, "p1 ports opened", func() bool {
		return hasOpenPort(forward.ProtoTCP, 8080, "p1") && hasOpenPort(forward.ProtoUDP, 8081, "p1")
	})

	// port list shows both ports for p1, and 0 for p2!
	if got := cmdAs("p1", "port list"); got != fmt.Sprintf("ok 2 tcp:8080->%d udp:8081->%d", tcpOwn, udpOwn) {
		t.Errorf("p1 port list = %q", got)
	}
	if got := cmdAs("p2", "port list"); got != "ok 0" {
		t.Errorf("p2 port list = %q; want ok 0 (must not see p1's ports)", got)
	}

	// 2. Connect to 10.10.0.1:8080 (TCP) -> answered directly with NO question
	// asked of dec (note dec never answers any ask, so if a question were asked
	// it would time out and fail!).
	reply, rst := tcpHandshakeAndExchange(t, adapter, me, tuntap4, 45001, 8080, []byte("hi-port"))
	if rst || string(reply) != "open-port-tcp" {
		t.Fatalf("open port TCP on 10.10.0.1:8080: reply=%q rst=%v; want open-port-tcp, false", reply, rst)
	}
	wantTo := fmt.Sprintf("127.0.0.1:%d", tcpOwn)
	foundPortConn := false
	for _, c := range te.e.Conns() {
		if c.Dst == "10.10.0.1" && c.DstPort == 8080 && c.By == "p1" && c.To == wantTo && c.Verdict == api.VerdictAllow {
			foundPortConn = true
		}
	}
	if !foundPortConn {
		t.Errorf("conns missing open-port entry: %+v", te.e.Conns())
	}

	// 3. Connect to 10.10.0.1:8081 (UDP) -> answered directly!
	adapter.Outbound <- udpTo(tuntap4, me, 45002, 8081, []byte("hi-udp"))
	gotUDP, ok := readUDPReply(t, adapter, tuntap4, 8081, 45002, 3*time.Second)
	if !ok || string(gotUDP) != "open-port-udp:hi-udp" {
		t.Fatalf("open port UDP on 10.10.0.1:8081: reply=%q ok=%v", gotUDP, ok)
	}

	// 4. Connect to fd00::1:8080 (IPv6 tuntap address!) -> reaches IPv4 127.0.0.1:tcpOwn!
	adapter.Outbound <- tcp6Seg(me6, tuntap6, 45003, 8080, 3000, 0, 0x02, nil)
	gotSynAck6 := false
	deadline6 := time.After(3 * time.Second)
	for !gotSynAck6 {
		select {
		case raw := <-adapter.Inbound:
			if len(raw) >= 60 && raw[0]>>4 == 6 && raw[6] == 6 {
				if binary.BigEndian.Uint16(raw[40:42]) == 8080 &&
					binary.BigEndian.Uint16(raw[42:44]) == 45003 &&
					raw[53]&0x12 == 0x12 {
					gotSynAck6 = true
				}
			}
		case <-deadline6:
			t.Fatal("open port on IPv6 tuntap address fd00::1:8080 did not answer SYN-ACK")
		}
	}

	// 5. A port that is NOT open at 10.10.0.1:9999 -> immediate TCP RST, no conns entry!
	_, rst = tcpHandshakeAndExchange(t, adapter, me, tuntap4, 45004, 9999, nil)
	if !rst {
		t.Error("closed port 10.10.0.1:9999 was not reset at once")
	}
	for _, c := range te.e.Conns() {
		if c.Dst == "10.10.0.1" && c.DstPort == 9999 {
			t.Errorf("closed port created unexpected conns entry: %+v", c)
		}
	}

	// 6. Deny list over an open port: deny 10.10.0.1 tcp 8080 blocks it!
	if err := te.e.AddRule(context.Background(), api.ListDeny, "10.10.0.1 tcp 8080"); err != nil {
		t.Fatal(err)
	}
	adapter.Outbound <- segment(me, tuntap4, 45005, 8080, 4000, 0, 0x02, nil)
	select {
	case raw := <-adapter.Inbound:
		if len(raw) >= 40 && raw[0]>>4 == 4 && raw[9] == 6 {
			seg := readSegment(t, raw)
			if seg.dstPort == 45005 {
				t.Errorf("denied open port answered packet: %+v", seg)
			}
		}
	case <-time.After(200 * time.Millisecond):
	}
	if err := te.e.RemoveRule(context.Background(), api.ListDeny, "10.10.0.1 tcp 8080"); err != nil {
		t.Fatal(err)
	}

	// 7. Port of another instance: p2 cannot open 8080 or close p1's 8080.
	if got := cmdAs("p2", fmt.Sprintf("port open tcp 8080 %d", tcpOwn)); !strings.HasPrefix(got, "refused ") {
		t.Errorf("p2 opening p1's port 8080 gave %q; want refused", got)
	}
	if got := cmdAs("p2", "port close tcp 8080"); !strings.HasPrefix(got, "error ") {
		t.Errorf("p2 closing p1's port 8080 gave %q; want error", got)
	}

	// 8. Unowned own-port is refused.
	if got := cmdAs("p1", "port open tcp 8082 1"); !strings.HasPrefix(got, "refused ") {
		t.Errorf("opening unowned own port 1 gave %q; want refused", got)
	}

	// 9. 17th port is refused (p1 already has 2 open: 8080 and 8081; open 14 more = 16).
	for p := uint16(8100); p < 8114; p++ {
		if got := cmdAs("p1", fmt.Sprintf("port open tcp %d %d", p, tcpOwn)); got != "ok" {
			t.Fatalf("opening port %d gave %q; want ok", p, got)
		}
	}
	if got := cmdAs("p1", fmt.Sprintf("port open tcp 8200 %d", tcpOwn)); !strings.HasPrefix(got, "refused ") {
		t.Errorf("17th port gave %q; want refused", got)
	}

	// 10. Explicit port close removes one port, allowing another.
	if got := cmdAs("p1", "port close tcp 8100"); got != "ok" {
		t.Errorf("port close 8100 gave %q; want ok", got)
	}
	if got := cmdAs("p1", fmt.Sprintf("port open tcp 8200 %d", tcpOwn)); got != "ok" {
		t.Errorf("opening port after close gave %q; want ok", got)
	}

	// 11. Closed on cx stop: stop p1 -> all its ports disappear immediately!
	if _, err := te.e.CXStop("p1"); err != nil {
		t.Fatal(err)
	}
	if hasOpenPort(forward.ProtoTCP, 8080, "p1") || hasOpenPort(forward.ProtoUDP, 8081, "p1") {
		t.Fatal("p1 ports stayed open after CXStop")
	}
	_, rst = tcpHandshakeAndExchange(t, adapter, me, tuntap4, 45006, 8080, nil)
	if !rst {
		t.Error("port 8080 was not reset after p1 stopped")
	}

	// 12. Closed on cx restart: start p1, open 8080, restart p1 -> 8080 is gone!
	if _, err := te.e.CXStart("p1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "p1 restarted", func() bool {
		st, err := te.e.cx.Status("p1")
		return err == nil && st.State == cxmgr.StateRunning
	})
	sayPort("p1", fmt.Sprintf("port open tcp 8080 %d", tcpOwn))
	waitFor(t, "p1 re-opened 8080", func() bool { return hasOpenPort(forward.ProtoTCP, 8080, "p1") })
	if _, err := te.e.CXRestart("p1"); err != nil {
		t.Fatal(err)
	}
	if hasOpenPort(forward.ProtoTCP, 8080, "p1") {
		t.Fatal("p1 port 8080 stayed open after CXRestart")
	}

	// 13. Closed when process ends by itself!
	sayPort("p1", fmt.Sprintf("port open tcp 8080 %d", tcpOwn))
	waitFor(t, "p1 opened 8080 before exit", func() bool { return hasOpenPort(forward.ProtoTCP, 8080, "p1") })
	sys.latest("p1").exitSelf()
	waitFor(t, "p1 port 8080 closed after exit", func() bool {
		return !hasOpenPort(forward.ProtoTCP, 8080, "p1")
	})

	// And now p2 can open 8080!
	sayPort("p2", fmt.Sprintf("port open tcp 8080 %d", tcpOwn))
	waitFor(t, "p2 took over port 8080", func() bool { return hasOpenPort(forward.ProtoTCP, 8080, "p2") })
}

// FuzzPortCommand fuzzes "@tuntap port ..." commands through Engine.control.
func FuzzPortCommand(f *testing.F) {
	f.Add("port open tcp 8080 7007")
	f.Add("port open udp 53 7008")
	f.Add("port open tcp 0 7007")
	f.Add("port open tcp 8080 0")
	f.Add("port open icmp 80 7007")
	f.Add("port open tcp 70000 7007")
	f.Add("port close tcp 8080")
	f.Add("port close udp 0")
	f.Add("port list")
	f.Add("port list extra")
	f.Add("port")
	f.Add("port open \x00 \n 1")

	te := newTestEngine(f, downConfig())
	te.e.checkListener = func(string, uint64, string, uint16) (bool, error) { return true, nil }

	f.Fuzz(func(t *testing.T, cmd string) {
		ans := te.e.control(cxmgr.Command{
			Instance: "fuzz",
			May:      []string{cxmgr.ControlPorts},
			Text:     cmd,
		})
		word, _, _ := strings.Cut(ans, " ")
		if word != "ok" && word != "refused" && word != "error" {
			t.Fatalf("control(%q) = %q; must begin with ok, refused or error", cmd, ans)
		}
		if len(ans) > cxmgr.MaxAnswer {
			t.Fatalf("control(%q) exceeded MaxAnswer: %d", cmd, len(ans))
		}
		if strings.ContainsAny(ans, "\r\n\x00") {
			t.Fatalf("control(%q) returned control characters: %q", cmd, ans)
		}
		te.e.portsMu.Lock()
		n := len(te.e.ports)
		te.e.portsMu.Unlock()
		if n > maxPortsPerInstance {
			t.Fatalf("fuzz instance exceeded %d ports: %d", maxPortsPerInstance, n)
		}
	})
}

// FuzzApplyProgramAnswer fuzzes parsing and validation of accept, block,
// forward, and process answer lines in Engine.applyProgramAnswer.
func FuzzApplyProgramAnswer(f *testing.F) {
	f.Add("accept")
	f.Add("block")
	f.Add("forward 192.0.2.7 8443")
	f.Add("forward 127.0.0.1 8080")
	f.Add("forward ::1 8080")
	f.Add("forward 192.0.2.7 0")
	f.Add("forward 10.10.0.9 80")
	f.Add("forward fe80::1%eth0 80")
	f.Add("forward ::ffff:192.0.2.7 80")
	f.Add("process 7007")
	f.Add("process 0")
	f.Add("process 99999")
	f.Add("process 7007 extra")
	f.Add("accept extra")
	f.Add("")

	te := newTestEngine(f, downConfig())
	te.e.checkListener = func(string, uint64, string, uint16) (bool, error) { return true, nil }
	te.e.checkTCPPeer = func(string, uint64, uint16, uint16) (bool, error) { return true, nil }

	f.Fuzz(func(t *testing.T, said string) {
		q := forward.Question{
			ID: 1, Proto: forward.ProtoTCP,
			Src: me, SrcPort: 50000,
			Dst: web, DstPort: 443,
			CanForward: func(a netip.Addr) bool { return a.IsValid() && !a.IsUnspecified() && !a.IsMulticast() },
		}
		var ans forward.Answer
		ok := te.e.applyProgramAnswer(q, nil, "dec", 1, 1, said, &ans)
		if ok && ans.Action == forward.ActionForward && (!ans.Target.IsValid() || ans.Target.Port() == 0) {
			t.Fatalf("accepted invalid forward target for %q: %+v", said, ans)
		}
		if ok && ans.Action == forward.ActionProcess && (!ans.Target.IsValid() || ans.Target.Port() == 0) {
			t.Fatalf("accepted invalid process target for %q: %+v", said, ans)
		}
	})
}

// Verify that when Own returns an error, forward fails closed (refused).
func TestPart4ForwardFailsClosedWhenOwnUnknown(t *testing.T) {
	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = 1500
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("fwd", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide, cxmgr.ControlForward}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "fwd running", func() bool { return sys.latest("fwd") != nil })
	tree := sys.latest("fwd")

	te.mu.Lock()
	prevSockets := te.sockets
	te.sockets = func(o *forward.Options) {
		prevSockets(o)
		o.Own = func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	}
	te.mu.Unlock()

	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	dst := netip.MustParseAddr("10.10.0.9")

	// External address must fail closed when Own() errors.
	done := make(chan struct{})
	go func() {
		defer close(done)
		n := tree.waitAsk(t, 3*time.Second)
		tree.say(fmt.Sprintf("@tuntap answer %d forward 192.0.2.7 8443", n))
	}()
	_, rst := tcpHandshakeAndExchange(t, adapter, me, dst, 46001, 8080, nil)
	<-done
	if !rst {
		t.Error("forward to external address did not fail closed when Own() returned an error")
	}
	tree.expectStdin(t, "refused answer 1 ", 3*time.Second)
}
