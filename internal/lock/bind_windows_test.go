//go:build windows

package lock

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
	"github.com/skycoin/skycoin-cx-tuntap/internal/wintuntest"
)

// The checks of the design note M-Fixing, section 12, items 1 and 2, on
// this machine. They run only when they are asked, because they stop the
// network of this machine for a minute: an adapter of the test gets the
// route to everything, and the lock goes on. So they are started by a
// task of the scheduler, as SYSTEM, with the dead man's switch
// (TestHelperTakesTheLockOff) started first, in a task of its own:
//
//	set TUNTAP_LOCK_OFF_AFTER=240
//	lock.test.exe -test.run ^TestHelperTakesTheLockOff$ -test.v
//	set TUNTAP_LOCK_BIND=<host:port>
//	lock.test.exe -test.run ^TestTheBoundSocketsLeaveByTheCard$ -test.v
//
// TUNTAP_LOCK_BIND names the echo server on another machine
// (TestHelperAnswers). TUNTAP_LOCK_BIND_PING is what is pinged, without
// it the host of the server. TUNTAP_LOCK_BIND_LOCAL is the network of the
// server on the card of this machine, without it its network in /24.
// TUNTAP_LOCK_BIND6 is the server of IPv6, a link-local address with the
// zone of its own machine. The results are the lines that begin with
// RESULT.

// internet is outside the network of the card of the pair: a connection
// of TCP is made to tcp, a name is asked at dns, and ping is pinged. The
// address is TUNTAP_LOCK_BIND_INTERNET, 1.1.1.1 without it.
var internet = struct {
	tcp, dns netip.AddrPort
	ping     netip.Addr
}{}

const (
	bindAdapter = "tuntap-lock-bind"
	bindAddress = "10.99.0.2"
	waitFor     = 3 * time.Second // how long a connection waits to be made
	// ipv6UnicastIf is the option of Winsock that makes a socket of IPv6
	// leave by one interface (netcfg has it too, for the program).
	ipv6UnicastIf = 31
)

// TestHelperAnswers is no test. It is the echo server on another machine
// of the pair, started with TUNTAP_ANSWER=1: it answers a word on TCP and
// on UDP at the port 5201, for IPv4 on every address, and for IPv6 on
// TUNTAP_ANSWER_ON6 when it is given (a link-local address with its zone).
// It writes what came to it, next to the program, in answers.log.
func TestHelperAnswers(t *testing.T) {
	if os.Getenv("TUNTAP_ANSWER") == "" {
		t.Skip("it is the echo server of TestTheBoundSocketsLeaveByTheCard, on another machine")
	}
	log, err := os.OpenFile(filepath.Join(filepath.Dir(self()), "answers.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	say := func(format string, args ...any) {
		fmt.Fprintf(log, time.Now().Format("15:04:05 ")+format+"\n", args...)
	}
	for _, c := range []struct{ network, address string }{
		{"tcp4", ":5201"}, {"udp4", ":5201"},
		{"tcp6", os.Getenv("TUNTAP_ANSWER_ON6")}, {"udp6", os.Getenv("TUNTAP_ANSWER_ON6")},
	} {
		if c.address == "" {
			continue // no server of IPv6 was asked for
		}
		switch c.network[:3] {
		case "tcp":
			ln, err := net.Listen(c.network, c.address)
			if err != nil {
				t.Fatalf("listening on %s %s: %v", c.network, c.address, err)
			}
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						say("tcp from %s", conn.RemoteAddr())
						io.Copy(conn, conn)
					}()
				}
			}()
		case "udp":
			address, err := net.ResolveUDPAddr(c.network, c.address)
			if err != nil {
				t.Fatalf("%q: %v", c.address, err)
			}
			conn, err := net.ListenUDP(c.network, address)
			if err != nil {
				t.Fatalf("listening on %s %s: %v", c.network, c.address, err)
			}
			go func() {
				buf := make([]byte, 4096)
				for {
					n, from, err := conn.ReadFrom(buf)
					if err != nil {
						return
					}
					say("udp from %s", from)
					conn.WriteTo(buf[:n], from)
				}
			}()
		}
		say("listening on %s %s", c.network, c.address)
	}
	fmt.Println("RESULT: the echo server answers")
	select {}
}

// TestTheBoundSocketsLeaveByTheCard is section 12, items 1 and 2 of the
// design note M-Fixing, on this machine:
//
//  1. With the route to everything in an adapter, a socket bound with
//     IP_UNICAST_IF leaves by the card and reaches the echo server, and a
//     socket that is not bound does not. The same under the lock, with
//     the permit of the program (section 2.5).
//  2. A route of the local network in the adapter, with a smaller metric
//     than the one of the card: what goes to that network goes into the
//     adapter, bound or not, and a bound socket still leaves by the card.
func TestTheBoundSocketsLeaveByTheCard(t *testing.T) {
	where := os.Getenv("TUNTAP_LOCK_BIND")
	if where == "" {
		t.Skip("it runs only when TUNTAP_LOCK_BIND names the echo server of another machine: " +
			"it stops the network of this machine for a minute")
	}
	server, err := netip.ParseAddrPort(where)
	if err != nil || !server.Addr().Is4() {
		t.Fatalf("TUNTAP_LOCK_BIND %q is no address of IPv4 and no port", where)
	}
	ping := server.Addr()
	if p := os.Getenv("TUNTAP_LOCK_BIND_PING"); p != "" {
		if ping, err = netip.ParseAddr(p); err != nil || !ping.Is4() {
			t.Fatalf("TUNTAP_LOCK_BIND_PING %q is no address of IPv4", p)
		}
	}
	local := os.Getenv("TUNTAP_LOCK_BIND_LOCAL")
	if local == "" {
		ip := server.Addr().As4()
		local = fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
	}
	server6 := ""
	if zoned := os.Getenv("TUNTAP_LOCK_BIND6"); zoned != "" {
		if a, err := netip.ParseAddrPort(zoned); err != nil {
			t.Fatalf("TUNTAP_LOCK_BIND6 %q: %v", zoned, err)
		} else {
			// From here the address is written without the zone of the
			// other machine: the socket says the interface.
			server6 = netip.AddrPortFrom(a.Addr().WithZone(""), a.Port()).String()
		}
	}

	where = os.Getenv("TUNTAP_LOCK_BIND_INTERNET")
	if where == "" {
		where = "1.1.1.1"
	}
	internet.ping = netip.MustParseAddr(where)
	internet.tcp = netip.AddrPortFrom(internet.ping, 80)
	internet.dns = netip.AddrPortFrom(internet.ping, 53)

	wintuntest.BringDLL(t)
	// The adapter is made with the library directly, and a GUID of its
	// own: device.Open gives every adapter the one GUID of the program,
	// and next to the adapter of the service that is refused.
	dev, err := tun.CreateTUN(bindAdapter, 1420)
	if err != nil {
		t.Fatalf("making the adapter %q: %v", bindAdapter, err)
	}
	defer dev.Close()
	id := netcfg.TunnelID(dev)
	t.Logf("RESULT: the adapter %q is interface %d", bindAdapter, id)
	// What the machine sends into the adapter, by the routes alone, is
	// read here: the test has nothing behind it.
	seen := readTheAdapter(dev)

	// The echo server is reached by the card, as it is.
	if err := tcpAnswered(&net.Dialer{}, server); err != nil {
		t.Fatalf("before the routes: the echo server is not reached by the card: %v", err)
	}
	t.Logf("RESULT: before: TCP to %s by the card is answered", server)

	bound := netcfg.NewBound(id)
	defer bound.Close()
	base := netcfg.Config{
		Address: netip.PrefixFrom(netip.MustParseAddr(bindAddress), 32),
		Routes:  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		MTU:     1420,
	}
	t.Cleanup(func() {
		if err := (netcfg.Configurer{}).Reset(dev, base); err != nil {
			t.Errorf("taking the routes of the adapter off: %v", err)
		}
	})
	// apply makes routes the routes of the adapter.
	apply := func(routes ...netip.Prefix) {
		t.Helper()
		cfg := base
		cfg.Routes = routes
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := (netcfg.Configurer{}).Apply(ctx, dev, cfg); err != nil {
			t.Fatalf("setting the routes %v on the adapter: %v", routes, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	everything := netip.MustParsePrefix("0.0.0.0/0")

	// Item 1, without the lock.
	apply(everything)
	tryBound(t, bound, seen, server, ping, server6, "without the lock, the route to everything in the adapter")

	// The lock, with the permit of the program (section 2.5). Whatever
	// happens in it, the rules go.
	after := 45 * time.Second
	if n, err := strconv.Atoi(os.Getenv("TUNTAP_LOCK_OFF_AFTER")); err == nil && n > 0 {
		after = time.Duration(n) * time.Second
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-time.After(after):
			(Locker{}).Disable()
		}
	}()
	if on, err := (Locker{}).Enable(Options{Tunnel: id}); !on || err != nil {
		t.Fatalf("enabling the lock: on %v, %v", on, err)
	}
	state, err := (Locker{}).State()
	t.Logf("RESULT: the lock is on: %+v, %v", state, err)
	tryBound(t, bound, seen, server, ping, server6, "under the lock")
	if on, err := (Locker{}).Disable(); on || err != nil {
		t.Fatalf("disabling the lock: on %v, %v", on, err)
	}
	t.Logf("RESULT: the lock is off")
	time.Sleep(time.Second)

	// Item 2: the local network in the adapter.
	localNet := netip.MustParsePrefix(local)
	if err := tcpAnswered(&net.Dialer{}, server); err != nil {
		t.Fatalf("with the route to everything in the adapter alone, the echo server in the network of the card is not reached by the card: %v", err)
	}
	apply(everything, localNet)
	tryLocal(t, bound, seen, server, localNet, "with the route to everything")
	apply(localNet)
	tryLocal(t, bound, seen, server, localNet, "with the local network alone")
}

// tryBound is item 1, in the state when. To the internet (outside the
// network of the card) and to the echo server (in it):
//
//   - a socket bound to the card connects, is answered, and its ping is
//     answered;
//   - a socket that is not bound gets nothing back from the internet, and
//     the adapter reads what it sent: by the routes alone it goes there.
//
// The echo server is reached by a socket that is not bound as long as the
// network of the card is not in the adapter: its route is longer than the
// route to everything (item 2 is the other case).
func tryBound(t *testing.T, bound *netcfg.Bound, seen *intoAdapter, server netip.AddrPort,
	ping netip.Addr, server6, when string) {
	t.Helper()
	named := func(network string, addr netip.AddrPort) func(string, string, syscall.RawConn) error {
		return bound.Control(addr.Addr())
	}
	// TCP to the internet: only the connection is made.
	err := tcpConnected(&net.Dialer{}, internet.tcp)
	if err == nil {
		t.Errorf("%s: TCP that is not bound connected to %s", when, internet.tcp)
	} else {
		t.Logf("RESULT: %s: TCP that is not bound does not connect to %s (%v); the adapter read %d packet(s) to it",
			when, internet.tcp, shortErr(err), seen.count(internet.tcp.Addr()))
	}
	err = tcpConnected(&net.Dialer{Control: named("tcp4", internet.tcp)}, internet.tcp)
	if err != nil {
		t.Errorf("%s: TCP bound to the card does not connect to %s: %v", when, internet.tcp, err)
	} else {
		t.Logf("RESULT: %s: TCP bound to the card (IP_UNICAST_IF) connects to %s", when, internet.tcp)
	}
	// A name, by UDP.
	if unbound := udpUnboundTo(t, internet.dns); unbound {
		t.Errorf("%s: a socket of UDP that is not bound got an answer from %s", when, internet.dns)
	} else {
		t.Logf("RESULT: %s: UDP that is not bound gets no answer from %s; the adapter read %d packet(s) to it",
			when, internet.dns, seen.count(internet.dns.Addr()))
	}
	if conn, err := bound.ListenPacket("udp4", nil, internet.dns.Addr()); err != nil {
		t.Errorf("%s: opening UDP bound to the card: %v", when, err)
	} else if !dnsAnswered(t, conn, internet.dns) {
		t.Errorf("%s: UDP bound to the card gets no answer from %s", when, internet.dns)
	} else {
		t.Logf("RESULT: %s: UDP bound to the card (IP_UNICAST_IF) has a name answered by %s", when, internet.dns)
		conn.Close()
	}
	// A ping.
	if n := pingsAnswered(t, nil, internet.ping); n != 0 {
		t.Errorf("%s: a ping that is not bound was answered by %s", when, internet.ping)
	} else {
		t.Logf("RESULT: %s: a ping that is not bound is not answered by %s; the adapter read %d packet(s) to it",
			when, internet.ping, seen.count(internet.ping))
	}
	if raw, err := bound.ListenEcho("ip4:icmp", "0.0.0.0"); err != nil {
		t.Errorf("%s: opening the raw socket of the pings bound to the card: %v", when, err)
	} else {
		if n := pingsAnswered(t, raw, internet.ping); n == 0 {
			t.Errorf("%s: a ping from the raw socket bound to the card is not answered by %s", when, internet.ping)
		} else {
			t.Logf("RESULT: %s: a ping from the raw socket bound to the card (IP_UNICAST_IF) is answered by %s: %d of %d",
				when, internet.ping, n, sends)
		}
		raw.Close()
	}
	// The echo server, in the network of the card.
	if err := tcpAnswered(&net.Dialer{Control: named("tcp4", server)}, server); err != nil {
		t.Errorf("%s: TCP bound to the card does not reach the echo server %s: %v", when, server, err)
	} else {
		t.Logf("RESULT: %s: TCP bound to the card reaches the echo server %s", when, server)
	}
	if conn, err := bound.ListenPacket("udp4", nil, server.Addr()); err != nil {
		t.Errorf("%s: opening UDP bound to the card: %v", when, err)
	} else if n := datagramsAnswered(conn, server); n == 0 {
		t.Errorf("%s: UDP bound to the card does not reach the echo server %s", when, server)
	} else {
		t.Logf("RESULT: %s: UDP bound to the card reaches the echo server %s: %d of %d datagrams answered", when, server, n, sends)
		conn.Close()
	}
	if udpUnboundTo(t, server) {
		t.Logf("RESULT: %s: UDP that is not bound reaches the echo server %s by the card: the network of the card is outside the adapter", when, server)
	}
	// IPv6: the index in the byte order of the machine, as the note says,
	// and in that of the network, to tell one from the other. The
	// destination is written without a zone (the socket says the
	// interface) and with the zone of this machine.
	if server6 != "" {
		at, _ := netip.ParseAddrPort(server6)
		index, err := bound.Interface(at.Addr())
		if err != nil {
			t.Errorf("%s: the interface that carries %s: %v", when, at, err)
			return
		}
		for _, o := range []struct {
			order string
			value int
		}{{"the byte order of the machine", int(index)},
			{"the byte order of the network", int(binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, index)))}} {
			value := o.value
			control := func(_, _ string, raw syscall.RawConn) error {
				var serr error
				err := raw.Control(func(fd uintptr) {
					serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, value)
				})
				return errors.Join(err, serr)
			}
			for _, zone := range []string{"", strconv.Itoa(int(index))} {
				to := netip.AddrPortFrom(at.Addr().WithZone(zone), at.Port())
				var lc net.ListenConfig
				lc.Control = control
				conn, err := lc.ListenPacket(context.Background(), "udp6", "")
				if err != nil {
					t.Logf("RESULT: %s: a socket of IPv6 bound with the index in %s is not opened: %v", when, o.order, err)
					break
				}
				n := datagramsAnswered6(t, conn, to)
				if n == 0 {
					t.Logf("RESULT: %s: UDP of IPv6 to %s bound with the index (interface %d) in %s: no answer", when, to, index, o.order)
				} else {
					t.Logf("RESULT: %s: UDP of IPv6 to %s bound with the index (interface %d) in %s reaches it: %d of %d datagrams answered",
						when, to, index, o.order, n, sends)
				}
				conn.Close()
			}
		}
	}
}

// tryLocal is item 2, in the state when: with the network local in the
// adapter, what is not bound goes into the adapter and nobody answers it,
// and what is bound to the card reaches the echo server.
func tryLocal(t *testing.T, bound *netcfg.Bound, seen *intoAdapter, server netip.AddrPort,
	local netip.Prefix, when string) {
	t.Helper()
	if err := tcpAnswered(&net.Dialer{}, server); err == nil {
		t.Errorf("item 2, %s and %s in the adapter: TCP that is not bound reached %s", when, local, server)
	} else {
		t.Logf("RESULT: item 2, %s and %s in the adapter: TCP that is not bound does not reach %s; the adapter read %d packet(s) to it",
			when, local, server, seen.count(server.Addr()))
	}
	if !udpUnboundTo(t, server) {
		t.Logf("RESULT: item 2, %s and %s in the adapter: UDP that is not bound does not reach %s: Windows sends it into the adapter",
			when, local, server)
	} else {
		t.Errorf("item 2, %s and %s in the adapter: UDP that is not bound reached %s: Windows sends it by the card", when, local, server)
	}
	if n := pingsAnswered(t, nil, server.Addr()); n == 0 {
		t.Logf("RESULT: item 2, %s and %s in the adapter: a ping that is not bound is not answered by %s: the adapter read %d packet(s) to it",
			when, local, server.Addr(), seen.count(server.Addr()))
	} else {
		t.Errorf("item 2, %s and %s in the adapter: a ping that is not bound was answered by %s", when, local, server.Addr())
	}
	if err := tcpAnswered(&net.Dialer{Control: bound.Control(server.Addr())}, server); err != nil {
		t.Errorf("item 2, %s and %s in the adapter: TCP bound to the card does not reach %s: %v", when, local, server, err)
	} else {
		t.Logf("RESULT: item 2, %s and %s in the adapter: TCP bound to the card reaches %s", when, local, server)
	}
	conn, err := bound.ListenPacket("udp4", nil, server.Addr())
	if err != nil {
		t.Errorf("item 2, %s: opening UDP bound to the card: %v", when, err)
		return
	}
	defer conn.Close()
	if n := datagramsAnswered(conn, server); n == 0 {
		t.Errorf("item 2, %s and %s in the adapter: UDP bound to the card does not reach %s", when, local, server)
	} else {
		t.Logf("RESULT: item 2, %s and %s in the adapter: UDP bound to the card reaches %s: %d of %d datagrams answered",
			when, local, server, n, sends)
	}
}

// intoAdapter is what the adapter read: where the machine sent by the
// routes alone, and how many packets to each place.
type intoAdapter struct {
	mu  sync.Mutex
	to  map[netip.Addr]int
	all int
}

func (s *intoAdapter) add(dst netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.to == nil {
		s.to = map[netip.Addr]int{}
	}
	s.to[dst.Unmap()]++
	s.all++
}

// count is how many packets to addr the adapter read so far.
func (s *intoAdapter) count(addr netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.to[addr.Unmap()]
}

// readTheAdapter reads the adapter for the test, and keeps where its
// packets go. The goroutine ends when the adapter is closed.
func readTheAdapter(dev tun.Device) *intoAdapter {
	s := &intoAdapter{}
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			for i := 0; i < n && i < len(bufs); i++ {
				packet := bufs[i][:sizes[i]]
				var dst netip.Addr
				switch {
				case len(packet) >= 20 && packet[0]>>4 == 4:
					dst = netip.AddrFrom4([4]byte(packet[16:20]))
				case len(packet) >= 40 && packet[0]>>4 == 6:
					dst = netip.AddrFrom16([16]byte(packet[24:40]))
				default:
					continue
				}
				s.add(dst)
			}
			if err != nil {
				return
			}
		}
	}()
	return s
}

// shortErr is an error as one line says it.
func shortErr(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", " ")
}

// tcpAnswered dials the server with the dialer and asks for the word back.
func tcpAnswered(dialer *net.Dialer, server netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	defer cancel()
	d := *dialer
	conn, err := d.DialContext(ctx, "tcp4", server.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	return answered(conn)
}

// udpUnboundTo sends the word to the echo server from a socket of UDP
// that is not bound, and says whether it was answered.
func udpUnboundTo(t *testing.T, server netip.AddrPort) bool {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "")
	if err != nil {
		t.Errorf("opening a socket of UDP: %v", err)
		return false
	}
	defer conn.Close()
	return datagramsAnswered(conn, server) != 0
}

// tcpConnected makes a connection to addr with the dialer, and closes it.
func tcpConnected(dialer *net.Dialer, addr netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	defer cancel()
	d := *dialer
	conn, err := d.DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return err
	}
	return conn.Close()
}

// dnsAnswered asks the name of example.com at the server from the socket,
// and says whether an answer came.
func dnsAnswered(t *testing.T, conn net.PacketConn, server netip.AddrPort) bool {
	t.Helper()
	query := dnsQuery()
	if _, err := conn.WriteTo(query, net.UDPAddrFromAddrPort(server)); err != nil {
		t.Logf("sending the query to %s: %v", server, err)
		return false
	}
	conn.SetReadDeadline(time.Now().Add(waitFor))
	buf := make([]byte, 1500)
	n, _, err := conn.ReadFrom(buf)
	if err != nil || n < 12 {
		t.Logf("no answer from %s (%v)", server, err)
		return false
	}
	return binary.BigEndian.Uint16(buf[:2]) == binary.BigEndian.Uint16(query[:2]) && buf[2]&0x80 != 0
}

// dnsQuery is a query of DNS for the address of example.com, with its
// identifier.
func dnsQuery() []byte {
	q := []byte{
		0x4d, 0x46, 0x01, 0x00, // identifier, one question
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, // A
		0, 1, // IN
	}
	return q
}

// datagramsAnswered sends sends datagrams to the server and says how many
// were answered.
func datagramsAnswered(conn net.PacketConn, server netip.AddrPort) int {
	return datagramsAnswered6(nil, conn, server)
}

// datagramsAnswered6 is datagramsAnswered, and says in the test what went
// wrong with a datagram that was not sent.
func datagramsAnswered6(t *testing.T, conn net.PacketConn, server netip.AddrPort) int {
	to := net.UDPAddrFromAddrPort(server)
	if server.Addr().Is6() && server.Addr().Zone() == "" {
		to.Zone = ""
	}
	answers := 0
	for i := 0; i < sends; i++ {
		if _, err := conn.WriteTo([]byte("tuntap\n"), to); err != nil {
			if t != nil {
				t.Logf("sending a datagram to %s: %v", server, err)
			}
			continue
		}
		conn.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
		if _, _, err := conn.ReadFrom(make([]byte, 64)); err == nil {
			answers++
		}
	}
	return answers
}

// pingsAnswered sends echo requests of ICMP to addr from the raw socket
// (one of the system when it is nil), and says how many were answered.
func pingsAnswered(t *testing.T, conn net.PacketConn, addr netip.Addr) int {
	t.Helper()
	if conn == nil {
		var err error
		if conn, err = net.ListenPacket("ip4:icmp", "0.0.0.0"); err != nil {
			t.Logf("the raw socket of ICMP was not opened: %v", err)
			return 0
		}
		defer conn.Close()
	}
	ip := addr.As4()
	answers := 0
	for i := 0; i < sends; i++ {
		if _, err := conn.WriteTo(echoMessage(uint16(0x4d46), uint16(i+1)), &net.IPAddr{IP: net.IP(ip[:])}); err != nil {
			t.Logf("sending an echo request to %s: %v", addr, err)
			continue
		}
		conn.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				break
			}
			a, err := netip.ParseAddr(from.String())
			if err == nil && n >= 8 && a.Unmap() == addr && echoIs(buf[:n]) {
				answers++
				break
			}
		}
	}
	return answers
}

// echoIs says whether what was read is the answer to the request the test
// sends: an echo reply with its identifier.
func echoIs(message []byte) bool {
	return len(message) >= 8 && message[0] == 0 && binary.BigEndian.Uint16(message[4:6]) == 0x4d46
}

// echoMessage is an echo request of ICMP with its checksum: the
// identifier, the sequence number, and 32 bytes of payload.
func echoMessage(id, seq uint16) []byte {
	message := make([]byte, 40)
	message[0] = 8
	binary.BigEndian.PutUint16(message[4:6], id)
	binary.BigEndian.PutUint16(message[6:8], seq)
	for i := 8; i < len(message); i++ {
		message[i] = byte(i - 8)
	}
	binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
	return message
}

// checksumOf is the checksum of ICMP (RFC 1071) over buf.
func checksumOf(buf []byte) uint16 {
	var sum uint32
	for len(buf) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(buf))
		buf = buf[2:]
	}
	for sum>>16 != 0 {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
