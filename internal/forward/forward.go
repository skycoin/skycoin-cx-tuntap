// Package forward is the network stack behind the adapter of the machine
// itself (playbook, M-Fixing, part 1). What a program of the machine sends
// into the adapter ends in the stack, which answers in the name of the
// address the program called, and sends on by a socket of its own, in the
// name of the machine. What the other end answers is written back to the
// adapter.
//
// It is done in the process of the server, with a network stack in
// userspace (gVisor): Windows 10 has no translation of addresses for it,
// and the way is the same on every system.
//
// The stack sits above the lists of the filter: it reads the adapter
// through them (pump) and writes to it through them (write). So every
// packet between the machine and the stack passes the lists once, as a
// packet of a program of the machine does: by where it goes when it goes
// out, and by where it comes from when it comes back. The filter asks the
// stack first what it sends on (Carried), so that what crosses nothing is
// in no table.
//
// TCP and UDP cross, and so does a ping of IPv4 (R6-04, echo.go). A ping
// of IPv6 does not: Windows gives no raw socket for it.
//
// Nothing is sent on to a broadcast of the networks of the machine, and a
// flow of UDP takes none of the ports of the machine (S6-16). What a
// connection of TCP may hold is bounded too: its buffers are small, its
// data is not taken in fragments of IP, and it ends when nothing crosses
// it for a while.
//
// Where the machine has no way to the IPv6 internet, what a program sends
// there is answered "no route to destination", as by a router that has
// none: the program takes its address of IPv4 at once. With no answer it
// would wait. What is for a network of IPv6 that the machine is in itself
// goes on all the same (near6).
package forward

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Options is what the stack needs to know. What is nil has its default.
type Options struct {
	// Local is the addresses of this machine on the adapter, as
	// config.json has them. Where the addresses of the machine are asked
	// (ownNow), these are passed over: they are the ones the stack
	// answers for. An answer "no route to destination" of ICMPv6 is sent
	// from the one of IPv6 (unreachable6).
	Local []netip.Addr
	// Adapter is the network of the adapter, as the routes of the file
	// have it next to the route to everything. Nothing is dialed into it
	// (S6-01): dialed, it would go back into the adapter from the socket of
	// the stack itself. Under capture the routes of the file have the route
	// to everything, so the engine passes the network alone and not the
	// routes (M-Fixing, section 2.2).
	Adapter []netip.Prefix
	// Tuntap are the addresses of tuntap itself in the adapter networks
	// (such as 10.10.0.1 and fd00::1; M-Fixing, part 4, section 5.3). At
	// these addresses only open ports answer (OpenPort), and closed ports
	// are refused at once without asking Decide.
	Tuntap []netip.Addr
	// MTU is the largest packet of the adapter.
	MTU uint32
	// Dial dials the internet for a connection. The default is the dialer
	// of the system.
	Dial func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
	// ListenPacket opens the socket of a UDP flow to dst. The default is
	// the one of the system. The engine gives one that binds the socket to
	// the network card (M-Fixing, section 2.3): then dst says which.
	ListenPacket func(network string, addr *net.UDPAddr, dst netip.Addr) (net.PacketConn, error)
	// ListenEcho opens the socket of ICMP that the pings go out on
	// (R6-04): "ip4:icmp", raw. The default is the one of the system,
	// which on Windows wants administrator rights. Where it gives none, a
	// ping does not cross.
	ListenEcho func(network, address string) (net.PacketConn, error)
	// Own gives the addresses of this machine outside the adapter. The
	// default asks the interfaces.
	Own func() ([]netip.Addr, error)
	// Broadcasts gives the last address of each network of this machine: a
	// directed broadcast, to which nothing is sent (S6-16). The default
	// asks the interfaces.
	Broadcasts func() ([]netip.Addr, error)
	// Way6 says what keeps this machine from the IPv6 internet: an error
	// when there is no way. The default asks the system for a route to an
	// address of it, as a socket does that connects and sends nothing.
	Way6 func() error
	// Networks gives the networks that this machine is in: for each
	// address of its interfaces, the network of that address. Those of
	// IPv6 outside the adapter are reached without a way to the IPv6
	// internet (near6). The default asks the interfaces.
	Networks func() ([]netip.Prefix, error)
	// Routes gives the networks of IPv6 that the system has a route to,
	// other than the route to everything: a network behind a router is
	// reached without a way to the IPv6 internet too (near6). nil gives
	// none, and the machine then reaches the networks it is in.
	Routes func() ([]netip.Prefix, error)
	// Decide is asked once about each connection that the stack takes,
	// while its first packet waits (M-Fixing, part 3, sections 4.1 and
	// 4.2): about a connection of TCP before the handshake is answered,
	// about a flow of UDP in the goroutine of the flow, and about a ping
	// from a goroutine of the relay. What it answers is done, and kept
	// with the connection. The engine gives it; it carries the question
	// to the CX manager, which asks the program that decides. nil: every
	// connection is made, as before part 3.
	Decide func(Question) Answer
	// OpenPort is asked for TCP and UDP connections to an address in Tuntap
	// (M-Fixing, part 4, section 5.3). It checks the deny list and the open
	// ports table and returns ActionProcess for an open port or ActionBlock
	// otherwise (never asks the decider). nil: no open ports.
	OpenPort func(Question) Answer
	// Ended says that the connection of the question ended, however it
	// ended: made and gone, blocked, or closed by Cancel. It is said once
	// for each question that Decide was asked. The engine takes the
	// connection out of what it keeps then. nil: nothing is said.
	Ended func(Question)
	// TCPIdle is how long a connection of TCP lives without data in
	// either way. The default is half an hour.
	TCPIdle time.Duration
	// Logf logs what goes wrong. nil logs nothing.
	Logf func(format string, args ...any)
}

// The limits of the stack.
const (
	// queueSize is how many packets wait in each way. Nothing is dropped
	// there: the sender waits for room (give).
	queueSize = 256
	// maxInFlight is how many connections of TCP are being made at once.
	// It is also how many of them wait for an answer at once, for the
	// connection that is being made is the one that waits (section 4.5).
	maxInFlight = 128
	// maxFlows is how many connections of TCP and flows of UDP are open
	// at once.
	maxFlows = 4096
	// maxWaitingUDP is how many flows of UDP wait for an answer at once,
	// and keptDatagrams how many datagrams of a flow are kept while it
	// waits (section 4.5).
	maxWaitingUDP = 64
	keptDatagrams = 8
	// maxWaitingEcho is how many pings wait for an answer at once.
	maxWaitingEcho = 16
	// dialTimeout is how long the stack tries to reach the internet for a
	// connection.
	dialTimeout = 20 * time.Second
	// tcpIdle is how long a connection of TCP lives without data. Only
	// data counts, and not a packet that says nothing: a connection that
	// is kept alive, and carries nothing, ends too. Without it, one of a
	// program that went away never ended, and held its place (S6-07).
	tcpIdle = 30 * time.Minute
	// udpIdle is how long a flow of UDP lives without a packet, and
	// dnsIdle for one to a DNS server, which is asked once.
	udpIdle = 2 * time.Minute
	dnsIdle = 30 * time.Second
	// rcvBuf is the size of the buffers of a connection of TCP in the
	// stack, and mostBuf the most they grow to. The stack's own are of
	// 1 MiB and grow to 4 (S6-07).
	rcvBuf  = 128 << 10
	mostBuf = 1 << 20
	// udpLeast is how large the buffer of a way of a flow of UDP is at
	// first, and udpMost the most it grows to. A flow usually carries far
	// less: with two of 64 KiB from its start, maxFlows of them held half
	// a GiB (S6-07). A datagram that fills the buffer is taken for one
	// that was cut: it is not sent on, and the buffer doubles.
	udpLeast = 8192
	udpMost  = 64 * 1024
	// ownFor is how long the addresses of the machine are good, ownAgain
	// how soon they are asked for again when the asking fails, and
	// ownStaleFor how long past ownFor the last answer is still gone by
	// when the asking fails (S6-16).
	ownFor      = 30 * time.Second
	ownAgain    = time.Second
	ownStaleFor = 2 * time.Minute
	// way6For is how long the answer of Way6 is good, and way6Lost is
	// how long no connection of IPv6 is made after one was not.
	way6For  = 30 * time.Second
	way6Lost = time.Minute
	// fewLost6 is how many addresses of the IPv6 internet that were not
	// reached at once take the way there as lost for all of them (see
	// lose6).
	fewLost6 = 2
	// unreachable6 is what a router says that has no route (RFC 4443):
	// the message of ICMPv6 "destination unreachable", with its code.
	unreachable6 = 1
	noRoute6     = 0
	// hopLimit is that of a router's own message, and minimumMTU6 is
	// the least an address of IPv6 may count on (RFC 8200): a message
	// with what it carries of the packet fits in it.
	hopLimit    = 64
	minimumMTU6 = 1280
	// protoUDP, protoFragment6 and protoICMP6 are the numbers of UDP, of
	// the header of a fragment of IPv6, and of ICMPv6 (RFC 8200).
	protoUDP       = 17
	protoFragment6 = 44
	protoICMP6     = 58
	// flagMore is the bit of the header of IPv4 that says a packet has
	// more fragments, and offsetMask the field that says where a fragment
	// starts, in pieces of 8 bytes.
	flagMore   = 0x2000
	offsetMask = 0x1fff
	// failLogEvery is how often a failure to reach the internet is
	// logged: one line in that time, and not one per packet.
	failLogEvery = 10 * time.Second
)

// nicID is the one interface of the stack of userspace.
const nicID = 1

// ErrClosed says that the adapter is closed.
var ErrClosed = errors.New("the adapter is closed")

// Local is the network stack behind the adapter of the machine itself. The
// engine starts it at "up" (Start), learns when it stops by itself
// (Done), and closes it at "down" (Close).
type Local struct {
	// lists is the adapter as its lists leave it: the filter of package
	// filter around the adapter.
	lists tun.Device
	opts  Options
	// ahead is the room the adapter needs before each packet
	// (tun.Ahead): utun of macOS has 4, for the family of the packet, and
	// the others none. The read and the write of the adapter
	// are asked with it as the offset. Read with none, the first packet
	// under capture ended the server with a panic, and written with none,
	// nothing of the internet came back to the machine (the root test of
	// 21 December 2026).
	ahead int
	// started says whether Start was asked.
	started atomic.Bool
	ctx     context.Context
	cancel  context.CancelFunc

	// back is what waits for write: what the stack sends, for the adapter.
	back chan []byte
	lost chan struct{}
	// readErr is why the adapter can be read no more, once lost is closed.
	readErr error

	st   *stack.Stack
	link *linkEndpoint

	flows    atomic.Int64
	lastFail atomic.Int64
	// lastEchoFail is when a failure of the socket of the pings was
	// last said.
	lastEchoFail atomic.Int64
	// way6Said is whether it was last said that there is no way to the
	// IPv6 internet.
	way6Said atomic.Bool

	mu        sync.Mutex
	upstreams map[io.Closer]struct{}
	// ids numbers the connections that are asked about (Question.ID).
	ids idOfConnection
	// waitingUDP is how many flows of UDP wait for an answer now, and
	// waitingEcho how many pings (section 4.5). Both are under mu.
	waitingUDP  int
	waitingEcho int
	// own are the addresses of this machine outside the adapter, asked
	// for at ownAt and last asked for at ownAskedAt; casts are the
	// directed broadcasts of its networks, asked for with them.
	own, casts []netip.Addr
	ownAt      time.Time
	ownAskedAt time.Time
	// nets are the networks of IPv6 that the machine is in outside the
	// adapter, and those it has a route to, asked for with its addresses
	// (near6).
	nets []netip.Prefix
	// lost6 are the addresses of the IPv6 internet that a connection to
	// was not made, and until when (see lose6).
	lost6 map[netip.Addr]time.Time
	// way6 is whether the machine had a way to the IPv6 internet when it
	// was last asked, at way6At; until way6LostUntil none is tried.
	way6          bool
	way6At        time.Time
	way6LostUntil time.Time
	held          map[netip.Addr]int // for how many connections the stack owns an address
	// openPortMu and openPortFlows are the UDP flows that came to a port
	// a CX program opened, by that opening of the port (Answer.Opening),
	// with what ends each of them (R-Fixing-17). The engine says
	// ForgetUDPPort when the opening ends.
	openPortMu    sync.Mutex
	openPortFlows map[uint64]map[uint64]func()
	openPortFlow  uint64

	// synMu and syns are the sequences of the SYNs that the stack took,
	// for refuseRequest (refuse.go): the reset says no with the sequence
	// of the SYN it answers, which the stacks of the machine take, and
	// one of the sequence 0 they hold their SYN for the whole budget of
	// its retries.
	synMu sync.Mutex
	syns  map[synKey]uint32
	// making is how many connections of TCP are being made (beginHandshake).
	making int
	// shaking is how many handshakes the stack makes now, under mu, and
	// shaken says that one of them ended, for the one who ends them
	// (endHandshakes).
	shaking int
	shaken  chan struct{}

	// tcp is what the stack gives the connections of TCP to that nobody has
	// yet, and requests are those that it took and that are not completed
	// (handleTCP, complete). Under reqMu they are what tcp has itself.
	tcp      *tcp.Forwarder
	reqMu    sync.Mutex
	requests map[stack.TransportEndpointID]struct{}

	// atTest is where a test stops the stack at a moment that it cannot
	// reach from outside (see the moments). nil outside of the tests.
	atTest func(moment)

	// closed says that Close was asked: nothing new begins from then on.
	closed    bool
	workers   sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
	// listsClosed says that the adapter was closed, by pump when it could
	// be read no more or by Close, and listsErr is what that gave.
	listsClosed bool
	listsErr    error

	echo echoRelay // the pings, under mu
	// pieces are the pings that come in fragments. Only pump has them.
	pieces echoPieces
}

// New makes the stack over dev, which is the adapter as its lists leave it:
// the filter of package filter around the adapter. Nothing runs until
// Start; Close ends what runs (rule C3).
func New(dev tun.Device, o Options) (*Local, error) {
	if dev == nil {
		return nil, errors.New("the stack behind the adapter needs the adapter and its lists")
	}
	mtu := o.MTU
	if mtu == 0 {
		n, err := dev.MTU()
		if err != nil {
			return nil, fmt.Errorf("the stack behind the adapter needs the MTU of the adapter: %w", err)
		}
		mtu = uint32(n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &Local{
		lists: dev, ahead: tun.Ahead(dev), opts: o, ctx: ctx, cancel: cancel,
		back: make(chan []byte, queueSize), lost: make(chan struct{}),
		upstreams: map[io.Closer]struct{}{},
		shaken:    make(chan struct{}, 1),
		requests:  map[stack.TransportEndpointID]struct{}{},
		pieces:    echoPieces{},
	}
	if l.opts.Dial == nil {
		l.opts.Dial = dialOfTheSystem
	}
	if l.opts.ListenPacket == nil {
		l.opts.ListenPacket = func(network string, addr *net.UDPAddr, _ netip.Addr) (net.PacketConn, error) {
			return net.ListenUDP(network, addr)
		}
	}
	if l.opts.Own == nil {
		l.opts.Own = ownAddresses
	}
	if l.opts.Broadcasts == nil {
		l.opts.Broadcasts = broadcastAddresses
	}
	if l.opts.Way6 == nil {
		l.opts.Way6 = way6OfTheSystem
	}
	if l.opts.Networks == nil {
		l.opts.Networks = ownNetworks
	}
	if l.opts.TCPIdle == 0 {
		l.opts.TCPIdle = tcpIdle
	}
	if l.opts.ListenEcho == nil {
		l.opts.ListenEcho = net.ListenPacket
	}
	if l.opts.Logf == nil {
		l.opts.Logf = func(string, ...any) {}
	}

	// The stack: IPv4 and IPv6, TCP and UDP. ICMP is not there: a ping
	// of IPv4 goes on by the relay (echo.go), and the rest is dropped.
	l.st = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	l.link = &linkEndpoint{Endpoint: channel.New(queueSize, mtu, ""), back: l.give}
	// The stack checks the checksums of what comes in, as the stack of a
	// system does with a packet from an adapter.
	if err := l.st.CreateNIC(nicID, l.link); err != nil {
		l.st.Destroy()
		cancel()
		return nil, fmt.Errorf("making the interface of the stack: %v", err)
	}
	// The stack answers for every address a program sends to: it takes
	// the packets whoever they are for (promiscuous), and sends in the
	// name of every address it answers for (spoofing).
	if err := l.st.SetPromiscuousMode(nicID, true); err != nil {
		l.st.Destroy()
		cancel()
		return nil, fmt.Errorf("the stack does not take every packet: %v", err)
	}
	if err := l.st.SetSpoofing(nicID, true); err != nil {
		l.st.Destroy()
		cancel()
		return nil, fmt.Errorf("the stack does not send in every name: %v", err)
	}
	routes, err := routesToEverything()
	if err != nil {
		cancel()
		return nil, err
	}
	l.st.SetRouteTable(routes)
	// The buffers of a connection are smaller than the stack's own (S6-07):
	// what one holds is bounded, and so is what maxFlows of them hold.
	for _, option := range []tcpip.SettableTransportProtocolOption{
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: rcvBuf, Max: mostBuf},
		&tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: rcvBuf, Max: mostBuf},
	} {
		if err := said(l.st.SetTransportProtocolOption(tcp.ProtocolNumber, option)); err != nil {
			l.st.Destroy()
			cancel()
			return nil, fmt.Errorf("the size of the buffers of TCP: %v", err)
		}
	}
	l.tcp = tcp.NewForwarder(l.st, rcvBuf, maxInFlight, l.tcpRequested)
	l.st.SetTransportProtocolHandler(tcp.ProtocolNumber, l.handleTCP)
	udpForwarder := udp.NewForwarder(l.st, l.acceptUDP)
	l.st.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	return l, nil
}

// routesToEverything is the table of routes of the stack: everything goes
// out on its one interface, and everything that comes in is for it.
func routesToEverything() ([]tcpip.Route, error) {
	var routes []tcpip.Route
	for _, bits := range []int{4, 16} {
		zero := make([]byte, bits)
		subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(zero), tcpip.MaskFromBytes(zero))
		if err != nil {
			return nil, fmt.Errorf("the network of everything: %v", err)
		}
		routes = append(routes, tcpip.Route{Destination: subnet, NIC: nicID})
	}
	return routes, nil
}

// linkEndpoint is the interface of the stack: what the stack sends goes
// to the adapter.
type linkEndpoint struct {
	*channel.Endpoint
	back func([]byte)
}

// WritePackets hands what the stack sends on, as bytes of their own: the
// stack lets go of its packets when this returns.
func (e *linkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		e.back(stack.PayloadSince(pkt.NetworkHeader()).AsSlice())
		n++
	}
	return n, nil
}

// pump reads the adapter, through the lists: what a program of the machine
// sends into it. What the lists passed goes to the stack at once. It ends
// when the adapter does.
func (l *Local) pump() {
	defer l.workers.Done()
	batch := max(l.lists.BatchSize(), 1)
	bufs, sizes := make([][]byte, batch), make([]int, batch)
	// Each buffer has the room the adapter needs before the packet.
	for i := range bufs {
		bufs[i] = make([]byte, l.ahead+int(l.mtu())+128)
	}
	for {
		n, err := l.lists.Read(bufs, sizes, l.ahead)
		for i := 0; i < n && i < len(bufs); i++ {
			if sizes[i] <= 0 || sizes[i] > len(bufs[i])-l.ahead {
				continue
			}
			// The lists said what they say of it in the read, and counted
			// it: they are not asked again (toInternet).
			l.toInternet(bufs[i][l.ahead : l.ahead+sizes[i]])
		}
		if errors.Is(err, io.ErrShortBuffer) && l.ctx.Err() == nil {
			continue // a packet larger than the buffer: passed over
		}
		if err != nil {
			if l.ctx.Err() == nil {
				// In this order: who is told by Done that the adapter is
				// gone finds it closed.
				l.lostAdapter()
				l.fail(err)
			}
			return
		}
	}
}

// lostAdapter closes the adapter behind the stack, which can be read no
// more. As the owner sees it (package engine), the stack stopped by itself
// and took the adapter with it: the owner finds it gone, and not dying.
// Close, which the owner asks for next, ends the rest.
func (l *Local) lostAdapter() {
	if err := l.closeLists(); err != nil && !errors.Is(err, os.ErrClosed) {
		l.opts.Logf("forward: closing the adapter, which can be read no more: %v", err)
	}
}

// closeLists closes the adapter, once. pump does it when the adapter can
// be read no more, and Close in every other case: the one that comes
// second asks nothing of the adapter, and gives what the first gave.
func (l *Local) closeLists() error {
	l.mu.Lock()
	if l.listsClosed {
		err := l.listsErr
		l.mu.Unlock()
		return err
	}
	l.listsClosed = true
	l.mu.Unlock()
	err := l.lists.Close()
	l.mu.Lock()
	l.listsErr = err
	l.mu.Unlock()
	return err
}

// mtu is the MTU the stack was made with.
func (l *Local) mtu() uint32 {
	if l.opts.MTU > 0 {
		return l.opts.MTU
	}
	n, err := l.lists.MTU()
	if err != nil || n <= 0 {
		return 1500
	}
	return uint32(n)
}

// fail tells the owner that the adapter can be read no more, and why (Done
// and Err).
func (l *Local) fail(err error) {
	l.mu.Lock()
	if l.readErr == nil {
		l.readErr = err
		close(l.lost)
	}
	l.mu.Unlock()
}

// destinationOf gives where the packet goes to, and the protocol of its
// family: false when it is no IP packet.
func destinationOf(packet []byte) (dst netip.Addr, protocol tcpip.NetworkProtocolNumber, ok bool) {
	if len(packet) >= 20 && packet[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(packet[16:20])), ipv4.ProtocolNumber, true
	}
	if len(packet) >= 40 && packet[0]>>4 == 6 {
		return netip.AddrFrom16([16]byte(packet[24:40])), ipv6.ProtocolNumber, true
	}
	return netip.Addr{}, 0, false
}

// fragmentOf says whether the packet is a fragment of a larger packet of
// IP, and whether what it carries is UDP. A packet that is whole, and only
// marked as one (RFC 8200, section 4.5), is not a fragment.
//
// A segment of TCP never needs a fragment: the stack says how large it
// may be, and the stack of the system keeps to it. Sent in pieces of a
// few bytes, with holes in what was sent, it cost the stack many times
// what TCP charges for it: a packet for every piece, and charged by its
// bytes of data alone (S6-07, found with the stack on a hub). So only
// UDP goes on in fragments: a datagram larger than a packet is sent so,
// and by the byte. A ping of IPv4 is put together before it goes on
// (echoPieces).
func fragmentOf(packet []byte) (fragment, udp bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		field := binary.BigEndian.Uint16(packet[6:8])
		return field&(flagMore|offsetMask) != 0, packet[9] == protoUDP
	case len(packet) >= 48 && packet[0]>>4 == 6 && packet[6] == protoFragment6:
		// The header of a fragment follows the header of IPv6: its next
		// header, a byte kept, where the fragment starts and whether more
		// come, and its identification.
		field := binary.BigEndian.Uint16(packet[42:44])
		return field>>3 != 0 || field&1 != 0, packet[40] == protoUDP
	}
	return false, false
}

// toInternet gives a packet of the machine to the stack. The lists said
// what they say of it before (the read of the filter): only what crosses
// is asked of them. Only TCP and UDP go there: the stack has nothing
// else. A ping of IPv4 goes on by the relay, and the rest is dropped. (The
// stack took an echo request of ICMPv6 for any address, and answered it
// in the name of the internet: found on a machine at R6.) Only UDP goes
// there in fragments of IP: a connection of TCP is not made of them (see
// fragmentOf). A ping in fragments goes on when it is whole.
func (l *Local) toInternet(packet []byte) {
	dst, protocol, ok := destinationOf(packet)
	if !ok {
		return
	}
	if l.forNobody(dst) {
		// For nobody in particular, or for nowhere (a broadcast, the
		// loopback, a link-local address): nothing is asked of the
		// internet. Go takes a directed broadcast of IPv4 for a unicast
		// address (S6-16): on a machine of the test of M6 the table
		// showed the discovery packets of a client as passed.
		return
	}
	if fragment, udp := fragmentOf(packet); fragment && !udp {
		if !isPing(protocol, packet) {
			return
		}
		if packet = l.pieces.add(packet, time.Now()); packet == nil {
			return
		}
	}
	// The sequence of a SYN that the stack takes is kept, for the refusal
	// of the connection it begins (refuseRequest).
	l.rememberSYN(packet)
	if l.inAdapter(dst) {
		// Inside the network of the adapter (M-Fixing, part 4): tuntap's
		// own addresses answer open ports (section 5.3), and other non-local
		// non-broadcast addresses are asked of the lists and the decider
		// (where process/forward work and accept is refused without dialing).
		// Pings are never carried, and no way to the IPv6 internet is needed.
		if !l.adapterPacketOK(dst, protocol, packet) {
			return
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(slices.Clone(packet)),
		})
		pkt.NetworkProtocolNumber = protocol
		l.link.InjectInbound(protocol, pkt)
		pkt.DecRef()
		return
	}
	if protocol == ipv6.ProtocolNumber && l.noWay6(dst) {
		l.unreachable6(packet)
		return
	}
	// What is not sent on is not asked of the lists: asked, it would
	// stand in the table as passed, and it goes nowhere (found on the
	// pair on 2026-12-12: "conns" of a hub showed the pings of IPv6 of a
	// client as allowed). Of ICMP only an echo request of IPv4 goes on,
	// by the relay. ICMPv6 and the rest do not: the stack would answer in
	// a name that is not its own.
	ping := isPing(protocol, packet)
	if ping && !isEchoRequest(packet) || !ping && !isTCPOrUDP(protocol, packet) {
		return
	}
	if ping {
		l.echoRequest(packet)
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(slices.Clone(packet)),
	})
	pkt.NetworkProtocolNumber = protocol
	l.link.InjectInbound(protocol, pkt)
	pkt.DecRef()
}

// give hands what the stack sends to write, for the adapter.
//
// The queue is the machine's own link, and a packet lost in it is lost
// between the machine and its program: TCP of the stack asked again, one
// segment at a time and after a timer that doubled each time. Found on
// the test pair on 2026-12-13: with four downloads at once, one to two of
// them stood still for half a minute. So what does not fit waits for
// room, and the sender of the stack waits with it: the stack is held back
// by what the adapter takes, as a driver is.
func (l *Local) give(packet []byte) {
	// The stack lets go of the packet when this returns: the bytes are its
	// own, with the room the adapter needs before the packet.
	own := make([]byte, l.ahead+len(packet))
	copy(own[l.ahead:], packet)
	packet = own
	select {
	case l.back <- packet:
	case <-l.ctx.Done():
	}
}

// addrPort is the address and port of the stack as Go names them.
func addrPort(a tcpip.Address, port uint16) (netip.AddrPort, bool) {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), port), true
}

// enter counts a connection of TCP or a flow of UDP, and says whether there
// is room, for all together (maxFlows). leave gives the place back. A
// refusal counts nothing: what is refused leaves no place behind, or the
// refused flows of a busy moment would take the places for good
// (R-Fixing-06).
func (l *Local) enter() bool {
	for {
		n := l.flows.Load()
		if n >= maxFlows {
			return false
		}
		if l.flows.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (l *Local) leave() { l.flows.Add(-1) }

// beginHandshake counts a connection of TCP that is being made, and says
// whether this one may be made: at most maxInFlight at once. This is
// counted until the handshake ends, however it ends: a place is held for
// all that time (S6-07). endHandshake gives the place back.
func (l *Local) beginHandshake() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.making >= maxInFlight {
		return false
	}
	l.making++
	return true
}

func (l *Local) endHandshake() {
	l.mu.Lock()
	l.making--
	l.mu.Unlock()
}

// forbidden says whether nothing is sent there: to nowhere, to a
// broadcast, to this machine itself by another way than the adapter, to
// the network of the adapter (S6-01).
func (l *Local) forbidden(dst netip.Addr) bool {
	if !dst.IsValid() || dst.Zone() != "" || dst.IsUnspecified() || dst.IsLoopback() ||
		dst.IsMulticast() || dst.IsLinkLocalUnicast() || !dst.IsGlobalUnicast() ||
		l.inAdapter(dst) {
		return true
	}
	own, casts, known := l.ownNow()
	// Not known, and the last answer too old to go by: nothing is sent
	// on, for the address may be the machine's own (S6-16).
	return !known || broadcast(dst, casts) || slices.Contains(own, dst)
}

// forNobody says whether a packet of the machine to dst is for nobody in
// particular, or for nowhere: nothing is asked of the lists or of the internet
// for it. The broadcast of a network of the machine that is smaller than a /24
// is known by the mask alone (R-Fixing-35). Every packet comes by here, so the
// networks are looked at only for an address that can be such a one: its last
// two bits are set.
func (l *Local) forNobody(dst netip.Addr) bool {
	if !dst.IsGlobalUnicast() || broadcast(dst, nil) {
		return true
	}
	if dst = dst.Unmap(); !dst.Is4() || dst.As4()[3]&3 != 3 {
		return false
	}
	_, casts, _ := l.ownNow()
	return slices.Contains(casts, dst)
}

// forbiddenForward says whether dst cannot be the target of a "forward"
// answer (section 5.2): unspecified, multicast, link-local, broadcast,
// in the network of the adapter, or an address of this machine outside the
// loopback. Loopback (127.0.0.0/8 except .255, and ::1) is permitted. An
// address of IPv6 that stands for one of IPv4 (filter.Inside) cannot be it
// when that one cannot, or is a loopback: that would be the one of the gateway.
func (l *Local) forbiddenForward(dst netip.Addr) bool {
	for _, addr := range filter.Inside(dst) {
		// 0.0.0.0 is what a way of reading gives that is not the one meant.
		if addr.IsLoopback() || !addr.IsUnspecified() && l.forbiddenForward(addr) {
			return true
		}
	}
	if !dst.IsValid() || dst.Zone() != "" || dst.Is4In6() ||
		dst.IsUnspecified() || dst.IsMulticast() || dst.IsLinkLocalUnicast() ||
		l.inAdapter(dst) {
		return true
	}
	if dst.IsLoopback() {
		return broadcast(dst, nil)
	}
	if !dst.IsGlobalUnicast() {
		return true
	}
	own, casts, known := l.ownNow()
	return !known || broadcast(dst, casts) || slices.Contains(own, dst.Unmap())
}

// canForward reports whether dst is permitted as a "forward" target.
func (l *Local) canForward(dst netip.Addr) bool {
	return !l.forbiddenForward(dst)
}

// inAdapter says whether dst is in the network of the adapter
// (Options.Adapter). An address of IPv4 written as one of IPv6 is taken as
// the address of IPv4 it is.
func (l *Local) inAdapter(dst netip.Addr) bool {
	dst = dst.Unmap()
	for _, network := range l.opts.Adapter {
		if network.Contains(dst) {
			return true
		}
	}
	return false
}

// isLocal says whether dst is one of this machine's own addresses on the
// adapter (Options.Local).
func (l *Local) isLocal(dst netip.Addr) bool {
	return slices.Contains(l.opts.Local, dst.Unmap())
}

// isTuntap says whether dst is one of tuntap's own addresses in the adapter
// network(s), where open ports of CX programs answer (section 5.3).
func (l *Local) isTuntap(dst netip.Addr) bool {
	return slices.Contains(l.opts.Tuntap, dst.Unmap())
}

// isAdapterBroadcast says whether dst is the directed broadcast address of
// any IPv4 prefix in Options.Adapter.
func (l *Local) isAdapterBroadcast(dst netip.Addr) bool {
	dst = dst.Unmap()
	if !dst.Is4() {
		return false
	}
	dst4 := binary.BigEndian.Uint32(dst.AsSlice())
	for _, p := range l.opts.Adapter {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() > 30 {
			continue
		}
		if !p.Contains(dst) {
			continue
		}
		mask := uint32(0xffffffff) << (32 - p.Bits())
		base := binary.BigEndian.Uint32(p.Masked().Addr().AsSlice())
		if dst4 == (base | ^mask) {
			return true
		}
	}
	return false
}

// adapterPacketOK says whether a packet to an address inside Options.Adapter
// is carried by the stack (M-Fixing, part 4). Pings, the machine's own
// adapter address, and adapter broadcasts are never carried. Tuntap's own
// addresses require OpenPort; other adapter addresses require Decide.
func (l *Local) adapterPacketOK(dst netip.Addr, protocol tcpip.NetworkProtocolNumber, packet []byte) bool {
	if l.isLocal(dst) || l.isAdapterBroadcast(dst) {
		return false
	}
	if isPing(protocol, packet) || !isTCPOrUDP(protocol, packet) {
		return false
	}
	if l.isTuntap(dst) {
		return l.opts.OpenPort != nil
	}
	return l.opts.Decide != nil
}

// ownNow is the addresses of the machine outside the adapter and the
// directed broadcasts of its networks, and whether they are known well
// enough to go by them. They are asked for at most once in ownFor, and
// once in ownAgain while the asking fails; the last answer is gone by for
// ownStaleFor past that, and then by nothing (S6-16): a machine may have
// got another address since, and what may be the machine's own is not
// sent to.
func (l *Local) ownNow() (own, casts []netip.Addr, known bool) {
	l.mu.Lock()
	own, casts, at, askedAt := l.own, l.casts, l.ownAt, l.ownAskedAt
	l.mu.Unlock()
	now := time.Now()
	if now.Sub(at) < ownFor {
		return own, casts, true
	}
	known = now.Sub(at) < ownFor+ownStaleFor
	if now.Sub(askedAt) < ownAgain {
		return own, casts, known
	}
	asked, err := l.opts.Own()
	var askedCasts []netip.Addr
	if err == nil && l.opts.Broadcasts != nil {
		if askedCasts, err = l.opts.Broadcasts(); err != nil {
			asked = nil // one answer of the two is none
		}
	}
	// The networks are asked for with the addresses. Without them the
	// addresses are still good: nothing is near then, and what is for
	// IPv6 waits for a way to the internet, as it did before near6.
	var askedNets, askedRoutes []netip.Prefix
	var netsErr, routesErr error
	if err == nil && l.opts.Networks != nil {
		if askedNets, netsErr = l.opts.Networks(); netsErr != nil {
			askedNets = nil
		}
	}
	if err == nil && l.opts.Routes != nil {
		if askedRoutes, routesErr = l.opts.Routes(); routesErr != nil {
			askedRoutes = nil // the networks that the machine is in are still near
		}
	}
	l.mu.Lock()
	l.ownAskedAt = time.Now()
	if err != nil {
		l.mu.Unlock()
		l.limitedLog("forward: the addresses of this machine are not known: %v", err)
		return own, casts, known
	}
	var clean, cleanCasts []netip.Addr
	for _, a := range asked {
		a = a.WithZone("").Unmap()
		if a.IsValid() && !slices.Contains(l.opts.Local, a) && !slices.Contains(clean, a) {
			clean = append(clean, a)
		}
	}
	for _, a := range askedCasts {
		if a = a.WithZone("").Unmap(); a.IsValid() && !slices.Contains(cleanCasts, a) {
			cleanCasts = append(cleanCasts, a)
		}
	}
	l.own, l.casts, l.ownAt = clean, cleanCasts, time.Now()
	l.nets = networks6(askedNets, l.opts.Adapter, false)
	for _, n := range networks6(askedRoutes, l.opts.Adapter, true) {
		if !slices.Contains(l.nets, n) {
			l.nets = append(l.nets, n)
		}
	}
	l.mu.Unlock()
	if netsErr != nil {
		l.limitedLog("forward: the networks of this machine are not known: %v", netsErr)
	}
	if routesErr != nil {
		l.limitedLog("forward: the routes of this machine are not known: %v", routesErr)
	}
	return clean, cleanCasts, true
}

// networks6 keeps, of the networks that the machine is in or has a route
// to, those that are reached without a way to the internet: of IPv6, not
// everything, not of one link alone, and not of the network of the
// adapter, where nothing is sent on (S6-01). A network that the machine
// is in has more than one address: its own alone is none. A route may be
// for one address (hosts): another machine, behind a router.
func networks6(asked, adapter []netip.Prefix, hosts bool) []netip.Prefix {
	var nets []netip.Prefix
next:
	for _, n := range asked {
		a := n.Addr().WithZone("")
		if !n.IsValid() || !a.Is6() || a.Is4In6() || n.Bits() < 1 || n.Bits() >= a.BitLen() && !hosts {
			continue
		}
		n = netip.PrefixFrom(a, n.Bits()).Masked()
		if a = n.Addr(); !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() || slices.Contains(nets, n) {
			continue
		}
		for _, t := range adapter {
			if n.Overlaps(t) {
				continue next
			}
		}
		nets = append(nets, n)
	}
	return nets
}

// near6 says whether dst is in a network of IPv6 that the machine is in
// itself, outside the adapter, or has a route to that is not the route to
// everything: it is reached by its own interface, or by a router of its
// network, and needs no way to the internet.
func (l *Local) near6(dst netip.Addr) bool {
	l.ownNow() // asks the machine again when its last answer is old
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, n := range l.nets {
		if n.Contains(dst) {
			return true
		}
	}
	return false
}

// broadcast says whether dst is a broadcast of a network: what is sent
// there goes to every machine of it, as a socket of UDP does with
// SO_BROADCAST, which Go sets. Go takes a directed broadcast of IPv4 for
// a unicast address (S6-16). The last address of a network of 256
// addresses or more ends in 255; that of a network of the machine with
// more bits in its mask is in casts.
func broadcast(dst netip.Addr, casts []netip.Addr) bool {
	dst = dst.Unmap()
	if !dst.Is4() {
		return false
	}
	return dst.As4()[3] == 255 || slices.Contains(casts, dst)
}

// noWay6 says whether a packet of IPv6 to dst cannot go on from this
// machine: it has no way to the internet, and dst is not in a network
// that the machine is in itself. The system is asked at most once in
// way6For. After a connection of IPv6 was not made, the way to that
// address is taken as lost for a while whether or not there is a route:
// the machine may have one and nothing behind it, and one address of the
// internet may be down over IPv6 and up over IPv4 (see lose6).
//
// A network of the machine itself needs no way to the internet (found on
// the pair on 2026-12-12, with the stack on a hub): a machine on a line
// that has IPv6 in its own network only, and no default route, answered
// "no route" for the machines of that network too, which it reached
// itself. So does a network that the machine has a route to, behind a
// router. What was lost is lost there as well: a machine of the network
// that is down is not tried again for a while, and the program takes
// IPv4.
func (l *Local) noWay6(dst netip.Addr) bool {
	l.mu.Lock()
	now := time.Now()
	lost := now.Before(l.way6LostUntil) || now.Before(l.lost6[dst])
	at, way := l.way6At, l.way6
	l.mu.Unlock()
	if lost {
		return true
	}
	if time.Since(at) < way6For {
		return !way && !l.near6(dst)
	}
	err := l.opts.Way6()
	way = err == nil
	l.mu.Lock()
	l.way6, l.way6At = way, time.Now()
	l.mu.Unlock()
	if said := !way; said != l.way6Said.Swap(said) {
		if way {
			l.opts.Logf("forward: this machine has a way to the IPv6 internet again")
		} else {
			l.opts.Logf("forward: this machine has no way to the IPv6 internet (%v): what a program sends there is answered unreachable, and it takes its address of IPv4", err)
		}
	}
	return !way && !l.near6(dst)
}

// lose6 takes the way over the IPv6 internet to addr as lost for a while:
// a connection to it was not made. It is kept by address (S6-16): that
// one address is down over IPv6 does not take the way to every other as
// lost. With fewLost6 of them lost at once the way is taken as lost for
// all: a machine that reaches none of them is not tried, and times out,
// for each.
func (l *Local) lose6(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for a, until := range l.lost6 {
		if now.After(until) {
			delete(l.lost6, a)
		}
	}
	if l.lost6 == nil {
		l.lost6 = map[netip.Addr]time.Time{}
	}
	if len(l.lost6) >= fewLost6-1 {
		l.way6LostUntil = now.Add(way6Lost)
		clear(l.lost6)
		return
	}
	l.lost6[addr] = now.Add(way6Lost)
}

// way6OfTheSystem asks the system for the way to the IPv6 internet: a
// socket of UDP is connected to an address of it, which looks for a route
// and sends nothing. Where there is none, the system says so at once.
func way6OfTheSystem() error {
	c, err := net.Dial("udp6", "[2001:4860:4860::8888]:53")
	if err != nil {
		return err
	}
	return c.Close()
}

// unreachable6 answers a packet of the machine that cannot go to the IPv6
// internet, as a router that has no route does (RFC 4443): "no route to
// destination", from the address of IPv6 of this machine on the adapter,
// with the start of the packet. It is the stack's own answer, and not one
// of the internet (filter.Carrier, Own). Without an address of IPv6 on
// the adapter there is nothing to say it from: then the packet is only
// dropped.
func (l *Local) unreachable6(packet []byte) {
	if len(packet) < 40+8 {
		return
	}
	// The answer goes back: to where the packet came from.
	to, ok := netip.AddrFromSlice(packet[8:24])
	if !ok {
		return
	}
	var from netip.Addr
	for _, a := range l.opts.Local {
		if a.Is6() && !a.Is4In6() {
			from = a
			break
		}
	}
	if !from.IsValid() {
		return
	}
	rest := packet
	if most := minimumMTU6 - 40 - 8; len(rest) > most {
		rest = rest[:most]
	}
	message := make([]byte, 8+len(rest))
	message[0], message[1] = unreachable6, noRoute6
	copy(message[8:], rest)
	binary.BigEndian.PutUint16(message[2:4], checksumOf(append(
		header6OfChecksum(from, to, protoICMP6, len(message)), message...)))
	answer := make([]byte, 40+len(message))
	answer[0] = 0x60
	binary.BigEndian.PutUint16(answer[4:6], uint16(len(message)))
	answer[6], answer[7] = protoICMP6, hopLimit
	from16, to16 := from.As16(), to.As16()
	copy(answer[8:24], from16[:])
	copy(answer[24:40], to16[:])
	copy(answer[40:], message)
	l.give(answer)
}

// header6OfChecksum is what a checksum of ICMPv6 is made over and that is
// never sent (RFC 8200, section 8.1): where the packet comes from, where
// it goes, how long the message is, and what protocol it is.
func header6OfChecksum(src, dst netip.Addr, nextHeader byte, length int) []byte {
	b := make([]byte, 40)
	src16, dst16 := src.As16(), dst.As16()
	copy(b[0:16], src16[:])
	copy(b[16:32], dst16[:])
	binary.BigEndian.PutUint32(b[32:36], uint32(length))
	b[39] = nextHeader
	return b
}

// ownAddresses is the addresses of the interfaces of this machine.
func ownAddresses() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, iface := range ifaces {
		list, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range list {
			prefix, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if a, ok := netip.AddrFromSlice(prefix.IP); ok {
				addrs = append(addrs, a.WithZone("").Unmap())
			}
		}
	}
	return addrs, nil
}

// ownNetworks is the networks of the interfaces of this machine that are
// up: for each address, the network that the interface has it in.
func ownNetworks() ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var nets []netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		list, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range list {
			network, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			a, ok := netip.AddrFromSlice(network.IP)
			ones, bits := network.Mask.Size()
			if a = a.WithZone("").Unmap(); !ok || bits != a.BitLen() {
				continue // no mask, or one of the other family
			}
			nets = append(nets, netip.PrefixFrom(a, ones).Masked())
		}
	}
	return nets, nil
}

// broadcastAddresses is the last address of every network of IPv4 of the
// interfaces of this machine: the one a datagram goes to every machine of
// the network from.
func broadcastAddresses() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var casts []netip.Addr
	for _, iface := range ifaces {
		list, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range list {
			net4, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ones, _ := net4.Mask.Size()
			ip4 := net4.IP.To4()
			if ones < 1 || ones > 32 || ip4 == nil {
				continue
			}
			mask := uint32(0xffffffff) << (32 - ones)
			last := (binary.BigEndian.Uint32(ip4) & mask) | ^mask
			b := make([]byte, 4)
			binary.BigEndian.PutUint32(b, last)
			casts = append(casts, netip.AddrFrom4([4]byte(b)))
		}
	}
	return casts, nil
}

// dialOfTheSystem dials as the system does.
func dialOfTheSystem(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	var dialer net.Dialer
	dialer.Timeout = dialTimeout
	return dialer.DialContext(ctx, network, net.JoinHostPort(addr.Addr().String(), fmt.Sprint(addr.Port())))
}

// network names the network of Go for the family of a: "tcp4" or "tcp6".
func network(proto string, a netip.Addr) string {
	if a.Is4() {
		return proto + "4"
	}
	return proto + "6"
}

// track keeps what is open to the internet, so that Close ends it.
func (l *Local) track(c io.Closer) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		c.Close()
		return false
	}
	l.upstreams[c] = struct{}{}
	return true
}

// untrack forgets a connection that ended.
func (l *Local) untrack(c io.Closer) {
	l.mu.Lock()
	delete(l.upstreams, c)
	l.mu.Unlock()
}

// limitedLog logs a failure of the internet at most once in failLogEvery.
func (l *Local) limitedLog(format string, args ...any) {
	now := time.Now().UnixNano()
	if last := l.lastFail.Load(); now-last < int64(failLogEvery) ||
		!l.lastFail.CompareAndSwap(last, now) {
		return
	}
	l.opts.Logf(format, args...)
}

// hold makes the stack own a for the moment: it answers for an address
// only while the address is one of its own, however many packets it takes
// (promiscuous). Every hold that gave no error ends with a release.
func (l *Local) hold(a netip.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held == nil {
		l.held = map[netip.Addr]int{}
	}
	l.held[a]++
	if l.held[a] > 1 || l.closed {
		return nil
	}
	protocol := ipv4.ProtocolNumber
	if a.Is6() {
		protocol = ipv6.ProtocolNumber
	}
	address := tcpip.AddrFromSlice(a.AsSlice())
	err := said(l.st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          protocol,
		AddressWithPrefix: address.WithPrefix(),
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint, ConfigType: stack.AddressConfigStatic}))
	if err != nil {
		// Nothing is held, and nobody releases it: the next one that asks
		// for the address tries again.
		delete(l.held, a)
	}
	return err
}

// said is an error of the stack as Go has them: the stack's errors are
// not errors of Go.
func said(e tcpip.Error) error {
	if e == nil {
		return nil
	}
	return errors.New(e.String())
}

// release ends a hold. With the last one the address is not the stack's any
// more: a socket that was made for it keeps it (see acceptTCP).
func (l *Local) release(a netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[a] > 1 {
		l.held[a]--
		return
	}
	delete(l.held, a)
	if !l.closed {
		l.st.RemoveAddress(nicID, tcpip.AddrFromSlice(a.AsSlice()))
	}
}

// sayEnded says the engine that the connection of the question ended.
func (l *Local) sayEnded(q Question) {
	if l.opts.Ended != nil {
		l.opts.Ended(q)
	}
}

// beginUDPWait takes a place of the flows of UDP that wait, and says
// whether there was one. Without a place, the question is asked bounded:
// from the lists and the default alone (Question.Bounded).
func (l *Local) beginUDPWait() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.waitingUDP >= maxWaitingUDP {
		return false
	}
	l.waitingUDP++
	return true
}

// endUDPWait gives a place of the flows that wait back.
func (l *Local) endUDPWait() {
	l.mu.Lock()
	l.waitingUDP--
	l.mu.Unlock()
}

// refuseRequest says no to a connection of TCP that is being made, with
// a reset the program of the machine takes at once. The reset that
// Complete(true) sends carries the sequence 0, as RFC 793 has it for a
// reset to a connection that does not exist; the stack of Windows does
// not take it while its SYN is being made again, and the program waits
// for the whole budget of its retries (seen on the pair, Step 1 of part
// 4: two seconds). The request is completed with an endpoint instead:
// its handshake is answered, and its close, with the linger of zero,
// sends the reset with the sequence the SYN-ACK carried, which the peer
// expects. The wait is bounded (refuseWait): a peer that answers nothing
// is answered by the reset of Complete(true) when its handshake fails,
// and holds nothing beyond the wait.
func refuseRequest(l *Local, r *tcp.ForwarderRequest) {
	if l.refuse(r.ID()) {
		// The reset went to the adapter, with the sequence of the SYN it
		// answers. The request leaves the table of what is being made,
		// without a reset of its own: one reset is what the peer takes.
		l.complete(r, false)
		return
	}
	// The sequence of no SYN is known here: the reset of Complete(true)
	// is what is left, and the peer makes its SYN again as it did.
	l.complete(r, true) // says no with a reset
}

// handleTCP is what the stack gives a segment of TCP to that is for no
// connection it has: the first of a new one, in what matters here. It is
// asked where a packet is read from the adapter (pump).
//
// The forwarder of the stack begins a goroutine for a connection it takes,
// and says nothing of it. That goroutine is one of the workers, and it is
// counted here, before it can run: counted in the goroutine itself, Close
// could be through its wait before the system let it run (R-Fixing-09).
// Whether the forwarder begins one is known from the requests that it has:
// it passes over a SYN of a request it has already, and one beyond its
// limit.
func (l *Local) handleTCP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if l.isClosed() {
		return true // turned away: the stack is being closed
	}
	l.reqMu.Lock()
	defer l.reqMu.Unlock()
	_, there := l.requests[id]
	full := len(l.requests) >= maxInFlight
	l.workers.Add(1)
	taken := l.tcp.HandlePacket(id, pkt)
	if !taken || there || full {
		l.workers.Done() // nothing was begun
		return taken
	}
	l.requests[id] = struct{}{}
	return true
}

// tcpRequested is what the forwarder begins a goroutine with, for a
// connection that it took. handleTCP counted the goroutine.
func (l *Local) tcpRequested(r *tcp.ForwarderRequest) {
	defer l.workers.Done()
	l.at(tcpBegins)
	l.acceptTCP(r)
}

// complete gives a request of TCP back to the forwarder, once, with a reset
// for the program when it is asked for. The mutex is held for both, so that
// the requests are what the forwarder has at any time (handleTCP).
func (l *Local) complete(r *tcp.ForwarderRequest, reset bool) {
	id := r.ID()
	l.reqMu.Lock()
	defer l.reqMu.Unlock()
	r.Complete(reset)
	delete(l.requests, id)
}

// moment is a moment of the stack that a test stops it at (Local.atTest).
type moment int

const (
	// tcpBegins is the first thing that the goroutine of a connection of
	// TCP does: until then it has done nothing.
	tcpBegins moment = iota
	// handshakeBegins is right before the handshake of a connection of TCP
	// is begun: it is counted, and the stack knows nothing of it yet.
	handshakeBegins
)

// at stops the stack at a moment, for a test.
func (l *Local) at(m moment) {
	if l.atTest != nil {
		l.atTest(m)
	}
}

// acceptTCP is asked by the stack for every connection a program of the
// machine tries to make (see tcp.Forwarder), in a goroutine of its own for
// each. The connection is asked about before the handshake is answered
// (section 4.1): the repeats of its SYN are passed over while the answer
// waits, and the answer is kept with the connection.
func (l *Local) acceptTCP(r *tcp.ForwarderRequest) {
	if l.isClosed() {
		l.complete(r, false) // turned away: the stack is being closed
		return
	}
	id := r.ID()
	dst, okDst := addrPort(id.LocalAddress, id.LocalPort)
	src, okWho := addrPort(id.RemoteAddress, id.RemotePort)
	if !okDst || !okWho {
		refuseRequest(l, r) // says no with a reset
		return
	}
	// This is counted until the handshake ends, however it ends: a place
	// of maxInFlight is held for all that time (S6-07).
	if !l.beginHandshake() {
		// Not answered, and not refused either: the program sends its
		// SYN again, and gets a place when one is free.
		l.complete(r, false)
		return
	}
	defer l.endHandshake()
	if !l.enter() {
		refuseRequest(l, r) // says no with a reset
		return
	}
	// The connection counts until it ends: in pipe, once it is made, and
	// here until then (S6-06). Counted only while it was being made, an
	// open connection held no place, and maxFlows bounded nothing.
	piped := false
	defer func() {
		if !piped {
			l.leave()
		}
	}()
	inAd := l.inAdapter(dst.Addr())
	if inAd {
		if l.isLocal(dst.Addr()) || l.isAdapterBroadcast(dst.Addr()) {
			refuseRequest(l, r)
			return
		}
		if l.opts.Decide == nil && l.opts.OpenPort == nil {
			refuseRequest(l, r)
			return
		}
	} else if l.forbidden(dst.Addr()) {
		l.limitedLog("forward: %s was asked for, which is not reached by this way", dst)
		refuseRequest(l, r)
		return
	}
	if l.hold(dst.Addr()) != nil {
		refuseRequest(l, r)
		return
	}
	// The address is the stack's until the handshake ended, or the
	// connection was refused: the socket that was made for it keeps it
	// after that. This is the one release of it, for every return below
	// (R-Fixing-21).
	defer l.release(dst.Addr())
	if l.isTuntap(dst.Addr()) {
		if l.opts.OpenPort == nil {
			refuseRequest(l, r)
			return
		}
		closer := &tcpCloser{local: l, req: r}
		q := Question{
			ID: l.ids.new(), Proto: ProtoTCP,
			Src: src.Addr(), SrcPort: src.Port(),
			Dst: dst.Addr(), DstPort: dst.Port(),
			Cancel: closer.Cancel, Done: l.ctx.Done(),
		}
		answer := l.opts.OpenPort(q)
		if answer.action() != ActionProcess || closer.canceled() || l.isClosed() {
			closer.Cancel()
			l.sayEnded(q)
			return
		}
		piped = l.connectProcessTCP(r, dst, closer, q, answer)
		return
	}
	if l.opts.Decide == nil {
		if inAd {
			refuseRequest(l, r)
			return
		}
		client := l.makeTCP(r, nil)
		if client == nil {
			return
		}
		piped = true
		l.workers.Add(1)
		go func() {
			defer l.workers.Done()
			defer l.leave()
			l.pipe(nil, client, dst)
		}()
		return
	}
	// The question (section 4.4). The place of the connections being made
	// is the place of the wait: at most 128 of them wait, and a SYN
	// beyond that is answered nothing, as it was.
	closer := &tcpCloser{local: l, req: r}
	q := Question{
		ID: l.ids.new(), Proto: ProtoTCP,
		Src: src.Addr(), SrcPort: src.Port(),
		Dst: dst.Addr(), DstPort: dst.Port(),
		CanForward: l.canForward,
		Cancel:     closer.Cancel, Done: l.ctx.Done(),
	}
	answer := l.opts.Decide(q)
	act := answer.action()
	if act == ActionBlock || closer.canceled() || l.isClosed() {
		// Blocked, or the lists changed while the answer was on its way,
		// and the connection was closed: it says no with a reset, so that
		// the program of the machine reads "refused" at once (section
		// 4.6). Or the stack is being closed, and the answer says nothing.
		closer.Cancel()
		l.sayEnded(q)
		return
	}
	var target netip.AddrPort
	switch act {
	case ActionAccept:
		if inAd || l.forbidden(dst.Addr()) {
			l.limitedLog("forward: %s is in the network of the adapter; accept has nowhere to go", dst)
			closer.Cancel()
			l.sayEnded(q)
			return
		}
		target = dst
	case ActionForward:
		if !answer.Target.IsValid() || answer.Target.Port() == 0 || l.forbiddenForward(answer.Target.Addr()) {
			l.limitedLog("forward: refusing forward target %s", answer.Target)
			closer.Cancel()
			l.sayEnded(q)
			return
		}
		target = answer.Target
	case ActionProcess:
		piped = l.connectProcessTCP(r, dst, closer, q, answer)
		return
	default:
		closer.Cancel()
		l.sayEnded(q)
		return
	}
	client := l.makeTCP(r, closer)
	if client == nil {
		l.sayEnded(q)
		return
	}
	piped = true
	l.workers.Add(1)
	go func() {
		defer l.workers.Done()
		defer l.leave()
		defer closer.gone()
		defer l.sayEnded(q)
		l.pipe(closer, client, target)
	}()
}

// loopbackV4 is 127.0.0.1, the loopback address on which a CX program
// listens for ActionProcess connections (sections 5.1 and 5.3).
var loopbackV4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// connectProcessTCP connects an ActionProcess TCP connection to
// 127.0.0.1:<ownPort>, verifies port ownership both before Dial and of the
// established peer socket after Dial before completing the client handshake
// or copying any bytes (section 5.1), sends the "process <number> <port>"
// notice when requested, and spawns the copy worker. Returns true if the
// worker took ownership of the flow slot (l.leave).
func (l *Local) connectProcessTCP(r *tcp.ForwarderRequest, dst netip.AddrPort,
	closer *tcpCloser, q Question, answer Answer) bool {
	if !answer.Target.IsValid() || answer.Target.Addr().Unmap() != loopbackV4 ||
		answer.Target.Port() == 0 || answer.VerifyListener == nil || answer.VerifyTCPPeer == nil {
		closer.Cancel()
		l.sayEnded(q)
		return false
	}
	if !answer.VerifyListener() || closer.canceled() {
		closer.Cancel()
		l.sayEnded(q)
		return false
	}
	ctx, cancel := context.WithTimeout(l.ctx, dialTimeout)
	upstream, err := l.opts.Dial(ctx, "tcp4", answer.Target)
	cancel()
	if err != nil || closer.canceled() {
		if upstream != nil {
			upstream.Close()
		}
		if err != nil {
			l.limitedLog("forward: could not reach CX listener %s: %v", answer.Target, err)
		}
		closer.Cancel()
		l.sayEnded(q)
		return false
	}
	localPort, ok := localPortOf(upstream.LocalAddr())
	if !ok || !answer.VerifyTCPPeer(localPort) || closer.canceled() {
		l.limitedLog("forward: refusing process to %s: port owner changed or not verified", answer.Target)
		upstream.Close()
		closer.Cancel()
		l.sayEnded(q)
		return false
	}
	closer.dialing(upstream)
	if closer.canceled() || !l.track(upstream) {
		upstream.Close()
		closer.Cancel()
		l.sayEnded(q)
		return false
	}
	if answer.OnProcess != nil {
		answer.OnProcess(localPort)
	}
	client := l.makeTCP(r, closer)
	if client == nil {
		l.untrack(upstream)
		upstream.Close()
		closer.gone()
		l.sayEnded(q)
		return false
	}
	l.workers.Add(1)
	go func() {
		defer l.workers.Done()
		defer l.leave()
		defer closer.gone()
		defer l.sayEnded(q)
		defer l.untrack(upstream)
		defer upstream.Close()
		defer client.Close()
		l.pipeJoined(client, upstream)
	}()
	return true
}

// localPortOf extracts the local port of an OS socket address.
func localPortOf(addr net.Addr) (uint16, bool) {
	if addr == nil {
		return 0, false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a != nil && a.Port > 0 && a.Port <= 65535 {
			return uint16(a.Port), true
		}
	case *net.UDPAddr:
		if a != nil && a.Port > 0 && a.Port <= 65535 {
			return uint16(a.Port), true
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err == nil && ap.Port() != 0 {
		return ap.Port(), true
	}
	return 0, false
}

// makeTCP makes the client end of a connection of TCP that was allowed,
// and answers the handshake. The socket is made for the address and keeps
// it: the handshake and all that follow come to the socket, whether or not
// the address is still the stack's. closer is what closes the connection
// from outside, once it is made; nil is none. nil is the client when the
// connection could not be made, and the request was completed then. The
// caller holds the address, and releases it after.
func (l *Local) makeTCP(r *tcp.ForwarderRequest, closer *tcpCloser) *gonet.TCPConn {
	// The request is this maker's from here on: whatever its handshake
	// ends with, the maker completes it, and Cancel leaves it alone
	// (R-Fixing-01). A connection that was cancelled before is refused
	// already, and this maker touches nothing.
	if closer != nil && !closer.claim() {
		return nil
	}
	if !l.beginShaking() {
		l.complete(r, false) // turned away: the stack is being closed
		return nil
	}
	l.at(handshakeBegins)
	var wq waiter.Queue
	// This ends when the program has made the connection (three
	// segments): the internet is dialed only for a connection that is
	// made. Close of the stack ends it too (endHandshakes).
	ep, err := r.CreateEndpoint(&wq)
	l.endShaking()
	if err != nil {
		refuseRequest(l, r) // says no with a reset
		return nil
	}
	l.complete(r, false)
	client := gonet.NewTCPConn(&wq, ep)
	if closer != nil {
		closer.made(client)
		// The connection was cancelled while its handshake was being
		// made: it is made now, and ends at once (R-Fixing-01).
		if closer.canceled() {
			client.Close()
			return nil
		}
	}
	return client
}

// beginShaking counts a handshake that the stack makes, and says whether it
// may be made: not once the stack is being closed. endShaking says that it
// ended.
func (l *Local) beginShaking() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.shaking++
	return true
}

func (l *Local) endShaking() {
	l.mu.Lock()
	l.shaking--
	l.mu.Unlock()
	select {
	case l.shaken <- struct{}{}:
	default:
	}
}

// shakingAgain is how soon the sockets of the stack are closed again for a
// handshake that still goes on (endHandshakes).
const shakingAgain = time.Millisecond

// endHandshakes closes the sockets of the stack until no handshake is being
// made, for Close: closed is said already, so none begins from here on.
//
// The stack sends its SYN-ACK again and again for two minutes when nobody
// answers it, and nobody does once the adapter goes: a handshake that the
// destruction of the stack does not see holds Close for all that time
// (R-Fixing-25). It sees those that have their socket. One that was
// counted and has none yet gets it a moment later, so the sockets are
// looked at again until the last handshake ended.
func (l *Local) endHandshakes() {
	for {
		l.mu.Lock()
		shaking := l.shaking
		l.mu.Unlock()
		if shaking == 0 {
			return
		}
		for _, ep := range l.st.RegisteredEndpoints() {
			ep.Abort()
		}
		select {
		case <-l.shaken:
		case <-time.After(shakingAgain):
		}
	}
}

// pipe joins the connection of the program (the client end) to one to
// the internet, and ends when both sides do, or when nothing crosses it
// for TCPIdle. closer is what closes the connection from outside, and
// what is told of the end to the internet, so that a close from outside
// closes both; nil is none.
func (l *Local) pipe(closer *tcpCloser, client *gonet.TCPConn, target netip.AddrPort) {
	defer client.Close()
	ctx, cancel := context.WithTimeout(l.ctx, dialTimeout)
	upstream, err := l.opts.Dial(ctx, network("tcp", target.Addr()), target)
	cancel()
	if err != nil {
		l.limitedLog("forward: the internet is not reached for %s: %v", target, err)
		if target.Addr().Is6() && !target.Addr().Is4In6() && !target.Addr().IsLoopback() {
			l.lose6(target.Addr())
		}
		return
	}
	if closer != nil {
		closer.dialing(upstream)
	}
	if !l.track(upstream) {
		return
	}
	defer func() {
		l.untrack(upstream)
		upstream.Close()
	}()
	l.pipeJoined(client, upstream)
}

// pipeJoined copies data in both directions between client and upstream until
// both sides close or nothing crosses for TCPIdle.
func (l *Local) pipeJoined(client *gonet.TCPConn, upstream net.Conn) {
	// Only data keeps the connection: a packet that carries none, as one
	// that asks whether the other is still there, does not (S6-07).
	idle := time.AfterFunc(l.opts.TCPIdle, func() {
		client.Close()
		upstream.Close()
	})
	defer idle.Stop()
	touch := func() { idle.Reset(l.opts.TCPIdle) }
	done := make(chan struct{}, 2)
	go func() {
		if _, err := io.Copy(upstream, carrying{client, touch}); err != nil {
			l.closeRead(upstream)
		}
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		if _, err := io.Copy(client, carrying{upstream, touch}); err != nil {
			client.CloseRead()
		}
		client.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}

// carrying is a connection that says when data was read from it.
type carrying struct {
	io.Reader
	read func()
}

func (c carrying) Read(b []byte) (int, error) {
	n, err := c.Reader.Read(b)
	if n > 0 {
		c.read()
	}
	return n, err
}

// closeWrite says that nothing more comes, and closeRead that nothing more
// is read, on a socket of the system when it is one.
func closeWrite(c net.Conn) {
	if c, ok := c.(*net.TCPConn); ok {
		c.CloseWrite()
	}
}

func (l *Local) closeRead(c net.Conn) {
	if c, ok := c.(*net.TCPConn); ok {
		c.CloseRead()
	}
}

// datagramOfFlow is a datagram of a flow of UDP that was read while the
// question of the flow waited, and is kept for the flow.
type datagramOfFlow struct {
	data []byte
	addr net.Addr
}

// acceptUDP is asked by the stack for the first packet of a program of the
// machine to an address and port (see udp.Forwarder): a flow. It is asked
// where the stack takes packets in, and says that the packet was taken
// at once, whatever becomes of the flow: the question of the flow is
// asked in the goroutine of the flow, and nothing waits here (section
// 4.5).
func (l *Local) acceptUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst, okDst := addrPort(id.LocalAddress, id.LocalPort)
	src, okSrc := addrPort(id.RemoteAddress, id.RemotePort)
	if !okDst || !okSrc || l.isClosed() || !l.enter() {
		return true
	}
	if l.inAdapter(dst.Addr()) {
		if l.isLocal(dst.Addr()) || l.isAdapterBroadcast(dst.Addr()) ||
			(l.opts.Decide == nil && l.opts.OpenPort == nil) {
			l.leave()
			return true
		}
	} else if l.forbidden(dst.Addr()) {
		// The place it took is given back (S6-06): kept, 4096 packets
		// to a forbidden address took every place for good.
		l.leave()
		return true
	}
	// A flow has no handshake: its packets come to the socket that is made
	// for it here only while the stack owns the address. So it is held for
	// the life of the flow.
	if l.hold(dst.Addr()) != nil {
		l.leave()
		return true
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		l.release(dst.Addr())
		l.leave()
		return true
	}
	client := gonet.NewUDPConn(&wq, ep)
	l.workers.Add(1)
	go func() {
		defer l.workers.Done()
		defer l.leave()
		defer l.release(dst.Addr())
		l.relayUDP(client, src, dst)
	}()
	return true
}

// relayUDP carries a flow of UDP between the program and the internet (or a
// forwarded destination or a CX program on loopback), until neither sends for
// a while. The question of the flow is asked first, and the first datagrams
// of the flow are kept while the answer waits: at most 8 of them, and what
// comes beyond is dropped; the queue of the endpoint holds what waits behind
// them (section 4.5).
func (l *Local) relayUDP(client *gonet.UDPConn, src, dst netip.AddrPort) {
	f := newFlowOfUDP(l, client, src, dst)
	// Both ends are closed however the relay ends, and the reader of the
	// flow ends with them: the relay waits for it, so that nothing of the
	// flow is left when its place and its address are given back.
	defer func() {
		f.end()
		f.reader.Wait()
	}()
	// What the reader of the flow keeps while the question waits, and hands
	// over after it. It is nil for a stack that decides of nothing: the
	// relay reads the client itself then, as it did before part 3.
	var (
		kept      chan datagramOfFlow
		answer    Answer
		target    = dst
		isProcess bool
	)
	inAd := l.inAdapter(dst.Addr())
	if l.isTuntap(dst.Addr()) {
		if l.opts.OpenPort == nil {
			return
		}
		kept = f.keep()
		asked := Question{
			ID: l.ids.new(), Proto: ProtoUDP,
			Src: src.Addr(), SrcPort: src.Port(),
			Dst: dst.Addr(), DstPort: dst.Port(),
			Cancel: f.cancel, Done: l.ctx.Done(),
		}
		defer l.sayEnded(asked)
		answer = l.opts.OpenPort(asked)
		if answer.action() != ActionProcess || f.over.Load() || l.isClosed() {
			return
		}
		// The flow is of this opening of the port, and ends with it
		// (ForgetUDPPort). One that closed while the answer was on its way
		// is told by VerifyListener, which is asked below, after the flow
		// is known here.
		id := l.rememberUDPPort(answer.Opening, f.cancel)
		defer l.forgetUDPFlow(answer.Opening, id)
		target = answer.Target
		isProcess = true
	} else if l.opts.Decide != nil {
		kept = f.keep()
		asked := Question{
			ID: l.ids.new(), Proto: ProtoUDP,
			Src: src.Addr(), SrcPort: src.Port(),
			Dst: dst.Addr(), DstPort: dst.Port(),
			CanForward: l.canForward,
			Cancel:     f.cancel, Done: l.ctx.Done(),
		}
		defer l.sayEnded(asked)
		// At most 64 flows wait (section 4.5). Without a place, the
		// question is asked bounded, and is answered at once.
		asked.Bounded = !l.beginUDPWait()
		answer = l.opts.Decide(asked)
		if !asked.Bounded {
			l.endUDPWait()
		}
		if f.over.Load() || l.isClosed() {
			return
		}
		switch answer.action() {
		case ActionAccept:
			if inAd || l.forbidden(dst.Addr()) {
				return
			}
		case ActionForward:
			if !answer.Target.IsValid() || answer.Target.Port() == 0 || l.forbiddenForward(answer.Target.Addr()) {
				return
			}
			target = answer.Target
		case ActionProcess:
			target = answer.Target
			isProcess = true
		default:
			return // blocked
		}
	} else if inAd {
		return
	}
	f.decided.Store(true)

	if isProcess {
		if !target.IsValid() || target.Addr().Unmap() != loopbackV4 || target.Port() == 0 ||
			answer.VerifyListener == nil || !answer.VerifyListener() {
			return
		}
	}

	var family *net.UDPAddr
	switch {
	case target.Addr().IsLoopback() && target.Addr().Is4():
		family = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	case target.Addr().IsLoopback():
		family = &net.UDPAddr{IP: net.IPv6loopback}
	case target.Addr().Is6():
		family = &net.UDPAddr{IP: net.IPv6zero}
	default:
		family = &net.UDPAddr{IP: net.IPv4zero}
	}
	// The socket takes the port that the system gives, and never that of
	// the program: the program would say which port of the machine is
	// taken by the stack, and could take one that a service of the
	// machine needs, or read what the internet sends to it (S6-16).
	backend, err := l.opts.ListenPacket(network("udp", target.Addr()), family, target.Addr())
	if err != nil {
		l.limitedLog("forward: no socket for the UDP flow from %s to %s: %v", src, target, err)
		return
	}
	// From here on the flow closes the socket, with its other end. Close of
	// the stack closes it too.
	if !f.use(backend) || !l.track(backend) {
		return
	}
	defer l.untrack(backend)
	if isProcess {
		// Re-check ownership after opening the backend socket and before any
		// datagram is sent, in case the UDP port changed owner (section 5.1).
		// What was asked a moment ago is not enough here: the flow is known
		// to the one who answered since then, and what ended in between ended
		// nothing of it.
		if !answer.VerifyListener() || f.over.Load() {
			return
		}
		if answer.OnProcess != nil {
			if localPort, ok := localPortOf(backend.LocalAddr()); ok {
				answer.OnProcess(localPort)
			}
		}
	}

	// Whose port it is is asked again for every datagram, in both ways.
	stillOwned := answer.VerifyDatagram
	if stillOwned == nil {
		stillOwned = answer.VerifyListener
	}

	idle := udpIdle
	if dst.Port() == 53 || target.Port() == 53 {
		idle = dnsIdle
	}
	// A packet in either way starts the time anew.
	timer := time.AfterFunc(idle, f.end)
	defer timer.Stop()
	extend := func() { timer.Reset(idle) }

	to := net.UDPAddrFromAddrPort(target)
	from := net.UDPAddrFromAddrPort(src)
	var ways sync.WaitGroup
	ways.Add(2)
	// Each way reads into a buffer of its own (S6-09): with one for both,
	// what one way read could be written over by the other before it was
	// sent. Each is small at first (see udpLeast). The way that ends first
	// ends the flow, and with it the other.
	go func() {
		defer ways.Done()
		defer f.end()
		if kept == nil {
			fromClient := datagrams{conn: client, buf: make([]byte, udpLeast)}
			for {
				data, _, err := fromClient.read()
				if err != nil {
					f.failed("reading what the program sends", err)
					return
				}
				if !f.send(data, to) {
					return
				}
				extend()
			}
		}
		// What was kept while the question waited goes on first, and what
		// the reader hands over after it. Nothing goes on once the flow
		// was cancelled: the lists closed it, and what it had kept is
		// not sent to the place it is no longer allowed (R-Fixing-05).
		for dg := range kept {
			if isProcess && !stillOwned() {
				// The port is not the program's any more: the flow ends
				// here, and that is no error.
				return
			}
			if !f.send(dg.data, to) {
				return
			}
			extend()
		}
	}()
	go func() {
		defer ways.Done()
		defer f.end()
		fromInternet := datagrams{conn: backend, buf: make([]byte, udpLeast)}
		for {
			data, addr, err := fromInternet.read()
			if err != nil {
				f.failed("reading what comes back", err)
				return
			}
			// Only what the flow was made to comes back.
			got, ok := addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			a, ok := netip.AddrFromSlice(got.IP)
			if !ok || a.Unmap() != target.Addr().Unmap() || got.Port != int(target.Port()) {
				continue
			}
			// A reply is delivered only while the port is still the
			// program's: the process may have ended, and the port changed
			// owner (R-Fixing-17).
			if isProcess && !stillOwned() {
				return
			}
			if _, err := client.WriteTo(data, from); err != nil {
				f.failed("giving the program what came back", err)
				return
			}
			extend()
		}
	}()
	ways.Wait()
}

// rememberUDPPort and forgetUDPFlow keep and take the flows that came to
// a port a CX program opened (R-Fixing-17), by the opening of the port
// (Answer.Opening) and not by its number: the number may be another
// program's a moment after it was closed, and the flows of the next opening
// are not those of this one.
func (l *Local) rememberUDPPort(opening uint64, cancel func()) uint64 {
	l.openPortMu.Lock()
	defer l.openPortMu.Unlock()
	if l.openPortFlows == nil {
		l.openPortFlows = map[uint64]map[uint64]func(){}
	}
	if l.openPortFlows[opening] == nil {
		l.openPortFlows[opening] = map[uint64]func(){}
	}
	l.openPortFlow++
	l.openPortFlows[opening][l.openPortFlow] = cancel
	return l.openPortFlow
}

func (l *Local) forgetUDPFlow(opening, id uint64) {
	l.openPortMu.Lock()
	defer l.openPortMu.Unlock()
	delete(l.openPortFlows[opening], id)
	if len(l.openPortFlows[opening]) == 0 {
		delete(l.openPortFlows, opening)
	}
}

// ForgetUDPPort ends every UDP flow that came to a port a CX program opened,
// for the engine, when that opening ended: the program closed the port, or
// its process ended. opening is the one that the engine gave the flows
// (Answer.Opening). It is what the Stack of the engine may be asked through
// (adapterStack).
func (l *Local) ForgetUDPPort(opening uint64) {
	l.openPortMu.Lock()
	cancels := l.openPortFlows[opening]
	delete(l.openPortFlows, opening)
	l.openPortMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// datagrams reads one way of a flow of UDP. The buffer is small at first
// and doubles when a datagram does not fit it, up to udpMost. A datagram
// that fills the buffer is taken for one that was cut, which a read says
// nothing of: it is not sent on, as a datagram of UDP is lost.
type datagrams struct {
	conn net.PacketConn
	buf  []byte
}

// read gives the next datagram to send on, good until the next read, and
// where it came from.
func (d *datagrams) read() ([]byte, net.Addr, error) {
	for {
		n, addr, err := d.conn.ReadFrom(d.buf)
		if err != nil {
			return nil, nil, err
		}
		if n < len(d.buf) || len(d.buf) >= udpMost {
			return d.buf[:n], addr, nil
		}
		d.buf = make([]byte, min(2*len(d.buf), udpMost))
	}
}

// Close ends the stack: every connection and flow, the stack, and the two
// ways to and from the adapter. Then it closes the adapter. Nothing of the
// stack runs after it (rule C3), and it waits for nobody outside: who waits
// for an answer is told that it is not waited for (Question.Done), and a
// handshake that the other end does not answer is ended.
func (l *Local) Close() error {
	l.closeOnce.Do(func() {
		// Who waits for an answer, for a dial or for room on the way to the
		// adapter waits no more, and nothing new begins from here on.
		l.cancel()
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
		l.endHandshakes()
		l.st.Destroy() // ends every socket of the stack, and with it every copy
		l.mu.Lock()
		upstreams := make([]io.Closer, 0, len(l.upstreams))
		for c := range l.upstreams {
			upstreams = append(upstreams, c)
		}
		l.mu.Unlock()
		for _, c := range upstreams {
			c.Close()
		}
		l.closeEcho() // ends the one that reads the socket of the pings
		// Close closes the channel of Done too: the owner may watch it
		// (Done). fail keeps the error of the adapter when there is one.
		l.fail(ErrClosed)
		l.closeErr = l.closeLists()
	})
	l.workers.Wait()
	l.endEchoes() // no question of a ping is being asked any more
	// The adapter was closed once, by pump or above: what that gave is
	// what Close gives.
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeErr = l.listsErr
	return l.closeErr
}
