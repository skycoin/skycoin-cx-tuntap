// Package forward lets a hub give its clients a way to the internet
// (playbook, M6, part 2). A client in full-tunnel mode sends everything to
// its hub. What is for the hub itself goes to the adapter of the tunnel.
// What comes here is for somewhere else, and the hub sends it on in its
// own name, as a translation of addresses does, and gives the answers
// back to the client.
//
// It is done in the process of the server, with a network stack in
// userspace (gVisor): Windows 10 has no translation of addresses for it,
// and the way is the same on every system.
//
// The device sits above the lists of the filter: WireGuard reads and
// writes it. What goes to the internet is checked by the lists as a packet
// of a program of the hub itself would be: by where it goes when it goes
// out, and by where it comes from when it comes back. So the lists of the
// hub say what its clients may reach, and "deny add" stops it for every
// one of them.
//
// TCP and UDP cross a hub, and so does a ping of IPv4 (R6-04, echo.go).
// A ping of IPv6 does not: Windows gives no raw socket for it. And a
// client does not reach the hub by this way: the hub is reached at its
// address in the tunnel, and nowhere else. A client reaches the hub's
// own machine at that address, and the machine's other addresses are
// refused here.
//
// Where the hub has no way to the IPv6 internet, what a client sends
// there is answered "no route to destination", as by a router that has
// none: the program of the client takes its address of IPv4 at once.
// With no answer it would wait, and with a connection that is made and
// ends, it would not try IPv4 at all (found on a machine at R6).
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

	"golang.zx2c4.com/wireguard/tun"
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

	"github.com/skycoin/tuntap/internal/filter"
)

// Lists is the filter around the adapter, as the device needs it: the
// adapter as its lists leave it (tun.Device), and what the lists say of a
// packet that is not for the adapter (Forwarded).
type Lists interface {
	tun.Device
	// Forwarded says whether a packet that goes to the internet for a
	// client goes on: by where it goes with filter.Out, by where it comes
	// from with filter.In.
	Forwarded(packet []byte, dir filter.Direction) bool
}

// Options is what the device needs to know. What is nil has its default.
type Options struct {
	// Local are the addresses of the hub in the tunnel. A packet of a
	// client to one of them is for the hub itself.
	Local []netip.Addr
	// Tunnel are the networks of the tunnel: the routes of the hub, which
	// its system sends into the adapter. A packet of a client to one of
	// their addresses that is not the hub's is for another machine of the
	// tunnel, and is not sent on (S6-01): sent on, it would go back into
	// the tunnel from the hub's own socket, and the other machine would
	// take it as one of the hub's. A hub does not carry its clients to
	// each other.
	Tunnel []netip.Prefix
	// MTU is the largest packet of the adapter.
	MTU uint32
	// Dial dials the internet for a client. The default is the dialer of
	// the system.
	Dial func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
	// ListenPacket opens the socket of a UDP flow. The default is the
	// one of the system.
	ListenPacket func(network string, addr *net.UDPAddr) (net.PacketConn, error)
	// ListenEcho opens the socket of ICMP that the pings of clients go
	// out on (R6-04): "ip4:icmp", raw. The default is the one of the
	// system, which on Windows wants administrator rights. Where it
	// gives none, a ping does not cross.
	ListenEcho func(network, address string) (net.PacketConn, error)
	// Own gives the addresses of the machine of the hub outside the
	// tunnel. The default asks the interfaces.
	Own func() ([]netip.Addr, error)
	// Way6 says what keeps this hub from the IPv6 internet: an error
	// when there is no way. The default asks the system for a route to
	// an address of it, as a socket does that connects and sends nothing.
	Way6 func() error
	// Logf logs what goes wrong. nil logs nothing.
	Logf func(format string, args ...any)
}

// The limits of the device.
const (
	// queueSize is how many packets wait in each way. What comes beyond
	// is dropped: TCP asks again, and UDP loses a packet.
	queueSize = 256
	// maxInFlight is how many connections of TCP are being made at once.
	maxInFlight = 128
	// maxFlows is how many connections of TCP and flows of UDP are open
	// at once, for all the clients together: the clients cannot use the
	// whole of the hub. One client can take every place of this and of
	// maxInFlight; the limits are not by client (S6-07, open).
	maxFlows = 4096
	// dialTimeout is how long the hub tries to reach the internet for a
	// connection.
	dialTimeout = 20 * time.Second
	// udpIdle is how long a flow of UDP lives without a packet, and
	// dnsIdle for one to a DNS server, which is asked once.
	udpIdle = 2 * time.Minute
	dnsIdle = 30 * time.Second
	// ownFor is how long the addresses of the machine are good.
	ownFor = 30 * time.Second
	// way6For is how long the answer of Way6 is good, and way6Lost is
	// how long no connection of IPv6 is made after one was not.
	way6For  = 30 * time.Second
	way6Lost = time.Minute
	// unreachable6 is what a router says that has no route (RFC 4443):
	// the message of ICMPv6 "destination unreachable", with its code.
	unreachable6 = 1
	noRoute6     = 0
	// hopLimit is that of a router's own message, and minimumMTU6 is
	// the least an address of IPv6 may count on (RFC 8200): a message
	// with what it carries of the packet fits in it.
	hopLimit    = 64
	minimumMTU6 = 1280
	// protoICMP6 is the next header of ICMPv6.
	protoICMP6 = 58
	// failLogEvery is how often a failure to reach the internet is
	// logged: one line in that time, and not one per packet.
	failLogEvery = 10 * time.Second
)

// nicID is the one interface of the stack of userspace.
const nicID = 1

// ErrClosed says that the device is closed.
var ErrClosed = errors.New("the adapter is closed")

// Device is what the transport gets on a hub: a tun.Device, as the filter
// is on a client. WireGuard writes to it what comes from the clients, and
// reads from it what is to go to them: what the hub itself sends into the
// tunnel, and what the internet answers.
type Device struct {
	lists  Lists
	opts   Options
	ctx    context.Context
	cancel context.CancelFunc

	// toPeers is what waits for WireGuard: the answers of the internet.
	// fromTUN is what the adapter gave, read by pump: WireGuard waits in
	// one read, so someone has to read the adapter for it while answers
	// come from elsewhere.
	toPeers  chan []byte
	fromTUN  chan []byte
	pumpDone chan struct{}
	lost     chan struct{}
	readErr  error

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
	own       []netip.Addr
	ownAt     time.Time
	// way6 is whether the hub had a way to the IPv6 internet when it was
	// last asked, at way6At; until way6LostUntil none is tried.
	way6          bool
	way6At        time.Time
	way6LostUntil time.Time
	held          map[netip.Addr]int // for how many connections the stack owns an address
	closed        bool
	workers       sync.WaitGroup
	closeOnce     sync.Once
	closeErr      error

	echo echoRelay // the pings of the clients, under mu
}

// New makes the device over the adapter, with the lists of the filter. It
// starts reading the adapter: Close ends that (rule C3).
func New(lists Lists, o Options) (*Device, error) {
	if lists == nil {
		return nil, errors.New("the forwarder needs the adapter and its lists")
	}
	mtu := o.MTU
	if mtu == 0 {
		n, err := lists.MTU()
		if err != nil {
			return nil, fmt.Errorf("the forwarder needs the MTU of the adapter: %w", err)
		}
		mtu = uint32(n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Device{
		lists: lists, opts: o, ctx: ctx, cancel: cancel,
		toPeers: make(chan []byte, queueSize), fromTUN: make(chan []byte, queueSize),
		pumpDone: make(chan struct{}), lost: make(chan struct{}),
		upstreams: map[io.Closer]struct{}{},
	}
	if d.opts.Dial == nil {
		d.opts.Dial = dialOfTheSystem
	}
	if d.opts.ListenPacket == nil {
		d.opts.ListenPacket = func(network string, addr *net.UDPAddr) (net.PacketConn, error) {
			return net.ListenUDP(network, addr)
		}
	}
	if d.opts.Own == nil {
		d.opts.Own = ownAddresses
	}
	if d.opts.Way6 == nil {
		d.opts.Way6 = way6OfTheSystem
	}
	if d.opts.ListenEcho == nil {
		d.opts.ListenEcho = net.ListenPacket
	}
	if d.opts.Logf == nil {
		d.opts.Logf = func(string, ...any) {}
	}

	// The stack: IPv4 and IPv6, TCP and UDP. ICMP is not there: a ping
	// of IPv4 goes on by the relay (echo.go), and the rest is dropped.
	d.st = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	d.link = &linkEndpoint{Endpoint: channel.New(queueSize, mtu, ""), toPeers: d.toPeer}
	// The stack checks the checksums of what comes in, as the stack of a
	// system does with a packet from an adapter. WireGuard checks its own
	// seal on what a client sends, and not the checksums in the packet
	// (found in the reading of the vendored code at R6).
	if err := d.st.CreateNIC(nicID, d.link); err != nil {
		d.st.Destroy()
		cancel()
		return nil, fmt.Errorf("making the interface of the stack: %v", err)
	}
	// The stack answers for every address a client sends to: it takes the
	// packets whoever they are for (promiscuous), and sends in the name
	// of every address it answers for (spoofing).
	if err := d.st.SetPromiscuousMode(nicID, true); err != nil {
		d.st.Destroy()
		cancel()
		return nil, fmt.Errorf("the stack does not take every packet: %v", err)
	}
	if err := d.st.SetSpoofing(nicID, true); err != nil {
		d.st.Destroy()
		cancel()
		return nil, fmt.Errorf("the stack does not send in every name: %v", err)
	}
	routes, err := routesToEverything()
	if err != nil {
		cancel()
		return nil, err
	}
	d.st.SetRouteTable(routes)
	tcpForwarder := tcp.NewForwarder(d.st, 0, maxInFlight, d.acceptTCP)
	d.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(d.st, d.acceptUDP)
	d.st.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	d.workers.Add(1)
	go d.pump()
	return d, nil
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
// to the peers.
type linkEndpoint struct {
	*channel.Endpoint
	toPeers func([]byte)
}

// WritePackets hands what the stack sends on, as bytes of their own: the
// stack lets go of its packets when this returns.
func (e *linkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		e.toPeers(stack.PayloadSince(pkt.NetworkHeader()).AsSlice())
		n++
	}
	return n, nil
}

// pump reads the adapter, through the lists, for WireGuard: what the hub
// itself sends into the tunnel. It ends when the adapter does.
func (d *Device) pump() {
	defer d.workers.Done()
	defer close(d.pumpDone)
	batch := max(d.lists.BatchSize(), 1)
	bufs, sizes := make([][]byte, batch), make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, int(d.mtu())+128)
	}
	for {
		n, err := d.lists.Read(bufs, sizes, 0)
		for i := 0; i < n && i < len(bufs); i++ {
			if sizes[i] <= 0 || sizes[i] > len(bufs[i]) {
				continue
			}
			packet := slices.Clone(bufs[i][:sizes[i]])
			select {
			case d.fromTUN <- packet:
			case <-d.ctx.Done():
				return
			}
		}
		if errors.Is(err, io.ErrShortBuffer) && d.ctx.Err() == nil {
			continue // a packet larger than the buffer: WireGuard passes over it too
		}
		if err != nil {
			if d.ctx.Err() == nil {
				d.fail(err)
			}
			return
		}
	}
}

// mtu is the MTU the device was made with.
func (d *Device) mtu() uint32 {
	if d.opts.MTU > 0 {
		return d.opts.MTU
	}
	n, err := d.lists.MTU()
	if err != nil || n <= 0 {
		return 1500
	}
	return uint32(n)
}

// fail says that the adapter can be read no more, and ends pump.
func (d *Device) fail(err error) {
	d.mu.Lock()
	if d.readErr == nil {
		d.readErr = err
		close(d.lost)
	}
	d.mu.Unlock()
}

// Read is the read for WireGuard: the answers of the internet and what the
// hub sends into the tunnel, whichever comes first.
//
// WireGuard asks for as many packets as it handles at once, which is more
// than one where its socket takes them in batches (Linux: 128). It needs
// the first packet and does not wait for the others: Read returns with what
// is there, after waiting for the first.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for n < len(bufs) {
		if offset < 0 || offset >= len(bufs[n]) {
			return n, io.ErrShortBuffer
		}
		var packet []byte
		if n == 0 {
			select {
			case packet = <-d.toPeers:
			case packet = <-d.fromTUN:
			case <-d.lost:
				d.mu.Lock()
				err := d.readErr
				d.mu.Unlock()
				return n, err
			case <-d.ctx.Done():
				return n, ErrClosed
			}
		} else {
			// What came since, and nothing more: the rest waits for the
			// next call.
			select {
			case packet = <-d.toPeers:
			case packet = <-d.fromTUN:
			default:
				return n, nil
			}
		}
		if packet == nil {
			return n, ErrClosed
		}
		if len(packet) > len(bufs[n])-offset {
			continue // larger than the adapter takes: not passed on
		}
		copy(bufs[n][offset:], packet)
		sizes[n] = len(packet)
		n++
	}
	return n, nil
}

// Write is the write for WireGuard: what came from the clients. A packet
// to the hub itself goes to the adapter, through the lists. The rest goes
// to the internet, when the lists let it.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	var own [][]byte
	for _, buf := range bufs {
		if offset < 0 || offset >= len(buf) {
			continue
		}
		packet := buf[offset:]
		if d.isLocal(packet) {
			own = append(own, buf)
		} else {
			d.toInternet(packet)
		}
	}
	if len(own) > 0 {
		if _, err := d.lists.Write(own, offset); err != nil && !errors.Is(err, os.ErrClosed) {
			d.opts.Logf("forward: writing to the adapter what is for the hub: %v", err)
		}
	}
	return len(bufs), nil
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

// isLocal says whether the packet is for the hub itself.
func (d *Device) isLocal(packet []byte) bool {
	dst, _, ok := destinationOf(packet)
	if !ok {
		return false // no IP packet: dropped here, and not given to the adapter
	}
	return slices.Contains(d.opts.Local, dst)
}

// toInternet gives a packet of a client to the stack, when the lists let
// it go where it goes. Only TCP and UDP go there: the stack has nothing
// else. A ping of IPv4 goes on by the relay, and the rest is dropped. (The
// stack took an echo request of ICMPv6 for any address, and answered it
// in the name of the internet: found on a machine at R6.)
func (d *Device) toInternet(packet []byte) {
	dst, protocol, ok := destinationOf(packet)
	if !ok {
		return
	}
	if !dst.IsGlobalUnicast() || d.inTunnel(dst) {
		// For nobody in particular, or for nowhere (a broadcast, the
		// loopback, a link-local address): nothing is asked of the
		// internet, and the lists do not count it as passed. On a machine
		// of the test of M6 the table of the hub showed the discovery
		// packets of a client as passed. For another machine of the
		// tunnel: a hub does not carry its clients to each other (S6-01).
		return
	}
	if protocol == ipv6.ProtocolNumber && d.noWay6() {
		d.unreachable6(packet)
		return
	}
	if !d.lists.Forwarded(packet, filter.Out) {
		return
	}
	if isPing(protocol, packet) {
		d.echoRequest(packet) // and what is not an echo request is dropped
		return
	}
	if !isTCPOrUDP(protocol, packet) {
		return // ICMPv6 and the rest: the stack would answer in a name that is not its own
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(slices.Clone(packet)),
	})
	pkt.NetworkProtocolNumber = protocol
	d.link.InjectInbound(protocol, pkt)
	pkt.DecRef()
}

// toPeer gives a packet of the stack to WireGuard, for the client, when
// the lists let it come from where it comes from.
func (d *Device) toPeer(packet []byte) {
	if !d.lists.Forwarded(packet, filter.In) {
		return
	}
	d.give(packet)
}

// give hands a packet to WireGuard, for the client.
func (d *Device) give(packet []byte) {
	packet = slices.Clone(packet) // the stack lets go of it when this returns
	select {
	case d.toPeers <- packet:
	case <-d.ctx.Done():
	default:
		// What waits is what the queue holds: this one is lost. TCP asks
		// again.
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

// enter counts a connection or a flow, and says whether there is room.
func (d *Device) enter() bool {
	if d.flows.Add(1) <= maxFlows {
		return true
	}
	d.flows.Add(-1)
	return false
}

// forbidden says whether a client is not sent there: to nowhere, to the
// hub's own machine by another way than the tunnel, to another machine of
// the tunnel (S6-01).
func (d *Device) forbidden(dst netip.Addr) bool {
	switch {
	case !dst.IsValid() || dst.Zone() != "" || dst.IsUnspecified() || dst.IsLoopback() ||
		dst.IsMulticast() || dst.IsLinkLocalUnicast() || !dst.IsGlobalUnicast() ||
		d.inTunnel(dst):
		return true
	}
	for _, own := range d.ownNow() {
		if own == dst {
			return true
		}
	}
	return false
}

// inTunnel says whether dst is in a network of the tunnel (Options.Tunnel).
// An address of IPv4 written as one of IPv6 is taken as the address of
// IPv4 it is.
func (d *Device) inTunnel(dst netip.Addr) bool {
	dst = dst.Unmap()
	for _, network := range d.opts.Tunnel {
		if network.Contains(dst) {
			return true
		}
	}
	return false
}

// ownNow is the addresses of the machine outside the tunnel, asked for at
// most once in ownFor.
func (d *Device) ownNow() []netip.Addr {
	d.mu.Lock()
	own, at := d.own, d.ownAt
	d.mu.Unlock()
	if time.Since(at) < ownFor {
		return own
	}
	asked, err := d.opts.Own()
	if err != nil {
		d.opts.Logf("forward: the addresses of this machine are not known: %v", err)
		return own
	}
	var clean []netip.Addr
	for _, a := range asked {
		a = a.WithZone("").Unmap()
		if a.IsValid() && !slices.Contains(d.opts.Local, a) && !slices.Contains(clean, a) {
			clean = append(clean, a)
		}
	}
	d.mu.Lock()
	d.own, d.ownAt = clean, time.Now()
	d.mu.Unlock()
	return clean
}

// noWay6 says whether a packet of IPv6 cannot go to the internet from
// this hub. The system is asked at most once in way6For. After a
// connection of IPv6 was not made, the way is taken as lost for a while
// whether or not there is a route: the hub may have one and nothing
// behind it, and one address of the internet may be down over IPv6 and
// up over IPv4.
func (d *Device) noWay6() bool {
	d.mu.Lock()
	lost := time.Now().Before(d.way6LostUntil)
	at, way := d.way6At, d.way6
	d.mu.Unlock()
	if lost || time.Since(at) < way6For {
		return lost || !way
	}
	err := d.opts.Way6()
	way = err == nil
	d.mu.Lock()
	d.way6, d.way6At = way, time.Now()
	d.mu.Unlock()
	if said := !way; said != d.way6Said.Swap(said) {
		if way {
			d.opts.Logf("forward: this hub has a way to the IPv6 internet again")
		} else {
			d.opts.Logf("forward: this hub has no way to the IPv6 internet (%v): what a client sends there is answered unreachable, and it takes its address of IPv4", err)
		}
	}
	return !way
}

// lose6 takes the way to the IPv6 internet as lost: a connection of IPv6
// was not made.
func (d *Device) lose6() {
	d.mu.Lock()
	d.way6LostUntil = time.Now().Add(way6Lost)
	d.mu.Unlock()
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

// unreachable6 answers a packet of a client that cannot go to the IPv6
// internet, as a router that has no route does (RFC 4443): "no route to
// destination", from the address of the hub in the tunnel, with the start
// of the packet. It is the hub's own answer, and not one of the
// internet: it goes to the client without the lists. Without an address of
// IPv6 in the tunnel there is nothing to say it from: then the packet is
// only dropped.
func (d *Device) unreachable6(packet []byte) {
	if len(packet) < 40+8 {
		return
	}
	// The answer goes to the client: where the packet came from.
	to, ok := netip.AddrFromSlice(packet[8:24])
	if !ok {
		return
	}
	var from netip.Addr
	for _, a := range d.opts.Local {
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
	d.give(answer)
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
func (d *Device) track(c io.Closer) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		c.Close()
		return false
	}
	d.upstreams[c] = struct{}{}
	return true
}

// untrack forgets a connection that ended.
func (d *Device) untrack(c io.Closer) {
	d.mu.Lock()
	delete(d.upstreams, c)
	d.mu.Unlock()
}

// limitedLog logs a failure of the internet at most once in failLogEvery.
func (d *Device) limitedLog(format string, args ...any) {
	now := time.Now().UnixNano()
	if last := d.lastFail.Load(); now-last < int64(failLogEvery) ||
		!d.lastFail.CompareAndSwap(last, now) {
		return
	}
	d.opts.Logf(format, args...)
}

// hold makes the stack own a for the moment: it answers for an address
// only while the address is one of its own, however many packets it takes
// (promiscuous). Every hold ends with a release.
func (d *Device) hold(a netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held == nil {
		d.held = map[netip.Addr]int{}
	}
	d.held[a]++
	if d.held[a] > 1 || d.closed {
		return nil
	}
	protocol := ipv4.ProtocolNumber
	if a.Is6() {
		protocol = ipv6.ProtocolNumber
	}
	address := tcpip.AddrFromSlice(a.AsSlice())
	return said(d.st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          protocol,
		AddressWithPrefix: address.WithPrefix(),
	}, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint, ConfigType: stack.AddressConfigStatic}))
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
func (d *Device) release(a netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held[a] > 1 {
		d.held[a]--
		return
	}
	delete(d.held, a)
	if !d.closed {
		d.st.RemoveAddress(nicID, tcpip.AddrFromSlice(a.AsSlice()))
	}
}

// acceptTCP is asked by the stack for every connection a client tries to
// make (see tcp.Forwarder).
func (d *Device) acceptTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst, ok := addrPort(id.LocalAddress, id.LocalPort)
	if !ok || !d.enter() {
		r.Complete(true) // says no with a reset
		return
	}
	// The connection counts until it ends: in pipe, once it is made, and
	// here until then (S6-06). Counted only while it was being made, an
	// open connection held no place, and maxFlows bounded nothing.
	piped := false
	defer func() {
		if !piped {
			d.flows.Add(-1)
		}
	}()
	if d.forbidden(dst.Addr()) {
		d.limitedLog("forward: a client asked for %s, which is not reached by this way", dst)
		r.Complete(true)
		return
	}
	if d.hold(dst.Addr()) != nil {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	// This ends when the client has made the connection (three segments):
	// the internet is dialed only for a connection that is made.
	ep, err := r.CreateEndpoint(&wq)
	// The socket is made for the address and keeps it: the handshake and
	// all that follows come to the socket, whether or not the address is
	// still the stack's.
	d.release(dst.Addr())
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	piped = true
	d.workers.Add(1)
	go func() {
		defer d.workers.Done()
		defer d.flows.Add(-1)
		d.pipe(gonet.NewTCPConn(&wq, ep), dst)
	}()
}

// pipe joins the client's connection to one to the internet, and ends
// when both sides do.
func (d *Device) pipe(client *gonet.TCPConn, dst netip.AddrPort) {
	defer client.Close()
	ctx, cancel := context.WithTimeout(d.ctx, dialTimeout)
	upstream, err := d.opts.Dial(ctx, network("tcp", dst.Addr()), dst)
	cancel()
	if err != nil {
		d.limitedLog("forward: the internet is not reached for %s: %v", dst, err)
		if dst.Addr().Is6() && !dst.Addr().Is4In6() {
			d.lose6()
		}
		return
	}
	if !d.track(upstream) {
		return
	}
	defer func() {
		d.untrack(upstream)
		upstream.Close()
	}()
	done := make(chan struct{}, 2)
	go func() {
		if _, err := io.Copy(upstream, client); err != nil {
			d.closeRead(upstream)
		}
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		if _, err := io.Copy(client, upstream); err != nil {
			client.CloseRead()
		}
		client.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}

// closeWrite says that nothing more comes, and closeRead that nothing more
// is read, on a socket of the system when it is one.
func closeWrite(c net.Conn) {
	if c, ok := c.(*net.TCPConn); ok {
		c.CloseWrite()
	}
}

func (d *Device) closeRead(c net.Conn) {
	if c, ok := c.(*net.TCPConn); ok {
		c.CloseRead()
	}
}

// acceptUDP is asked by the stack for the first packet of a client to an
// address and port (see udp.Forwarder): a flow. It always says that the
// packet was taken, so that the stack sends no ICMP.
func (d *Device) acceptUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst, okDst := addrPort(id.LocalAddress, id.LocalPort)
	src, okSrc := addrPort(id.RemoteAddress, id.RemotePort)
	if !okDst || !okSrc || !d.enter() {
		return true
	}
	if d.forbidden(dst.Addr()) {
		// The place it took is given back (S6-06): kept, 4096 packets
		// to a forbidden address took every place for good.
		d.flows.Add(-1)
		return true
	}
	// A flow has no handshake: its packets come to the socket that is made
	// for it here only while the stack owns the address. So it is held for
	// the life of the flow.
	if d.hold(dst.Addr()) != nil {
		d.flows.Add(-1)
		return true
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		d.release(dst.Addr())
		d.flows.Add(-1)
		return true
	}
	d.workers.Add(1)
	go func() {
		defer d.workers.Done()
		defer d.flows.Add(-1)
		defer d.release(dst.Addr())
		d.relayUDP(gonet.NewUDPConn(&wq, ep), src, dst)
	}()
	return true
}

// relayUDP carries a flow of UDP between the client and the internet,
// until neither sends for a while.
func (d *Device) relayUDP(client net.PacketConn, src, dst netip.AddrPort) {
	defer client.Close()
	family := &net.UDPAddr{IP: net.IPv4zero}
	if dst.Addr().Is6() {
		family = &net.UDPAddr{IP: net.IPv6zero}
	}
	// The port of the client is kept where it is free: what the internet
	// answers to a port that sent to it.
	listen := *family
	listen.Port = int(src.Port())
	backend, err := d.opts.ListenPacket(network("udp", dst.Addr()), &listen)
	if err != nil {
		listen.Port = 0
		if backend, err = d.opts.ListenPacket(network("udp", dst.Addr()), &listen); err != nil {
			d.limitedLog("forward: no socket for the UDP flow from %s to %s: %v", src, dst, err)
			return
		}
	}
	if !d.track(backend) {
		return
	}
	defer d.untrack(backend)
	defer backend.Close()

	idle := udpIdle
	if dst.Port() == 53 {
		idle = dnsIdle
	}
	// A packet in either way starts the time anew.
	timer := time.AfterFunc(idle, func() {
		client.SetDeadline(time.Now())
		backend.SetDeadline(time.Now())
	})
	defer timer.Stop()
	extend := func() { timer.Reset(idle) }

	to := net.UDPAddrFromAddrPort(dst)
	from := net.UDPAddrFromAddrPort(src)
	done := make(chan struct{}, 2)
	// Each way reads into a buffer of its own (S6-09): with one for both,
	// what one way read could be written over by the other before it was
	// sent.
	go func() {
		defer func() {
			backend.SetDeadline(time.Now())
			done <- struct{}{}
		}()
		buf := make([]byte, 64*1024)
		for {
			n, _, err := client.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := backend.WriteTo(buf[:n], to); err != nil {
				return
			}
			extend()
		}
	}()
	go func() {
		defer func() {
			client.SetDeadline(time.Now())
			done <- struct{}{}
		}()
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			// Only what the flow was made to comes back.
			got, ok := addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			a, ok := netip.AddrFromSlice(got.IP)
			if !ok || a.Unmap() != dst.Addr() || got.Port != int(dst.Port()) {
				continue
			}
			if _, err := client.WriteTo(buf[:n], from); err != nil {
				return
			}
			extend()
		}
	}()
	<-done
	<-done
}

// File, MTU, Name, Events and BatchSize are those of the adapter, as its
// lists give them. They are asked once: see filter.New.
func (d *Device) File() *os.File           { return d.lists.File() }
func (d *Device) MTU() (int, error)        { return d.lists.MTU() }
func (d *Device) Name() (string, error)    { return d.lists.Name() }
func (d *Device) Events() <-chan tun.Event { return d.lists.Events() }
func (d *Device) BatchSize() int           { return d.lists.BatchSize() }

// Close ends the forwarding: every connection and flow, the stack, and the
// reading of the adapter. Then it closes the adapter. Nothing of this
// device runs after it (rule C3).
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.cancel()
		d.st.Destroy() // ends every socket of the stack, and with it every copy
		d.mu.Lock()
		d.closed = true
		upstreams := make([]io.Closer, 0, len(d.upstreams))
		for c := range d.upstreams {
			upstreams = append(upstreams, c)
		}
		d.mu.Unlock()
		for _, c := range upstreams {
			c.Close()
		}
		d.closeEcho() // ends the one that reads the socket of the pings
		d.closeErr = d.lists.Close()
	})
	d.workers.Wait()
	return d.closeErr
}

// A Device is a tun.Device, as the transport gets it.
var _ tun.Device = (*Device)(nil)
