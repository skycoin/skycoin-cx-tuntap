// Package forward lets a hub give its clients a way to the internet
// (playbook, M6, part 2). A client in full-tunnel mode sends everything to
// its hub. What is for the hub itself goes to the adapter of the tunnel.
// What comes here is for somewhere else, and the hub sends it on in its
// own name, as a translation of addresses does, and gives the answers
// back to the client.
//
// Since M-Fixing (part 1) the stack has a second use: behind the adapter
// of the machine itself, with no tunnel and no hub (Local, local.go). Then
// what a program of the machine sends into the adapter ends in it, and
// what it sends on leaves by the network card of the machine.
//
// It is done in the process of the server, with a network stack in
// userspace (gVisor): Windows 10 has no translation of addresses for it,
// and the way is the same on every system.
//
// The device sits above the lists of the filter: WireGuard reads and
// writes it. What goes to the internet is checked by the lists as a packet
// of a program of the hub itself would be: by where it goes when it goes
// out, and by where it comes from when it comes back. And it is asked of
// the client too: "deny add" of the address of a client stops it for that
// client, on its way to the internet and back (S6-05).
// So the lists of the hub say what its clients may reach.
//
// TCP and UDP cross a hub, and so does a ping of IPv4 (R6-04, echo.go).
// A ping of IPv6 does not: Windows gives no raw socket for it. And a
// client does not reach the hub by this way: the hub is reached at its
// address in the tunnel, and nowhere else. A client reaches the hub's
// own machine at that address, and the machine's other addresses are
// refused here.
//
// A client sends to no broadcast of the hub's networks, and a flow of UDP
// takes none of the ports of the hub (S6-16).
//
// No client takes what is for the others (S6-07): the limits are by
// client as well as for all together. What a connection of TCP may hold
// is bounded too: its buffers are small, its data is not taken in
// fragments of IP, and it ends when nothing crosses it for a while.
//
// Where the hub has no way to the IPv6 internet, what a client sends
// there is answered "no route to destination", as by a router that has
// none: the program of the client takes its address of IPv4 at once.
// With no answer it would wait, and with a connection that is made and
// ends, it would not try IPv4 at all (found on a machine at R6). What is
// for a network of IPv6 that the machine of the hub is in itself goes on
// all the same: the hub reaches it without the internet (near6).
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
	// ListenPacket opens the socket of a UDP flow to dst. The default is
	// the one of the system. Behind the adapter of the machine itself the
	// engine gives one that binds the socket to the card (M-Fixing,
	// section 2.3): then dst says which.
	ListenPacket func(network string, addr *net.UDPAddr, dst netip.Addr) (net.PacketConn, error)
	// ListenEcho opens the socket of ICMP that the pings of clients go
	// out on (R6-04): "ip4:icmp", raw. The default is the one of the
	// system, which on Windows wants administrator rights. Where it
	// gives none, a ping does not cross.
	ListenEcho func(network, address string) (net.PacketConn, error)
	// Own gives the addresses of the machine of the hub outside the
	// tunnel. The default asks the interfaces.
	Own func() ([]netip.Addr, error)
	// Broadcasts gives the last address of each network of the machine of
	// the hub: a directed broadcast, to which nothing is sent for a client
	// (S6-16). The default asks the interfaces.
	Broadcasts func() ([]netip.Addr, error)
	// Way6 says what keeps this hub from the IPv6 internet: an error
	// when there is no way. The default asks the system for a route to
	// an address of it, as a socket does that connects and sends nothing.
	Way6 func() error
	// Networks gives the networks that the machine of the hub is in:
	// for each address of its interfaces, the network of that address.
	// Those of IPv6 outside the tunnel are reached without a way to the
	// IPv6 internet (near6). The default asks the interfaces.
	Networks func() ([]netip.Prefix, error)
	// Routes gives the networks of IPv6 that the system of the hub has a
	// route to, other than the route to everything: a network behind a
	// router is reached without a way to the IPv6 internet too (near6).
	// nil gives none, and the hub then reaches the networks it is in.
	Routes func() ([]netip.Prefix, error)
	// TCPIdle is how long a connection of TCP lives without data in
	// either way. The default is half an hour.
	TCPIdle time.Duration
	// Logf logs what goes wrong. nil logs nothing.
	Logf func(format string, args ...any)
}

// The limits of the device.
const (
	// queueSize is how many packets wait in each way. For a tunnel what
	// comes beyond is dropped: TCP asks again, and UDP loses a packet.
	// Behind the adapter of the machine itself nothing is dropped there:
	// the sender waits (give).
	queueSize = 256
	// maxInFlight is how many connections of TCP are being made at once,
	// for all the clients together, and maxMaking how many for one
	// client. Without the second, 128 SYNs that were never acknowledged
	// held every place for the time a handshake may take, and no other
	// client was answered (S6-07).
	maxInFlight = 128
	maxMaking   = 16
	// maxFlows is how many connections of TCP and flows of UDP are open
	// at once, for all the clients together, and maxOfClient how many
	// for one client: no client takes what is for the others (S6-07).
	maxFlows    = 4096
	maxOfClient = 512
	// dialTimeout is how long the hub tries to reach the internet for a
	// connection.
	dialTimeout = 20 * time.Second
	// tcpIdle is how long a connection of TCP lives without data. Only
	// data counts, and not a packet that says nothing: a connection that
	// is kept alive, and carries nothing, ends too. Without it, one of a
	// client that went away never ended, and held its place (S6-07).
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

// ErrClosed says that the device is closed.
var ErrClosed = errors.New("the adapter is closed")

// Device is what the transport gets on a hub: a tun.Device, as the filter
// is on a client. WireGuard writes to it what comes from the clients, and
// reads from it what is to go to them: what the hub itself sends into the
// tunnel, and what the internet answers.
type Device struct {
	lists Lists
	opts  Options
	// local says that the stack stands behind the adapter of the machine
	// itself, and not on a hub (Local): the packets come from the machine,
	// through the read of the lists, and go back through their write.
	local  bool
	ctx    context.Context
	cancel context.CancelFunc

	// toPeers is what waits for WireGuard: the answers of the internet.
	// Behind the adapter of the machine itself (Local) it is what waits
	// for write: the same answers, for the adapter.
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
	// own are the addresses of the machine outside the tunnel, asked for
	// at ownAt and last asked for at ownAskedAt; casts are the directed
	// broadcasts of its networks, asked for with them.
	own, casts []netip.Addr
	ownAt      time.Time
	ownAskedAt time.Time
	// nets are the networks of IPv6 that the machine is in outside the
	// tunnel, and those it has a route to, asked for with its addresses
	// (near6).
	nets []netip.Prefix
	// lost6 are the addresses of the IPv6 internet that a connection to
	// was not made, and until when (see lose6).
	lost6 map[netip.Addr]time.Time
	// way6 is whether the hub had a way to the IPv6 internet when it was
	// last asked, at way6At; until way6LostUntil none is tried.
	way6          bool
	way6At        time.Time
	way6LostUntil time.Time
	held          map[netip.Addr]int // for how many connections the stack owns an address
	// making is how many connections each client is making, and ofClient
	// how many connections and flows each one has open (S6-07).
	making    map[netip.Addr]int
	ofClient  map[netip.Addr]int
	closed    bool
	workers   sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	echo echoRelay // the pings of the clients, under mu
}

// New makes the device over the adapter, with the lists of the filter. It
// starts reading the adapter: Close ends that (rule C3).
func New(lists Lists, o Options) (*Device, error) {
	d, err := newDevice(lists, o, false)
	if err != nil {
		return nil, err
	}
	d.workers.Add(1)
	go d.pump()
	return d, nil
}

// newDevice makes the stack over the adapter, with the lists of the
// filter, for a hub (local false) or for the machine itself (Local). It
// starts nothing: New and NewLocal start what is theirs.
func newDevice(lists Lists, o Options, local bool) (*Device, error) {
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
		lists: lists, opts: o, local: local, ctx: ctx, cancel: cancel,
		toPeers: make(chan []byte, queueSize), fromTUN: make(chan []byte, queueSize),
		pumpDone: make(chan struct{}), lost: make(chan struct{}),
		upstreams: map[io.Closer]struct{}{},
		making:    map[netip.Addr]int{}, ofClient: map[netip.Addr]int{},
	}
	if d.opts.Dial == nil {
		d.opts.Dial = dialOfTheSystem
	}
	if d.opts.ListenPacket == nil {
		d.opts.ListenPacket = func(network string, addr *net.UDPAddr, _ netip.Addr) (net.PacketConn, error) {
			return net.ListenUDP(network, addr)
		}
	}
	if d.opts.Own == nil {
		d.opts.Own = ownAddresses
	}
	if d.opts.Broadcasts == nil {
		d.opts.Broadcasts = broadcastAddresses
	}
	if d.opts.Way6 == nil {
		d.opts.Way6 = way6OfTheSystem
	}
	if d.opts.Networks == nil {
		d.opts.Networks = ownNetworks
	}
	if d.opts.TCPIdle == 0 {
		d.opts.TCPIdle = tcpIdle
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
	// The buffers of a connection are smaller than the stack's own (S6-07):
	// what one holds is bounded, and so is what maxFlows of them hold.
	for _, option := range []tcpip.SettableTransportProtocolOption{
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: rcvBuf, Max: mostBuf},
		&tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: rcvBuf, Max: mostBuf},
	} {
		if err := said(d.st.SetTransportProtocolOption(tcp.ProtocolNumber, option)); err != nil {
			d.st.Destroy()
			cancel()
			return nil, fmt.Errorf("the size of the buffers of TCP: %v", err)
		}
	}
	tcpForwarder := tcp.NewForwarder(d.st, rcvBuf, maxInFlight, d.acceptTCP)
	d.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(d.st, d.acceptUDP)
	d.st.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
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
// itself sends into the tunnel. It ends when the adapter does. Behind the
// adapter of the machine itself (Local) what the lists passed goes to the
// stack at once.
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
			if d.local {
				// The lists said what they say of it in the read, and
				// counted it: they are not asked again (toInternet).
				d.toInternet(bufs[i][:sizes[i]])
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
				if d.local {
					d.lostAdapter()
				}
			}
			return
		}
	}
}

// lostAdapter closes the adapter behind the stack of the machine itself,
// which can be read no more. As the owner sees it, the stack is what a
// transport is, and a transport that stops by itself takes the adapter
// with it (package transport): the owner finds it gone, and not dying.
// Close, which the owner asks for next, ends the rest.
func (d *Device) lostAdapter() {
	if err := d.lists.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		d.opts.Logf("forward: closing the adapter, which can be read no more: %v", err)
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

// fragmentOf says whether the packet is a fragment of a larger packet of
// IP, and whether what it carries is UDP. A packet that is whole, and only
// marked as one (RFC 8200, section 4.5), is not a fragment.
//
// A segment of TCP never needs a fragment: the stack of the hub says how
// large it may be, and the stack of the client keeps to it. Sent in
// pieces of a few bytes, with holes in what was sent, it cost the hub
// many times what TCP charges for it: a packet for every piece, and
// charged by its bytes of data alone (S6-07). So only UDP goes on in
// fragments: a datagram larger than the packet of the tunnel is sent so,
// and by the byte.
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

// toInternet gives a packet of a client to the stack, when the lists let
// it go where it goes. Only TCP and UDP go there: the stack has nothing
// else. A ping of IPv4 goes on by the relay, and the rest is dropped. (The
// stack took an echo request of ICMPv6 for any address, and answered it
// in the name of the internet: found on a machine at R6.) Only UDP goes
// there in fragments of IP: a connection of TCP is not made of them (see
// fragmentOf).
func (d *Device) toInternet(packet []byte) {
	dst, protocol, ok := destinationOf(packet)
	if !ok {
		return
	}
	if !dst.IsGlobalUnicast() || broadcast(dst, nil) || d.inTunnel(dst) {
		// For nobody in particular, or for nowhere (a broadcast, the
		// loopback, a link-local address): nothing is asked of the
		// internet, and the lists do not count it as passed. Go takes a
		// directed broadcast of IPv4 for a unicast address (S6-16). On a machine
		// of the test of M6 the table of the hub showed the discovery
		// packets of a client as passed. For another machine of the
		// tunnel: a hub does not carry its clients to each other (S6-01).
		return
	}
	if fragment, udp := fragmentOf(packet); fragment && !udp {
		return
	}
	if protocol == ipv6.ProtocolNumber && d.noWay6(dst) {
		d.unreachable6(packet)
		return
	}
	// What the hub does not send on is not asked of the lists: asked, it
	// stands in the table of the hub as passed, and it goes nowhere
	// (found on the pair on 2026-12-12: "conns" of the hub showed the
	// pings of IPv6 of a client as allowed). Of ICMP only an echo request
	// of IPv4 goes on, by the relay. ICMPv6 and the rest do not: the
	// stack would answer in a name that is not its own.
	ping := isPing(protocol, packet)
	if ping && !isEchoRequest(packet) || !ping && !isTCPOrUDP(protocol, packet) {
		return
	}
	// Behind the adapter of the machine itself the lists were asked in the
	// read of the filter (pump), and they counted the packet: asked again
	// here it would be counted twice.
	if !d.local && !d.lists.Forwarded(packet, filter.Out) {
		return
	}
	if ping {
		d.echoRequest(packet)
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(slices.Clone(packet)),
	})
	pkt.NetworkProtocolNumber = protocol
	d.link.InjectInbound(protocol, pkt)
	pkt.DecRef()
}

// toPeer gives a packet of the stack to WireGuard, for the client, when
// the lists let it come from where it comes from. Behind the adapter of
// the machine itself (Local) the lists are asked in the write to the
// adapter (write), and the packet only goes to its queue.
func (d *Device) toPeer(packet []byte) {
	if !d.local && !d.lists.Forwarded(packet, filter.In) {
		return
	}
	d.give(packet)
}

// give hands a packet to WireGuard, for the client. Behind the adapter of
// the machine itself it hands it to write, for the adapter.
//
// For a tunnel the queue takes what a burst holds and no more: what does
// not fit is lost, and TCP asks again. Behind the adapter of the machine
// itself the queue is the machine's own link, and a packet lost in it is
// lost between the machine and its program: TCP of the stack asked again,
// one segment at a time and after a timer that doubled each time. Found on
// the test pair on 2026-12-13: with four downloads at once, one to two of
// them stood still for half a minute. So there what does not fit waits
// for room, and the sender of the stack waits with it: the stack is held
// back by what the adapter takes, as a driver is.
func (d *Device) give(packet []byte) {
	packet = slices.Clone(packet) // the stack lets go of it when this returns
	if d.local {
		select {
		case d.toPeers <- packet:
		case <-d.ctx.Done():
		}
		return
	}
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

// enter counts a connection or a flow for its client, and says whether
// there is room: for all the clients together, and for that one (S6-07).
// Behind the adapter of the machine itself there is one source, the
// machine, and the limit for one client would be a limit of the machine:
// a machine with a browser would stand still. So it is not asked there.
// leave gives the place back.
func (d *Device) enter(client netip.Addr) bool {
	if d.flows.Add(1) > maxFlows {
		d.flows.Add(-1)
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.local && d.ofClient[client] >= maxOfClient {
		d.flows.Add(-1)
		return false
	}
	d.ofClient[client]++
	return true
}

func (d *Device) leave(client netip.Addr) {
	d.flows.Add(-1)
	d.mu.Lock()
	less(d.ofClient, client)
	d.mu.Unlock()
}

// beginHandshake counts a connection that is being made for its client,
// and says whether this one may be made: one client makes at most
// maxMaking at once. Behind the adapter of the machine itself it is not
// asked (see enter). endHandshake gives the place back.
func (d *Device) beginHandshake(client netip.Addr) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.local && d.making[client] >= maxMaking {
		return false
	}
	d.making[client]++
	return true
}

func (d *Device) endHandshake(client netip.Addr) {
	d.mu.Lock()
	less(d.making, client)
	d.mu.Unlock()
}

// less takes one off what is counted for addr, and forgets addr when
// nothing is.
func less(counts map[netip.Addr]int, addr netip.Addr) {
	if counts[addr] <= 1 {
		delete(counts, addr)
		return
	}
	counts[addr]--
}

// forbidden says whether a client is not sent there: to nowhere, to a
// broadcast, to the hub's own machine by another way than the tunnel, to
// another machine of the tunnel (S6-01).
func (d *Device) forbidden(dst netip.Addr) bool {
	if !dst.IsValid() || dst.Zone() != "" || dst.IsUnspecified() || dst.IsLoopback() ||
		dst.IsMulticast() || dst.IsLinkLocalUnicast() || !dst.IsGlobalUnicast() ||
		d.inTunnel(dst) {
		return true
	}
	own, casts, known := d.ownNow()
	// Not known, and the last answer too old to go by: nothing is sent
	// on, for the address may be the hub's own (S6-16).
	return !known || broadcast(dst, casts) || slices.Contains(own, dst)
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

// ownNow is the addresses of the machine outside the tunnel and the
// directed broadcasts of its networks, and whether they are known well
// enough to go by them. They are asked for at most once in ownFor, and
// once in ownAgain while the asking fails; the last answer is gone by for
// ownStaleFor past that, and then by nothing (S6-16): a machine may have
// got another address since, and what may be the hub's own is not sent to.
func (d *Device) ownNow() (own, casts []netip.Addr, known bool) {
	d.mu.Lock()
	own, casts, at, askedAt := d.own, d.casts, d.ownAt, d.ownAskedAt
	d.mu.Unlock()
	now := time.Now()
	if now.Sub(at) < ownFor {
		return own, casts, true
	}
	known = now.Sub(at) < ownFor+ownStaleFor
	if now.Sub(askedAt) < ownAgain {
		return own, casts, known
	}
	asked, err := d.opts.Own()
	var askedCasts []netip.Addr
	if err == nil && d.opts.Broadcasts != nil {
		if askedCasts, err = d.opts.Broadcasts(); err != nil {
			asked = nil // one answer of the two is none
		}
	}
	// The networks are asked for with the addresses. Without them the
	// addresses are still good: nothing is near then, and what is for
	// IPv6 waits for a way to the internet, as it did before near6.
	var askedNets, askedRoutes []netip.Prefix
	var netsErr, routesErr error
	if err == nil && d.opts.Networks != nil {
		if askedNets, netsErr = d.opts.Networks(); netsErr != nil {
			askedNets = nil
		}
	}
	if err == nil && d.opts.Routes != nil {
		if askedRoutes, routesErr = d.opts.Routes(); routesErr != nil {
			askedRoutes = nil // the networks that the machine is in are still near
		}
	}
	d.mu.Lock()
	d.ownAskedAt = time.Now()
	if err != nil {
		d.mu.Unlock()
		d.limitedLog("forward: the addresses of this machine are not known: %v", err)
		return own, casts, known
	}
	var clean, cleanCasts []netip.Addr
	for _, a := range asked {
		a = a.WithZone("").Unmap()
		if a.IsValid() && !slices.Contains(d.opts.Local, a) && !slices.Contains(clean, a) {
			clean = append(clean, a)
		}
	}
	for _, a := range askedCasts {
		if a = a.WithZone("").Unmap(); a.IsValid() && !slices.Contains(cleanCasts, a) {
			cleanCasts = append(cleanCasts, a)
		}
	}
	d.own, d.casts, d.ownAt = clean, cleanCasts, time.Now()
	d.nets = networks6(askedNets, d.opts.Tunnel, false)
	for _, n := range networks6(askedRoutes, d.opts.Tunnel, true) {
		if !slices.Contains(d.nets, n) {
			d.nets = append(d.nets, n)
		}
	}
	d.mu.Unlock()
	if netsErr != nil {
		d.limitedLog("forward: the networks of this machine are not known: %v", netsErr)
	}
	if routesErr != nil {
		d.limitedLog("forward: the routes of this machine are not known: %v", routesErr)
	}
	return clean, cleanCasts, true
}

// networks6 keeps, of the networks that the machine is in or has a route
// to, those that a hub reaches without a way to the internet: of IPv6,
// not everything, not of one link alone, and not of the tunnel, where a
// client is not sent on (S6-01). A network that the machine is in has
// more than one address: its own alone is none. A route may be for one
// address (hosts): another machine, behind a router.
func networks6(asked, tunnel []netip.Prefix, hosts bool) []netip.Prefix {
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
		for _, t := range tunnel {
			if n.Overlaps(t) {
				continue next
			}
		}
		nets = append(nets, n)
	}
	return nets
}

// near6 says whether dst is in a network of IPv6 that the machine of the
// hub is in itself, outside the tunnel, or has a route to that is not the
// route to everything: the hub reaches it by its own interface, or by a
// router of its network, and needs no way to the internet for it.
func (d *Device) near6(dst netip.Addr) bool {
	d.ownNow() // asks the machine again when its last answer is old
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range d.nets {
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
// addresses or more ends in 255; that of a network of the hub with more
// bits in its mask is in casts.
func broadcast(dst netip.Addr, casts []netip.Addr) bool {
	dst = dst.Unmap()
	if !dst.Is4() {
		return false
	}
	return dst.As4()[3] == 255 || slices.Contains(casts, dst)
}

// noWay6 says whether a packet of IPv6 to dst cannot go on from this
// hub: it has no way to the internet, and dst is not in a network that
// its machine is in itself. The system is asked at most once in way6For.
// After a connection of IPv6 was not made, the way to that address is
// taken as lost for a while whether or not there is a route: the hub may
// have one and nothing behind it, and one address of the internet may be
// down over IPv6 and up over IPv4 (see lose6).
//
// A network of the hub's own machine needs no way to the internet (found
// on the pair on 2026-12-12): a hub on a line that has IPv6 in its own
// network only, and no default route, answered "no route" for the
// machines of that network too, which the hub itself reached. So does a
// network that the machine has a route to, behind a router. What was
// lost is lost there as well: a machine of the network that is down is
// not tried again for a while, and the client takes IPv4.
func (d *Device) noWay6(dst netip.Addr) bool {
	d.mu.Lock()
	now := time.Now()
	lost := now.Before(d.way6LostUntil) || now.Before(d.lost6[dst])
	at, way := d.way6At, d.way6
	d.mu.Unlock()
	if lost {
		return true
	}
	if time.Since(at) < way6For {
		return !way && !d.near6(dst)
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
	return !way && !d.near6(dst)
}

// lose6 takes the way over the IPv6 internet to addr as lost for a while:
// a connection to it was not made. It is kept by address (S6-16): that
// one address is down over IPv6 does not take the way to every other as
// lost for every client. With fewLost6 of them lost at once the way is
// taken as lost for all, as it was: a hub that reaches none of them is
// not tried, and times out, for each.
func (d *Device) lose6(addr netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for a, until := range d.lost6 {
		if now.After(until) {
			delete(d.lost6, a)
		}
	}
	if d.lost6 == nil {
		d.lost6 = map[netip.Addr]time.Time{}
	}
	if len(d.lost6) >= fewLost6-1 {
		d.way6LostUntil = now.Add(way6Lost)
		clear(d.lost6)
		return
	}
	d.lost6[addr] = now.Add(way6Lost)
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
	dst, okDst := addrPort(id.LocalAddress, id.LocalPort)
	who, okWho := addrPort(id.RemoteAddress, id.RemotePort)
	if !okDst || !okWho {
		r.Complete(true) // says no with a reset
		return
	}
	// This is counted until the handshake ends, however it ends: a place
	// of maxInFlight is held for all that time (S6-07).
	if !d.beginHandshake(who.Addr()) {
		// Not answered, and not refused either: the client sends its SYN
		// again, and gets a place when one is free.
		r.Complete(false)
		return
	}
	defer d.endHandshake(who.Addr())
	if !d.enter(who.Addr()) {
		r.Complete(true) // says no with a reset
		return
	}
	// The connection counts until it ends: in pipe, once it is made, and
	// here until then (S6-06). Counted only while it was being made, an
	// open connection held no place, and maxFlows bounded nothing.
	piped := false
	defer func() {
		if !piped {
			d.leave(who.Addr())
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
		defer d.leave(who.Addr())
		d.pipe(gonet.NewTCPConn(&wq, ep), dst)
	}()
}

// pipe joins the client's connection to one to the internet, and ends
// when both sides do, or when nothing crosses it for TCPIdle.
func (d *Device) pipe(client *gonet.TCPConn, dst netip.AddrPort) {
	defer client.Close()
	ctx, cancel := context.WithTimeout(d.ctx, dialTimeout)
	upstream, err := d.opts.Dial(ctx, network("tcp", dst.Addr()), dst)
	cancel()
	if err != nil {
		d.limitedLog("forward: the internet is not reached for %s: %v", dst, err)
		if dst.Addr().Is6() && !dst.Addr().Is4In6() {
			d.lose6(dst.Addr())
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
	// Only data keeps the connection: a packet that carries none, as one
	// that asks whether the other is still there, does not (S6-07).
	idle := time.AfterFunc(d.opts.TCPIdle, func() {
		client.Close()
		upstream.Close()
	})
	defer idle.Stop()
	touch := func() { idle.Reset(d.opts.TCPIdle) }
	done := make(chan struct{}, 2)
	go func() {
		if _, err := io.Copy(upstream, carrying{client, touch}); err != nil {
			d.closeRead(upstream)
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
	if !okDst || !okSrc || !d.enter(src.Addr()) {
		return true
	}
	if d.forbidden(dst.Addr()) {
		// The place it took is given back (S6-06): kept, 4096 packets
		// to a forbidden address took every place for good.
		d.leave(src.Addr())
		return true
	}
	// A flow has no handshake: its packets come to the socket that is made
	// for it here only while the stack owns the address. So it is held for
	// the life of the flow.
	if d.hold(dst.Addr()) != nil {
		d.leave(src.Addr())
		return true
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		d.release(dst.Addr())
		d.leave(src.Addr())
		return true
	}
	d.workers.Add(1)
	go func() {
		defer d.workers.Done()
		defer d.leave(src.Addr())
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
	// The socket takes the port that the system gives, and never that of
	// the client: a client would say which port of the hub is taken, and
	// could take one that a service of the hub needs, or read what the
	// internet sends to it (S6-16).
	backend, err := d.opts.ListenPacket(network("udp", dst.Addr()), family, dst.Addr())
	if err != nil {
		d.limitedLog("forward: no socket for the UDP flow from %s to %s: %v", src, dst, err)
		return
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
	// sent. Each is small at first (see udpLeast).
	go func() {
		defer func() {
			backend.SetDeadline(time.Now())
			done <- struct{}{}
		}()
		fromClient := datagrams{conn: client, buf: make([]byte, udpLeast)}
		for {
			data, _, err := fromClient.read()
			if err != nil {
				return
			}
			if _, err := backend.WriteTo(data, to); err != nil {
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
		fromInternet := datagrams{conn: backend, buf: make([]byte, udpLeast)}
		for {
			data, addr, err := fromInternet.read()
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
			if _, err := client.WriteTo(data, from); err != nil {
				return
			}
			extend()
		}
	}()
	<-done
	<-done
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
		// Behind the adapter of the machine itself the channel of lost is
		// the one of the transport, and a transport closes it when it is
		// closed (package transport, Done). fail keeps the error of the
		// adapter when there is one.
		if d.local {
			d.fail(ErrClosed)
		}
		d.closeErr = d.lists.Close()
	})
	d.workers.Wait()
	return d.closeErr
}

// A Device is a tun.Device, as the transport gets it.
var _ tun.Device = (*Device)(nil)
