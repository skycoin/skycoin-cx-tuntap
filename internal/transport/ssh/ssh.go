package ssh

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
	"github.com/skycoin/tuntap/internal/transport/wg"
)

const (
	// maxPacket is the longest packet the transport carries: its length
	// goes before it in two bytes.
	maxPacket = 65535
	// room is how many bytes a buffer has before its packet. An adapter
	// may write a header of its own there (the adapter of macOS, and the
	// one of Linux, do).
	room = 16
	// queue is how many packets wait for a peer whose connection does
	// not take them as fast as they come. One more is dropped.
	queue = 256
	// pendingMost and pendingOfOne are how many connections may be in
	// their handshake at once on a machine that listens: in all, and from
	// one network (networkOf). One more is closed at once, so that
	// machines that are no peers cannot hold every place.
	pendingMost  = 32
	pendingOfOne = 4
	// failedMost is how many handshakes with the hint of one peer may
	// fail from one network in a minute. One more is closed after its
	// first line, with no key exchange, until the minute is over: a hint
	// that was seen on the way can be sent again by any machine. A client
	// dials at most seven times in a minute when it is not let in.
	failedMost = 10
	// linesMost is how many lines a minute the log has of failed
	// handshakes with the hints of peers, of all peers and networks
	// together.
	linesMost = 20
	// triesKept is for how many peers and networks the failed handshakes
	// are counted at once.
	triesKept = 1024
)

// How long things take. A test makes them shorter.
var (
	// handshakeWithin is how long a connection has for its handshake,
	// from the first byte to the channel of the packets.
	handshakeWithin = 10 * time.Second
	// askEvery is how often a machine asks its peer whether it is there,
	// when the peer has no keepalive of its own, and answerWithin how
	// long the peer has to answer.
	askEvery     = 25 * time.Second
	answerWithin = 10 * time.Second
	// dialFirst and dialMost are how long the machine that dials waits
	// before it dials again: after the first failure, and at most.
	dialFirst = time.Second
	dialMost  = 30 * time.Second
	// rekeyAfter is how many bytes a connection carries one way before
	// its keys are made new: 1 GiB, as the security review saw it with
	// the cipher of then. Left to itself the library waits 64 GiB with
	// AES-GCM.
	rekeyAfter uint64 = 1 << 30
)

// What a test stands in for.
var (
	// listenTCP listens on a TCP port, on every address of the machine.
	// The port is this program's alone while it listens (ownPort).
	listenTCP = func(port uint16) (net.Listener, error) {
		config := net.ListenConfig{Control: ownPort}
		return config.Listen(context.Background(), "tcp", net.JoinHostPort("", strconv.Itoa(int(port))))
	}
	// findEndpoint gives an endpoint as an address and a port: an
	// endpoint that names a host is looked up, as for WireGuard.
	findEndpoint = wg.FindEndpoint
)

// Options says what a transport uses.
type Options struct {
	// PrivateKey is the private key of this machine. The transport keeps
	// a copy, and clears it when it closes.
	PrivateKey key.Private
	// Port is the TCP port the transport listens on. With 0 it does not
	// listen: it only dials, as a client does.
	Port uint16
	// Logf gets what happens in the transport: a peer that is connected,
	// a connection that ended. nil is the standard logger.
	Logf func(format string, args ...any)
}

// Transport is the transport on SSH (see the package).
//
// It is safe for use from more than one goroutine.
type Transport struct {
	opts Options

	// setting is held by one SetPeers at a time.
	setting sync.Mutex

	mu       sync.Mutex
	dev      tun.Device // nil when the transport is not started
	stopping bool       // the transport stops, or has stopped
	ln       net.Listener
	port     uint16
	peers    map[key.Key]*peer
	order    []key.Key             // the peers, in the order they were given
	pending  map[net.Conn]struct{} // the connections that are in their handshake
	waiting  map[netip.Prefix]int  // and how many of them each network has
	lastErr  error
	closeErr error
	// strangers counts the connections of machines that are no peers
	// since the log last said so.
	strangers int
	said      time.Time
	// tries has the handshakes that failed with the hint of a peer, and
	// lines counts the lines that the log has of them since linesSince.
	tries      map[attempt]*tried
	lines      int
	linesSince time.Time

	routes atomic.Pointer[table]
	// writing is held for one write to the adapter at a time.
	writing sync.Mutex

	stop     chan struct{} // closed when the transport stops
	stopOnce sync.Once
	done     chan struct{} // closed when every goroutine has ended
	running  sync.WaitGroup
}

// New returns the transport of opts.
func New(opts Options) (*Transport, error) {
	if opts.PrivateKey.IsZero() {
		return nil, errors.New("the transport needs the private key of " +
			"this machine")
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	return &Transport{opts: opts}, nil
}

// never is what Done gives before the transport is started: it never ends.
var never = make(chan struct{})

// refusing is what Start gives back where it takes the adapter and can do
// nothing with it (see the Transport interface): the adapter is handed
// over all the same, so it is closed before the error returns.
func refusing(dev tun.Device, err error) error {
	if cerr := dev.Close(); cerr != nil {
		return errors.Join(err,
			fmt.Errorf("and closing the adapter after that: %w", cerr))
	}
	return err
}

// Start begins to move packets between dev and the peers (see the
// Transport interface). With a port, it listens on it from here on.
func (t *Transport) Start(dev tun.Device) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev != nil {
		return refusing(dev, errors.New("the transport is started already"))
	}
	if t.stopping || t.opts.PrivateKey.IsZero() {
		return refusing(dev, errors.New("the transport is closed. A transport "+
			"is used once: make a new one"))
	}
	// The length of a packet goes before it in two bytes. So the MTU is
	// asked for, and an adapter that does not say it is refused: nothing
	// says then whether its packets fit.
	mtu, err := dev.MTU()
	if err != nil {
		return refusing(dev, fmt.Errorf("asking the adapter for its MTU: %w",
			err))
	}
	if mtu > maxPacket {
		return refusing(dev, fmt.Errorf("the MTU %d of the adapter is above "+
			"%d, the largest packet the transport carries. Give the adapter "+
			"a smaller MTU in config.json", mtu, maxPacket))
	}
	if t.opts.Port != 0 {
		ln, err := listenTCP(t.opts.Port)
		if err != nil {
			return refusing(dev, &transport.PortError{Port: t.opts.Port,
				TCP: true, Err: err})
		}
		t.ln, t.port = ln, t.opts.Port
		if at, ok := ln.Addr().(*net.TCPAddr); ok {
			t.port = uint16(at.Port)
		}
	}
	t.dev = dev
	t.peers = map[key.Key]*peer{}
	t.pending = map[net.Conn]struct{}{}
	t.waiting = map[netip.Prefix]int{}
	t.tries = map[attempt]*tried{}
	t.routes.Store(&table{})
	t.stop, t.done = make(chan struct{}), make(chan struct{})
	t.running.Go(t.fromAdapter)
	if t.ln != nil {
		t.opts.Logf("ssh: listening on the TCP port %d", t.port)
		t.running.Go(t.accept)
	}
	done := t.done
	go func() {
		// The goroutine that reads the adapter runs until the transport
		// stops, so the count is above 0 until then, and every other
		// goroutine is counted before it ends (see SetPeers).
		t.running.Wait()
		close(done)
	}()
	return nil
}

// SetPeers makes peers the peers of the transport (see the Transport
// interface).
//
// A peer that did not change keeps its connection: a hub that gets one
// more client does not make every other client connect again. A peer that
// changed is connected anew.
func (t *Transport) SetPeers(ctx context.Context, peers []transport.Peer) error {
	t.setting.Lock()
	defer t.setting.Unlock()

	t.mu.Lock()
	if t.dev == nil || t.stopping {
		t.mu.Unlock()
		return errors.New("the transport is not started")
	}
	private, own := t.opts.PrivateKey.Bytes(), t.opts.PrivateKey.Public()
	old := t.peers
	t.mu.Unlock()
	defer clear(private[:])

	next := make(map[key.Key]*peer, len(peers))
	order := make([]key.Key, 0, len(peers))
	var fresh []*peer
	for _, given := range peers {
		k, err := key.Parse(given.PublicKey)
		if err != nil {
			return fmt.Errorf("the public key of a peer: %w", err)
		}
		if _, twice := next[k]; twice {
			return fmt.Errorf("two peers have the public key %s", k)
		}
		if k == own {
			return fmt.Errorf("the peer %s has the public key of this machine", k)
		}
		conf, err := normal(given, k)
		if err != nil {
			return err
		}
		var endpoint netip.AddrPort
		if conf.Endpoint != "" {
			endpoint, _, err = findEndpoint(ctx, conf.Endpoint)
			if err != nil {
				return fmt.Errorf("the endpoint of the peer %s: %w", k, err)
			}
		}
		order = append(order, k)
		if was := old[k]; was != nil && was.same(conf, endpoint) {
			next[k] = was
			continue
		}
		p, err := newPeer(private, own, k, conf, endpoint)
		if err != nil {
			return fmt.Errorf("the peer %s: %w", k, err)
		}
		next[k] = p
		fresh = append(fresh, p)
	}

	t.mu.Lock()
	if t.stopping {
		t.mu.Unlock()
		return errors.New("the transport has stopped")
	}
	var gone []*peer
	for k, was := range old {
		if next[k] != was {
			gone = append(gone, was)
		}
	}
	t.peers, t.order = next, order
	t.routes.Store(newTable(order, next))
	for _, p := range fresh {
		if p.endpoint.IsValid() {
			t.running.Go(func() { t.dial(p) })
		}
	}
	t.mu.Unlock()
	for _, p := range gone {
		p.remove()
	}
	return nil
}

// Status says what the transport knows of each peer (see the Transport
// interface).
func (t *Transport) Status() transport.Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := transport.Status{Peers: []transport.PeerStatus{}, Err: t.lastErr}
	if t.dev == nil || t.stopping {
		return st
	}
	st.Port = t.port
	for _, k := range t.order {
		st.Peers = append(st.Peers, t.peers[k].status())
	}
	return st
}

// Done returns the channel that ends when the transport has stopped (see
// the Transport interface): by Close, or by itself, when the adapter
// cannot be read any more.
func (t *Transport) Done() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done == nil {
		return never
	}
	return t.done
}

// Close stops the transport, and returns when every goroutine of it has
// ended (see the Transport interface). The adapter is closed with it.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.dev == nil {
		// A transport that never started has no adapter, but it has the
		// copy of the private key (see Options).
		t.stopping = true
		t.opts.PrivateKey.Clear()
		t.mu.Unlock()
		return nil
	}
	done := t.done
	t.mu.Unlock()
	t.end(nil)
	<-done
	t.mu.Lock()
	defer t.mu.Unlock()
	// The keys of the pairs go with their peers: nothing of the transport
	// holds them from here on.
	t.opts.PrivateKey.Clear()
	t.peers, t.order = nil, nil
	t.routes.Store(&table{})
	err := t.closeErr
	t.closeErr = nil
	return err
}

// end stops the transport: by Close, with nil, or by itself, with why.
// It returns before the goroutines have ended: Done says when they have.
func (t *Transport) end(why error) {
	t.stopOnce.Do(func() {
		t.mu.Lock()
		t.stopping = true
		if why != nil {
			t.lastErr = why
		}
		ln, dev := t.ln, t.dev
		pending := make([]net.Conn, 0, len(t.pending))
		for c := range t.pending {
			pending = append(pending, c)
		}
		peers := make([]*peer, 0, len(t.peers))
		for _, p := range t.peers {
			peers = append(peers, p)
		}
		t.mu.Unlock()

		close(t.stop)
		if ln != nil {
			ln.Close()
		}
		for _, c := range pending {
			c.Close()
		}
		for _, p := range peers {
			p.remove()
		}
		// The adapter goes last. A read of it that waits ends with it.
		if err := dev.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.mu.Lock()
			t.closeErr = fmt.Errorf("closing the adapter: %w", err)
			t.mu.Unlock()
		}
	})
}

// stopped says whether the transport stops, or has stopped.
func (t *Transport) stopped() bool {
	select {
	case <-t.stop:
		return true
	default:
		return false
	}
}

// track keeps a connection that is in its handshake, so that the
// transport closes it when it stops. It says false when the transport
// stops already: the connection is closed then.
func (t *Transport) track(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopping {
		c.Close()
		return false
	}
	t.pending[c] = struct{}{}
	return true
}

// untrack lets a connection go whose handshake is over.
func (t *Transport) untrack(c net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, c)
}

// fromAdapter reads the packets of the adapter, and gives each to the
// peer it is for. It runs until the adapter cannot be read any more: by
// Close, or because the adapter is gone, and then the transport stops by
// itself.
func (t *Transport) fromAdapter() {
	batch := max(t.dev.BatchSize(), 1)
	bufs, sizes := make([][]byte, batch), make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, room+maxPacket)
	}
	for {
		n, err := t.dev.Read(bufs, sizes, room)
		for i := 0; i < n; i++ {
			if size := sizes[i]; size > 0 && size <= maxPacket {
				t.send(bufs[i][room : room+size])
			}
		}
		if err == nil || errors.Is(err, tun.ErrTooManySegments) {
			continue
		}
		if t.stopped() {
			err = nil // the adapter was closed with the transport
		} else {
			err = fmt.Errorf("the adapter cannot be read any more: %w", err)
			t.opts.Logf("ssh: %v", err)
		}
		t.end(err)
		return
	}
}

// send gives a packet of the adapter to the peer whose networks have its
// destination. A packet for no peer, for a peer that is not connected, or
// for one whose queue is full, is dropped.
func (t *Transport) send(packet []byte) {
	_, to, ok := ends(packet)
	if !ok {
		return
	}
	p := t.routes.Load().to(to)
	if p == nil {
		return
	}
	l := p.current()
	if l == nil {
		return
	}
	select {
	case l.out <- framed(packet):
	default:
	}
}

// normal brings a peer into one form: its key in lower case, its networks
// masked, sorted and without doubles. So two peers that are the same
// compare as equal.
func normal(p transport.Peer, k key.Key) (transport.Peer, error) {
	p.PublicKey = k.String()
	if p.Keepalive < 0 || p.Keepalive > time.Hour {
		return p, fmt.Errorf("the keepalive of the peer %s is %v; it is 0 or "+
			"at most an hour", k, p.Keepalive)
	}
	nets := make([]netip.Prefix, 0, len(p.AllowedIPs))
	for _, prefix := range p.AllowedIPs {
		if !prefix.IsValid() {
			return p, fmt.Errorf("the allowed IPs of the peer %s: %v is not a "+
				"network", k, prefix)
		}
		if prefix = prefix.Masked(); !slices.Contains(nets, prefix) {
			nets = append(nets, prefix)
		}
	}
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	p.AllowedIPs = nets
	return p, nil
}
