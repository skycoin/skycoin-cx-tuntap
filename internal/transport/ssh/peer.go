package ssh

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// peer is one peer of the transport: another machine, with the keys of
// the pair and the connection to it, when there is one.
type peer struct {
	key  key.Key
	conf transport.Peer // in one form (normal)
	// endpoint is where the peer is dialed. It is not valid for a peer
	// that is waited for.
	endpoint netip.AddrPort
	// listen are the keys of the pair when this machine listens and the
	// peer dials, and dial those of the other direction.
	listen, dial pairKeys

	// stop is closed when the peer is no peer of the transport any more.
	stop chan struct{}

	mu     sync.Mutex
	gone   bool
	link   *link     // nil when the peer is not connected
	heard  time.Time // when the peer was last heard: "the last handshake"
	remote string    // where the peer was last connected from, or at

	tx, rx atomic.Uint64
}

// newPeer makes a peer, with the keys of its pair for both directions.
func newPeer(private, own, k key.Key, conf transport.Peer, endpoint netip.AddrPort) (*peer, error) {
	p := &peer{key: k, conf: conf, endpoint: endpoint, stop: make(chan struct{})}
	var err error
	if p.listen, err = derive(private, k, own, k); err != nil {
		return nil, err
	}
	if p.dial, err = derive(private, k, k, own); err != nil {
		return nil, err
	}
	return p, nil
}

// name is the peer as the log names it: the start of its public key.
func (p *peer) name() string { return p.key.String()[:8] }

// same says whether the peer is as conf and endpoint say: then it stays,
// with its connection.
func (p *peer) same(conf transport.Peer, endpoint netip.AddrPort) bool {
	return p.endpoint == endpoint && p.conf.Endpoint == conf.Endpoint &&
		p.conf.Address == conf.Address && p.conf.Keepalive == conf.Keepalive &&
		slices.Equal(p.conf.AllowedIPs, conf.AllowedIPs)
}

// allows says whether the peer may say that a packet comes from addr: it
// is in its allowed networks.
func (p *peer) allows(addr netip.Addr) bool {
	for _, prefix := range p.conf.AllowedIPs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// attach makes l the connection of the peer. It gives the one of before,
// for the caller to close: a peer has one connection, the newest. ok is
// false when the peer is no peer any more.
func (p *peer) attach(l *link, remote string) (old *link, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gone {
		return nil, false
	}
	old, p.link = p.link, l
	p.remote, p.heard = remote, time.Now()
	return old, true
}

// detach ends l as the connection of the peer, when it still is.
func (p *peer) detach(l *link) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.link == l {
		p.link = nil
	}
}

// current is the connection of the peer, or nil.
func (p *peer) current() *link {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.link
}

// hears notes that the peer was heard now, inside its connection.
func (p *peer) hears() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.heard = time.Now()
}

// remove ends the peer: its connection is closed, and nothing dials it
// any more.
func (p *peer) remove() {
	p.mu.Lock()
	if p.gone {
		p.mu.Unlock()
		return
	}
	p.gone = true
	l := p.link
	p.link = nil
	p.mu.Unlock()
	close(p.stop)
	if l != nil {
		l.close()
	}
}

// status is what the transport knows of the peer.
func (p *peer) status() transport.PeerStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A peer without a connection is not there now, whenever it was last
	// heard: the transport knows it at once, and says so (SSH-10).
	st := transport.PeerStatus{PublicKey: p.key.String(), Endpoint: p.remote,
		LastHandshake: p.heard, Ended: p.link == nil,
		TxBytes: p.tx.Load(), RxBytes: p.rx.Load()}
	if st.Endpoint == "" && p.endpoint.IsValid() {
		st.Endpoint = p.endpoint.String()
	}
	return st
}

// asks is how often the peer is asked whether it is there.
func (p *peer) asks() time.Duration {
	if p.conf.Keepalive > 0 {
		return p.conf.Keepalive
	}
	return askEvery
}

// link is one SSH connection to a peer, with the channel of the packets.
type link struct {
	conn gossh.Conn
	ch   gossh.Channel
	// out are the packets that wait to go to the peer, each with its
	// length before it.
	out chan []byte

	once   sync.Once
	closed chan struct{}
}

func newLink(conn gossh.Conn, ch gossh.Channel) *link {
	return &link{conn: conn, ch: ch, out: make(chan []byte, queue),
		closed: make(chan struct{})}
}

// close ends the connection. Everything that waits on it ends with it.
func (l *link) close() {
	l.once.Do(func() {
		close(l.closed)
		l.conn.Close()
	})
}

// table says which peer a packet goes to: the networks of the peers, the
// longest first.
type table []route

type route struct {
	prefix netip.Prefix
	peer   *peer
}

// newTable makes the table of the peers. Of two peers with the same
// network, the one that was given first has it.
func newTable(order []key.Key, peers map[key.Key]*peer) *table {
	var tb table
	for _, k := range order {
		for _, prefix := range peers[k].conf.AllowedIPs {
			tb = append(tb, route{prefix, peers[k]})
		}
	}
	slices.SortStableFunc(tb, func(a, b route) int { return b.prefix.Bits() - a.prefix.Bits() })
	return &tb
}

// to is the peer that a packet for addr goes to, or nil.
func (tb *table) to(addr netip.Addr) *peer {
	for _, r := range *tb {
		if r.prefix.Contains(addr) {
			return r.peer
		}
	}
	return nil
}

// ends reads where a packet comes from and where it goes. ok is false for
// what is no packet of IPv4 or IPv6.
func ends(packet []byte) (from, to netip.Addr, ok bool) {
	if len(packet) == 0 {
		return from, to, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return from, to, false
		}
		return netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])), true
	case 6:
		if len(packet) < 40 {
			return from, to, false
		}
		return netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40])), true
	}
	return from, to, false
}

// whole gives a packet of a peer as long as its own header says it is,
// and where it says it comes from. ok is false for what is no packet, and
// for a packet that says it is longer than what came: such a one is not
// given to the system.
func whole(packet []byte) (cut []byte, from netip.Addr, ok bool) {
	from, _, ok = ends(packet)
	if !ok {
		return nil, from, false
	}
	var length int
	if packet[0]>>4 == 4 {
		length = int(binary.BigEndian.Uint16(packet[2:4]))
		if length < 20 {
			return nil, from, false
		}
	} else {
		length = 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	}
	if length > len(packet) {
		return nil, from, false
	}
	return packet[:length], from, true
}

// framed is a packet as it goes into the channel: its length in two
// bytes, and the packet.
func framed(packet []byte) []byte {
	f := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(f, uint16(len(packet)))
	copy(f[2:], packet)
	return f
}
