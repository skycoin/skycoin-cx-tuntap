package ssh

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// The machine that listens: a hub.

// errNoPeer is what a key gets that is not the one of the pair.
var errNoPeer = errors.New("not a peer of this machine")

// accept takes the connections that come in, until the transport stops.
// Each gets a goroutine of its own for its handshake, while there is a
// place for it.
func (t *Transport) accept() {
	for {
		c, err := t.ln.Accept()
		if err != nil {
			if t.stopped() || errors.Is(err, net.ErrClosed) {
				return
			}
			t.opts.Logf("ssh: taking a connection: %v", err)
			select {
			case <-t.stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		from := addrOf(c.RemoteAddr())
		if !t.admit(c, from) {
			continue
		}
		t.running.Go(func() { t.serve(c, from) })
	}
}

// addrOf is the address of a connection's other end, without its port.
func addrOf(a net.Addr) netip.Addr {
	at, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return at.Addr().Unmap()
}

// admit gives a connection a place for its handshake, and closes it when
// there is none: too many are in their handshake, in all or from its
// address, or the transport stops.
func (t *Transport) admit(c net.Conn, from netip.Addr) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	inAll := 0
	for _, n := range t.waiting {
		inAll += n
	}
	if t.stopping || inAll >= pendingMost || t.waiting[from] >= pendingOfOne {
		c.Close()
		return false
	}
	t.pending[c] = struct{}{}
	t.waiting[from]++
	return true
}

// settled gives the place of a connection back: its handshake is over.
func (t *Transport) settled(c net.Conn, from netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, c)
	if t.waiting[from]--; t.waiting[from] <= 0 {
		delete(t.waiting, from)
	}
}

// serve is one connection that came in: its handshake, and then its
// packets until it ends.
func (t *Transport) serve(c net.Conn, from netip.Addr) {
	p, l, chans, reqs, more, err := t.greet(c)
	t.settled(c, from)
	if err != nil {
		c.Close()
		t.refused(p, from, err)
		return
	}
	remote := c.RemoteAddr().String()
	t.opts.Logf("ssh: the peer %s is connected, from %s", p.name(), remote)
	err = t.run(p, l, remote, chans, reqs, more)
	if !t.stopped() {
		t.opts.Logf("ssh: the connection of the peer %s from %s ended: %v", p.name(), remote, err)
	}
}

// greet is the handshake of a connection that came in. It has
// handshakeWithin for all of it. The peer is the one whose hint the
// connection has, also when the handshake fails after that; nil for a
// hint of no peer.
func (t *Transport) greet(c net.Conn) (p *peer, l *link, chans <-chan gossh.NewChannel,
	reqs, more <-chan *gossh.Request, err error) {
	if err := c.SetDeadline(time.Now().Add(handshakeWithin)); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	// The version line of the other machine is read here, before SSH
	// begins: its hint says which pair the connection is of, and so
	// which host key it is shown. SSH reads the line again after.
	line, err := readLine(c)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("reading its version line: %w", err)
	}
	p = t.peerOf(line)
	conf, err := serverConfig(p)
	if err != nil {
		return p, nil, nil, nil, nil, err
	}
	conn, chans, reqs, err := gossh.NewServerConn(&replayed{Conn: c, first: line}, conf)
	if err != nil {
		return p, nil, nil, nil, nil, err
	}
	// The machine that dialed opens the channel of the packets, and
	// nothing before it. The time of the handshake ends the wait.
	open, ok := <-chans
	if !ok {
		drain(conn, chans, reqs)
		return p, nil, nil, nil, nil, errors.New("it opened no channel for the packets")
	}
	if open.ChannelType() != packets {
		open.Reject(gossh.UnknownChannelType, "a connection has one channel, for the packets")
		drain(conn, chans, reqs)
		return p, nil, nil, nil, nil, fmt.Errorf("it asked for a channel %q", open.ChannelType())
	}
	ch, more, err := open.Accept()
	if err != nil {
		drain(conn, chans, reqs)
		return p, nil, nil, nil, nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		drain(conn, chans, reqs)
		return p, nil, nil, nil, nil, err
	}
	return p, newLink(conn, ch), chans, reqs, more, nil
}

// readLine reads the first line of a connection, with its end: the SSH
// version line of the machine that dialed. A line is 255 bytes at most
// (RFC 4253, 4.2).
func readLine(c net.Conn) ([]byte, error) {
	line := make([]byte, 0, 96)
	var one [1]byte
	for len(line) < 255 {
		if _, err := c.Read(one[:]); err != nil {
			return nil, err
		}
		line = append(line, one[0])
		if one[0] == '\n' {
			return line, nil
		}
	}
	return nil, errors.New("the line is longer than 255 bytes")
}

// replayed is a connection whose first bytes were read already: a read
// gives them again, and then goes on with the connection.
type replayed struct {
	net.Conn
	first []byte
}

func (r *replayed) Read(b []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(b, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	return r.Conn.Read(b)
}

// peerOf is the peer whose hint the version line has, or nil.
func (t *Transport) peerOf(line []byte) *peer {
	nonce, tag, ok := readHint(line)
	if !ok {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range t.order {
		if p := t.peers[k]; hintIsOf(p.listen.hint, nonce, tag) {
			return p
		}
	}
	return nil
}

// serverConfig is what a connection of the pair of p is held to: the
// host key of the pair is shown, and the user key of the pair is the
// only key that is taken. For no peer (nil), a host key of the moment is
// shown and no key is taken.
func serverConfig(p *peer) (*gossh.ServerConfig, error) {
	conf := &gossh.ServerConfig{
		Config:                  algorithms(),
		ServerVersion:           version,
		MaxAuthTries:            3,
		PublicKeyAuthAlgorithms: []string{gossh.KeyAlgoED25519},
		PublicKeyCallback: func(meta gossh.ConnMetadata, k gossh.PublicKey) (*gossh.Permissions, error) {
			if p == nil || meta.User() != user {
				return nil, errNoPeer
			}
			want := p.listen.user.PublicKey().Marshal()
			if subtle.ConstantTimeCompare(k.Marshal(), want) != 1 {
				return nil, errNoPeer
			}
			return nil, nil
		},
	}
	if p != nil {
		conf.AddHostKey(p.listen.host)
		return conf, nil
	}
	host, err := decoyHost()
	if err != nil {
		return nil, err
	}
	conf.AddHostKey(host)
	return conf, nil
}

// refused says in the log that a handshake failed. A peer is named. What
// is no peer is counted, and said once a minute at most: a port that the
// internet reaches is tried by many machines.
func (t *Transport) refused(p *peer, from netip.Addr, err error) {
	if t.stopped() {
		return
	}
	if p != nil {
		t.opts.Logf("ssh: the handshake with the peer %s from %s failed: %v", p.name(), from, err)
		return
	}
	t.mu.Lock()
	t.strangers++
	n, tell := t.strangers, time.Since(t.said) >= time.Minute
	if tell {
		t.strangers, t.said = 0, time.Now()
	}
	t.mu.Unlock()
	if tell {
		t.opts.Logf("ssh: connections of machines that are no peers of this machine "+
			"were refused: %d since this was last said, the last from %s (%v)", n, from, err)
	}
}
