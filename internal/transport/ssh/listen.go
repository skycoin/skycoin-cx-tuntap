package ssh

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/skycoin/tuntap/internal/key"
)

// The machine that listens: a hub.

// errNoPeer is what a key gets that is not the one of the pair.
var errNoPeer = errors.New("not a peer of this machine")

// What ends a connection before any key exchange.
var (
	// errStranger: the first line has the hint of no peer.
	errStranger = errors.New("its first line has the hint of no peer")
	// errOften: too many handshakes with the hint of this peer failed from
	// this network (failedMost).
	errOften = errors.New("too many handshakes with the hint of this peer failed from there")
)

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
		from := networkOf(c.RemoteAddr())
		if !t.admit(c, from) {
			continue
		}
		t.running.Go(func() { t.serve(c, from) })
	}
}

// networkOf is the network of a connection's other end, by which the
// machines that are no peers are counted: the address itself for IPv4,
// and its /64 for IPv6. One machine, or one line, has a whole /64 of
// addresses, so an address of IPv6 alone says nothing of how many there
// are (SSH-06).
func networkOf(a net.Addr) netip.Prefix {
	at, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Prefix{}
	}
	addr := at.Addr().Unmap().WithZone("")
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	network, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return network
}

// admit gives a connection a place for its handshake, and closes it when
// there is none: too many are in their handshake, in all or from its
// network, or the transport stops.
func (t *Transport) admit(c net.Conn, from netip.Prefix) bool {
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
func (t *Transport) settled(c net.Conn, from netip.Prefix) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, c)
	if t.waiting[from]--; t.waiting[from] <= 0 {
		delete(t.waiting, from)
	}
}

// serve is one connection that came in: its handshake, and then its
// packets until it ends.
func (t *Transport) serve(c net.Conn, from netip.Prefix) {
	p, l, chans, reqs, more, err := t.greet(c, from)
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
		t.opts.Logf("ssh: the connection of the peer %s from %s ended: %s", p.name(), remote, why(err))
	}
}

// greet is the handshake of a connection that came in. It has
// handshakeWithin for all of it. The peer is the one whose hint the
// connection has, also when the handshake fails after that; nil for a
// hint of no peer.
//
// A line with the hint of no peer ends the connection there: no key
// exchange is made with a machine that is no peer, and nothing of the SSH
// library is reached by it (SSH-01).
func (t *Transport) greet(c net.Conn, from netip.Prefix) (p *peer, l *link, chans <-chan gossh.NewChannel,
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
	fresh, tag, ok := readHint(line)
	if ok {
		p = t.peerOf(fresh, tag)
	}
	if p == nil {
		return nil, nil, nil, nil, nil, errStranger
	}
	// A hint can be sent again by a machine that only saw it on the way.
	// It gets a key exchange, and no further: it has no user key. So the
	// handshakes that fail with the hint of one peer from one network are
	// held to a number (SSH-03).
	rec := t.tryOne(p, from)
	if rec == nil {
		return p, nil, nil, nil, nil, errOften
	}
	defer func() { t.triedOne(rec, err == nil) }()
	host, err := t.hostOf(p, fresh)
	if err != nil {
		return p, nil, nil, nil, nil, err
	}
	g := newGate(c, line)
	conn, chans, reqs, err := gossh.NewServerConn(g, serverConfig(p, host))
	if err != nil {
		return p, nil, nil, nil, nil, err
	}
	g.letThrough()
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
		return p, nil, nil, nil, nil, errors.New("it asked for another channel than the one of the packets")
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
	line := make([]byte, 0, 160)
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

// peerOf is the peer under whose key the hint was made, or nil.
func (t *Transport) peerOf(fresh key.Key, tag []byte) *peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range t.order {
		if p := t.peers[k]; hintIsOf(p.listen.hint, fresh, tag) {
			return p
		}
	}
	return nil
}

// hostOf is the host key of one connection of the pair of p: fresh is the
// public key that the hint of the connection carries (pairKeys.hostKey).
func (t *Transport) hostOf(p *peer, fresh key.Key) (gossh.Signer, error) {
	t.mu.Lock()
	if t.stopping {
		t.mu.Unlock()
		return nil, errors.New("the transport stops")
	}
	private := t.opts.PrivateKey.Bytes()
	t.mu.Unlock()
	defer clear(private[:])
	host, err := p.listen.hostFor(private, fresh)
	if err != nil {
		return nil, fmt.Errorf("the hint has a key that makes no host key: %w", err)
	}
	return host, nil
}

// serverConfig is what a connection of the pair of p is held to: the
// host key of this connection is shown, and the user key of the pair is
// the only key that is taken.
func serverConfig(p *peer, host gossh.Signer) *gossh.ServerConfig {
	conf := &gossh.ServerConfig{
		Config:                  algorithms(),
		ServerVersion:           version,
		MaxAuthTries:            3,
		PublicKeyAuthAlgorithms: []string{gossh.KeyAlgoED25519},
		PublicKeyCallback: func(meta gossh.ConnMetadata, k gossh.PublicKey) (*gossh.Permissions, error) {
			if meta.User() != user {
				return nil, errNoPeer
			}
			want := p.listen.user.PublicKey().Marshal()
			if subtle.ConstantTimeCompare(k.Marshal(), want) != 1 {
				return nil, errNoPeer
			}
			return nil, nil
		},
	}
	conf.AddHostKey(host)
	return conf
}

// tried is what is known of the handshakes with the hint of one peer
// from one network.
type tried struct {
	of attempt
	// failed counts those that failed since the minute began (since), and
	// open those that have begun and not ended. A handshake that is open
	// counts as one that failed until it has ended well: so the number is
	// held also when many begin at one moment.
	failed int
	open   int
	since  time.Time
	// unsaid counts what the log has not said yet, and said is when it
	// last said something.
	unsaid int
	said   time.Time
}

// attempt is one peer from one network. The zero one is of all the
// peers and networks that have no record of their own (record).
type attempt struct {
	peer key.Key
	from netip.Prefix
}

// record is what is known of the handshakes with the hint of one peer
// from one network; it is made when there is nothing yet. t.mu is held.
//
// The records are triesKept at most. When there are that many and none
// is of an earlier minute, the peers and networks that have none share
// one: who comes from more networks than that gets no more of the hub
// for it, in handshakes or in lines of the log.
func (t *Transport) record(k attempt, now time.Time) *tried {
	if rec := t.tries[k]; rec != nil {
		return rec
	}
	if len(t.tries) >= triesKept {
		for old, r := range t.tries {
			if r.open == 0 && now.Sub(r.since) >= time.Minute && now.Sub(r.said) >= time.Minute {
				delete(t.tries, old)
			}
		}
	}
	if len(t.tries) >= triesKept {
		k = attempt{}
		if rec := t.tries[k]; rec != nil {
			return rec
		}
	}
	rec := &tried{of: k, since: now}
	t.tries[k] = rec
	return rec
}

// tryOne says whether a connection with the hint of p from this network
// gets a key exchange: not when failedMost of them failed in this minute,
// or are still open. It gives the record that triedOne is told the outcome
// with, or nil when the connection gets none.
func (t *Transport) tryOne(p *peer, from netip.Prefix) *tried {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.record(attempt{p.key, from}, now)
	if now.Sub(rec.since) >= time.Minute {
		rec.failed, rec.since = 0, now
	}
	if rec.failed+rec.open >= failedMost {
		return nil
	}
	rec.open++
	return rec
}

// triedOne is the end of a handshake that tryOne let through: well, or
// not.
func (t *Transport) triedOne(rec *tried, well bool) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	rec.open--
	if !well {
		if now.Sub(rec.since) >= time.Minute {
			rec.failed, rec.since = 0, now
		}
		rec.failed++
		return
	}
	// A peer that connects and never failed needs no record.
	if rec.open == 0 && rec.failed == 0 && rec.unsaid == 0 && t.tries[rec.of] == rec {
		delete(t.tries, rec.of)
	}
}

// refused says in the log that a handshake failed. No machine outside
// makes the log long by trying: what is no peer is said once a minute at
// most, in all; the failed handshakes with the hint of one peer from one
// network once a minute at most; and of those, linesMost lines a minute
// in all. What the other machine sent is never in the line as it came
// (why).
func (t *Transport) refused(p *peer, from netip.Prefix, err error) {
	if t.stopped() {
		return
	}
	now := time.Now()
	if p == nil {
		t.mu.Lock()
		t.strangers++
		n, tell := t.strangers, now.Sub(t.said) >= time.Minute
		if tell {
			t.strangers, t.said = 0, now
		}
		t.mu.Unlock()
		if tell {
			t.opts.Logf("ssh: connections of machines that are no peers of this machine "+
				"were closed: %d since this was last said, the last from %s (%s)", n, from, why(err))
		}
		return
	}
	t.mu.Lock()
	rec := t.record(attempt{p.key, from}, now)
	rec.unsaid++
	n, tell, last := rec.unsaid, now.Sub(rec.said) >= time.Minute, false
	if tell {
		// And linesMost lines a minute of all peers and networks
		// together: a machine with a hint that it saw, and with many
		// networks to come from, has a record for each of them.
		if now.Sub(t.linesSince) >= time.Minute {
			t.lines, t.linesSince = 0, now
		}
		if tell = t.lines < linesMost; tell {
			t.lines++
			last = t.lines == linesMost
			rec.unsaid, rec.said = 0, now
		}
	}
	t.mu.Unlock()
	if !tell {
		return
	}
	more := ""
	if last {
		more = ". The log says no more of failed handshakes in this minute"
	}
	if n == 1 {
		t.opts.Logf("ssh: the handshake with the peer %s from %s failed: %s%s", p.name(), from, why(err), more)
		return
	}
	t.opts.Logf("ssh: handshakes with the hint of the peer %s from %s failed: %d since this "+
		"was last said, the last because %s. After %d in a minute, one more is closed at once%s",
		p.name(), from, n, why(err), failedMost, more)
}

// whyMost is how long what the log says of an error is, in bytes, when
// the error is of no kind that has a text of its own.
const whyMost = 200

// why is what the log says of why a handshake failed, or a connection
// ended: a short text of this program for each kind of error, and at most
// whyMost bytes of the error otherwise, with nothing in it that is not
// plain to read.
//
// The errors of the SSH library quote what the other machine sent: every
// name of its offer of algorithms, the text of its message of disconnect.
// A machine outside chose a line of 286,000 bytes in the log of a hub so
// (SSH-05).
func why(err error) string {
	if err == nil {
		return "it was closed"
	}
	var (
		timeout net.Error
		auth    *gossh.ServerAuthError
		offer   *gossh.AlgorithmNegotiationError
	)
	switch {
	case errors.Is(err, errStranger), errors.Is(err, errOften), errors.Is(err, errTooMany),
		errors.Is(err, errTooLong), errors.Is(err, errTooShort), errors.Is(err, errWrongHost):
		return err.Error()
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "it did not come to the end of the handshake in time"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE):
		return "the connection ended"
	case errors.As(err, &auth):
		return "it showed no key of the pair"
	case errors.As(err, &offer):
		return "it offered no algorithm that this machine takes"
	}
	text := err.Error()
	// "ssh: disconnect, reason 11: ..." is the message by which the other
	// machine ended the connection: its number is said, and not its text.
	if _, rest, found := strings.Cut(text, "ssh: disconnect, reason "); found {
		number, _, _ := strings.Cut(rest, ":")
		if n, err := strconv.ParseUint(number, 10, 32); err == nil {
			return fmt.Sprintf("it ended the connection, with the reason %d of SSH", n)
		}
	}
	return plain(text, whyMost)
}

// plain is text as a line of the log takes it: at most most bytes, and
// every character that is not plain to read as its number.
func plain(text string, most int) string {
	cut := len(text) > most
	if cut {
		text = text[:most]
	}
	quoted := strconv.QuoteToGraphic(strings.ToValidUTF8(text, "?"))
	quoted = quoted[1 : len(quoted)-1]
	if len(quoted) > most {
		// What was written as numbers made it longer.
		quoted, cut = strings.ToValidUTF8(quoted[:most], ""), true
	}
	if cut {
		quoted += " (and more)"
	}
	return quoted
}
