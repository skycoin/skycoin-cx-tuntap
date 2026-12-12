package ssh

import (
	"bufio"
	"encoding/binary"
	"io"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

const (
	// user is the user name of the machine that dials. Who it is, its
	// key says.
	user = "tuntap"
	// packets is the type of the one channel of a connection, and
	// thereAsk the request by which a machine asks its peer whether it is
	// there. Both are names of this program, as SSH writes them.
	packets  = "packets@tuntap"
	thereAsk = "there@tuntap"
)

// algorithms is what both machines take of SSH: a key exchange with fresh
// keys for each connection, and a cipher that also proves that nothing
// was changed on the way.
//
// The cipher is AES-256-GCM, and no other. It leaves the length of a
// packet in clear, and the gate of a machine that listens needs that to
// count the packets of a handshake (gate). ChaCha20-Poly1305 encrypts the
// length too, so it went with the security review of 2026-12-13 (SSH-01).
// New keys are made after rekeyAfter bytes each way.
//
// No MAC is ever used: AES-GCM has its own. SSH still sends a list of
// them in its offer, and without a name here the library sends all it
// has, with HMAC-SHA1 among them (SSH-09). So one is named, and the port
// offers nothing that it would not take.
func algorithms() gossh.Config {
	return gossh.Config{
		KeyExchanges:   []string{gossh.KeyExchangeMLKEM768X25519, gossh.KeyExchangeCurve25519},
		Ciphers:        []string{gossh.CipherAES256GCM},
		MACs:           []string{gossh.HMACSHA256ETM},
		RekeyThreshold: rekeyAfter,
	}
}

// run makes l the connection of p, and moves packets over it until it
// ends. It returns why it ended. chans and reqs are what the peer opens
// and asks on the connection, and more what it asks on the channel.
//
// Every goroutine it starts has ended when it returns.
func (t *Transport) run(p *peer, l *link, remote string, chans <-chan gossh.NewChannel,
	reqs, more <-chan *gossh.Request) error {
	var parts sync.WaitGroup
	// What the peer asks is answered until the connection has ended: the
	// library waits for it.
	parts.Go(func() { t.answer(p, reqs) })
	parts.Go(func() { gossh.DiscardRequests(more) })
	parts.Go(func() { refuse(chans) })
	if old, ok := p.attach(l, remote); !ok {
		l.close() // the peer is no peer any more
	} else {
		if old != nil {
			old.close() // a peer has one connection, the newest
		}
		parts.Go(func() { t.fromPeer(p, l) })
		parts.Go(func() { t.toPeer(p, l) })
		parts.Go(func() { t.ask(p, l) })
	}
	err := l.conn.Wait()
	l.close()
	parts.Wait()
	p.detach(l)
	return err
}

// drain ends a connection whose handshake did not come to a channel: it
// answers what the peer still asks until the connection has ended.
func drain(conn gossh.Conn, chans <-chan gossh.NewChannel, reqs <-chan *gossh.Request) {
	conn.Close()
	var parts sync.WaitGroup
	parts.Go(func() { gossh.DiscardRequests(reqs) })
	parts.Go(func() { refuse(chans) })
	parts.Wait()
}

// refuse refuses every channel that the peer opens: a connection has the
// one channel of the packets, and gives nothing else.
func refuse(chans <-chan gossh.NewChannel) {
	for c := range chans {
		c.Reject(gossh.Prohibited, "a connection has one channel, for the packets")
	}
}

// answer answers what the peer asks on the connection: whether this
// machine is there. Everything else is refused.
func (t *Transport) answer(p *peer, reqs <-chan *gossh.Request) {
	for req := range reqs {
		there := req.Type == thereAsk
		if there {
			p.hears() // the peer asked inside its connection: it is there
		}
		if req.WantReply {
			req.Reply(there, nil)
		}
	}
}

// fromPeer reads the packets of the peer, and writes to the adapter those
// that the peer may send: a packet whose source is in its networks.
func (t *Transport) fromPeer(p *peer, l *link) {
	defer l.close()
	r := bufio.NewReaderSize(l.ch, 64<<10)
	buf := make([]byte, room+maxPacket)
	for {
		head := buf[room-2 : room]
		if _, err := io.ReadFull(r, head); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(head))
		if _, err := io.ReadFull(r, buf[room:room+n]); err != nil {
			return
		}
		p.rx.Add(uint64(2 + n))
		packet, from, ok := whole(buf[room : room+n])
		if !ok || !p.allows(from) {
			continue
		}
		t.writing.Lock()
		_, err := t.dev.Write([][]byte{buf[:room+len(packet)]}, room)
		t.writing.Unlock()
		if err != nil && t.stopped() {
			return
		}
	}
}

// toPeer writes the packets that wait for the peer into the channel. What
// waits goes out together: a write to the network has many small packets.
func (t *Transport) toPeer(p *peer, l *link) {
	w := bufio.NewWriterSize(l.ch, 32<<10)
	for {
		select {
		case <-l.closed:
			return
		case f := <-l.out:
			for more := true; more; {
				if _, err := w.Write(f); err != nil {
					l.close()
					return
				}
				p.tx.Add(uint64(len(f)))
				select {
				case f = <-l.out:
				default:
					more = false
				}
			}
			if err := w.Flush(); err != nil {
				l.close()
				return
			}
		}
	}
}

// ask asks the peer every so often whether it is there, and closes a
// connection that does not answer in time: a TCP connection can be dead
// for minutes before the system says so. An answer is "the last
// handshake" of the peer.
func (t *Transport) ask(p *peer, l *link) {
	tick := time.NewTicker(p.asks())
	defer tick.Stop()
	for {
		select {
		case <-l.closed:
			return
		case <-tick.C:
		}
		answered := make(chan error, 1)
		go func() {
			_, _, err := l.conn.SendRequest(thereAsk, true, nil)
			answered <- err
		}()
		timer := time.NewTimer(answerWithin)
		select {
		case err := <-answered:
			timer.Stop()
			if err != nil {
				l.close()
				return
			}
			p.hears()
		case <-timer.C:
			t.opts.Logf("ssh: the peer %s did not answer in %v: the connection is closed",
				p.name(), answerWithin)
			l.close()
			<-answered // the request ends with the connection
			return
		case <-l.closed:
			timer.Stop()
			<-answered
			return
		}
	}
}
