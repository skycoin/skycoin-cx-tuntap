package ssh

import (
	"context"
	"crypto/subtle"
	"errors"
	"math/rand/v2"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// The machine that dials: a client.

// errWrongHost is what a connection ends with when the machine at the
// endpoint of the peer shows another host key than the one of this
// connection: it does not have the private key of the peer.
var errWrongHost = errors.New("the machine there showed a host key that is not the peer's: " +
	"it does not have the private key of the peer, so it is not the peer")

// dial keeps the peer connected, until the peer is no peer any more or
// the transport stops: it dials, and when the connection ends, or was not
// made, it dials again after a while that grows.
func (t *Transport) dial(p *peer) {
	wait, said := dialFirst, ""
	for {
		if p.current() != nil {
			// The peer has a connection that it dialed itself.
			if !t.pause(p, time.Second) {
				return
			}
			continue
		}
		connected, err := t.dialOnce(p)
		if connected {
			wait, said = dialFirst, ""
		}
		select {
		case <-t.stop:
			return
		case <-p.stop:
			return
		default:
		}
		// The same failure again and again is said once.
		if text := why(err); text != said {
			said = text
			what := "is not reached"
			if connected {
				what = "was connected, and the connection ended"
			}
			t.opts.Logf("ssh: the peer %s at %s %s: %s. It is dialed again", p.name(), p.endpoint, what, text)
		}
		// Not all at one moment, when a hub comes back to many clients.
		if !t.pause(p, wait+rand.N(wait/4+1)) {
			return
		}
		wait = min(2*wait, dialMost)
	}
}

// pause waits for d. It says false when the peer is no peer any more, or
// the transport stops.
func (t *Transport) pause(p *peer, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-t.stop:
		return false
	case <-p.stop:
		return false
	case <-timer.C:
		return true
	}
}

// dialOnce dials the peer once, and moves packets over the connection
// until it ends. connected says whether the handshake was made. The
// handshake has handshakeWithin for all of it.
func (t *Transport) dialOnce(p *peer) (connected bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeWithin)
	watched := make(chan struct{})
	go func() {
		// A dial that waits ends when the peer goes, or the transport.
		defer close(watched)
		select {
		case <-t.stop:
			cancel()
		case <-p.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() {
		cancel()
		<-watched
	}()

	at := p.endpoint.String()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", at)
	if err != nil {
		return false, err
	}
	if !t.track(c) {
		return false, errors.New("the transport stops")
	}
	if err := c.SetDeadline(time.Now().Add(handshakeWithin)); err != nil {
		t.untrack(c)
		c.Close()
		return false, err
	}
	// A fresh key for this connection: its public half goes in the hint,
	// and the host key that the peer must show comes of it.
	made, err := p.dial.newOffer()
	if err != nil {
		t.untrack(c)
		c.Close()
		return false, err
	}
	wrongHost := false
	conf := &gossh.ClientConfig{
		Config: algorithms(),
		User:   user,
		Auth:   []gossh.AuthMethod{gossh.PublicKeys(p.dial.user)},
		// The host key of this connection, and no other. Only the machine
		// with the private key of the peer can show it: a machine that
		// has the private key of this one cannot (pairKeys.hostKey).
		HostKeyCallback: func(_ string, _ net.Addr, shown gossh.PublicKey) error {
			want := made.host.Marshal()
			if subtle.ConstantTimeCompare(shown.Marshal(), want) != 1 {
				wrongHost = true
				return errWrongHost
			}
			return nil
		},
		HostKeyAlgorithms: []string{gossh.KeyAlgoED25519},
		ClientVersion:     version + " " + made.hint,
	}
	conn, chans, reqs, err := gossh.NewClientConn(c, at, conf)
	if err != nil {
		t.untrack(c)
		c.Close()
		if wrongHost {
			err = errWrongHost
		}
		return false, err
	}
	ch, more, err := conn.OpenChannel(packets, nil)
	if err == nil {
		err = c.SetDeadline(time.Time{})
	}
	t.untrack(c)
	if err != nil {
		drain(conn, chans, reqs)
		return false, err
	}
	t.opts.Logf("ssh: the peer %s is connected, at %s", p.name(), at)
	return true, t.run(p, newLink(conn, ch), at, chans, reqs, more)
}
