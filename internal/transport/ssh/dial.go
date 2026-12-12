package ssh

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// The machine that dials: a client.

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
		if text := errText(err); text != said {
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

func errText(err error) string {
	if err == nil {
		return "it was closed"
	}
	return err.Error()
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
	hint, err := newHint(p.dial.hint)
	if err != nil {
		t.untrack(c)
		c.Close()
		return false, err
	}
	conf := &gossh.ClientConfig{
		Config: algorithms(),
		User:   user,
		Auth:   []gossh.AuthMethod{gossh.PublicKeys(p.dial.user)},
		// The host key of the pair, and no other: a machine without the
		// secret of the pair cannot show it.
		HostKeyCallback:   gossh.FixedHostKey(p.dial.host.PublicKey()),
		HostKeyAlgorithms: []string{gossh.KeyAlgoED25519},
		ClientVersion:     version + " " + hint,
	}
	conn, chans, reqs, err := gossh.NewClientConn(c, at, conf)
	if err != nil {
		t.untrack(c)
		c.Close()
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
