package engine

import (
	"context"
	"errors"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
)

// The adapter ends in the program (playbook, M-Fixing, part 1;
// docs/design/M-Fixing.md, sections 2.1 to 2.5): config.json says
// "transport": "none". Nothing is behind the adapter but the program: the
// stack of package forward, which a hub gives its clients, stands behind
// the adapter of the machine itself.
//
// For the engine it is what a transport is (see the Transport interface):
// the thing it starts at "up", watches, and closes at "down", which closes
// the adapter. So "up", "down", the watcher and the stop of the server
// are the same as for a tunnel, and nothing of them changes for WireGuard
// and SSH. What is not there is asked of nobody: no private key is read,
// no port is opened, and there is no hub.

// noTunnel is what the commands of a tunnel between machines answer when
// config.json says that there is none: "key", "peer", "cx remote", "cx open"
// and "cx close". It is an error of the API, of the kind that says that
// what is asked cannot be while things are as they are.
func noTunnel(cfg state.Config) error {
	if cfg.NoTransport() {
		return api.Conflict("config.json says \"transport\": \"none\": the adapter of this " +
			"machine ends in the program, and there is no tunnel between machines")
	}
	return nil
}

// StackMaker makes what stands behind the adapter when config.json names
// no transport. It gets the ID of the adapter, which tells the sockets of
// the stack which routes to pass over when they look for the way out
// (netcfg.TunnelID), and what the stack is given. It is called for every
// "up", as TransportMaker is: what it makes is used once.
type StackMaker func(tunnel uint64, o forward.Options) (transport.Transport, error)

// newStack is the StackMaker of a server: the stack behind the adapter,
// with its sockets bound to the network card (netcfg.Bound). By the routes
// alone they would go into the adapter, which has the route to everything
// under capture, and come back to the stack that sent them.
func newStack(tunnel uint64, o forward.Options) (transport.Transport, error) {
	bound := netcfg.NewBound(tunnel)
	o.Dial, o.ListenPacket = bound.Dial, bound.ListenPacket
	o.ListenEcho, o.Way6 = bound.ListenEcho, bound.Way6
	t := newNone(o)
	t.bound = bound
	return t, nil
}

// noneTransport is the transport when config.json names none. It is the
// stack behind the adapter (forward.Local), and what closes the sockets
// of the stack are bound with.
type noneTransport struct {
	// o is what the stack is given.
	o forward.Options
	// bound asks the way out for the sockets of the stack. nil where the
	// sockets are given whole (a test).
	bound *netcfg.Bound

	mu sync.Mutex
	// local is the stack, from Start until Close.
	local *forward.Local
	// done is what Done gives while there is no stack: closed by Close.
	done chan struct{}
}

// newNone makes the transport of no tunnel, with the sockets that o gives
// the stack.
func newNone(o forward.Options) *noneTransport {
	return &noneTransport{o: o, done: make(chan struct{})}
}

// Start puts the stack behind dev, which is the filter around the adapter,
// and begins its two ways. The stack is asked of every packet before the
// lists are (filter.Carrier): what it does not send on crosses nothing.
//
// However Start ends, the transport is the one that closes dev from here
// on (see the Transport interface).
func (t *noneTransport) Start(dev tun.Device) error {
	flt, ok := dev.(*filter.Device)
	if !ok {
		return errors.Join(errors.New("the stack behind the adapter needs the filter around it"),
			dev.Close())
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.local != nil {
		return errors.New("the stack behind the adapter is started already")
	}
	l, err := forward.NewLocal(flt, t.o)
	if err != nil {
		return errors.Join(err, dev.Close())
	}
	flt.Carry(l)
	if err := l.Start(); err != nil {
		return errors.Join(err, l.Close())
	}
	t.local = l
	return nil
}

// SetPeers gives the transport its peers. There are none: the stack stands
// behind the adapter of this machine alone.
func (t *noneTransport) SetPeers(_ context.Context, peers []transport.Peer) error {
	if len(peers) > 0 {
		return errors.New("there is no tunnel between machines: the stack behind " +
			"the adapter has no peers")
	}
	return nil
}

// Status says what the transport knows: no port, no peers, and why the
// adapter can be read no more, when it cannot.
func (t *noneTransport) Status() transport.Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := transport.Status{Peers: []transport.PeerStatus{}}
	if t.local != nil {
		st.Err = t.local.Err()
	}
	return st
}

// Done returns a channel that is closed once the adapter can be read no
// more: it is gone, or is going, and the stack closed it, as a transport
// that stops by itself takes the adapter with it. The owner must learn of
// it: Err says why, and Close takes the rest away. Close closes it too.
func (t *noneTransport) Done() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.local == nil {
		return t.done
	}
	return t.local.Done()
}

// Close ends the stack, with every connection and flow, and closes the
// adapter. It returns when every goroutine of it has ended (rule C3).
// Asked again, or of a transport that was not started, it does nothing.
func (t *noneTransport) Close() error {
	t.mu.Lock()
	l, bound := t.local, t.bound
	t.local, t.bound = nil, nil
	select {
	case <-t.done:
	default:
		close(t.done)
	}
	t.mu.Unlock()
	var errs []error
	if l != nil {
		errs = append(errs, l.Close())
	}
	if bound != nil {
		errs = append(errs, bound.Close())
	}
	return errors.Join(errs...)
}

var _ transport.Transport = (*noneTransport)(nil)
