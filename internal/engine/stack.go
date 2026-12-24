package engine

import (
	"errors"
	"sync"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// What stands behind the adapter: the network stack of the program itself
// (playbook, M-Fixing, parts 1 and 6; docs/design/M-Fixing.md, sections
// 2.1, 2.2 and 7). Nothing goes to another machine: there is no tunnel
// between machines, no peer and no key, and the program opens no port.
//
// For the engine the stack is what the transport of a tunnel was (see the
// Stack interface): the thing it starts at "up", watches, and closes at
// "down", which closes the adapter. So "up", "down", the watcher and the
// stop of the server are as they were.

// Stack is what stands behind the adapter. The engine starts it at "up"
// (Start), learns when it stops by itself (Done), and closes it at "down"
// (Close). It is the one that closes the adapter: however Start ended, and
// when the adapter can be read no more.
type Stack interface {
	// Start puts the stack behind dev, which is the filter around the
	// adapter. However Start ends, the adapter is closed from here on
	// when it cannot be used.
	Start(dev tun.Device) error
	// Done returns a channel that is closed once the adapter can be read
	// no more: it is gone, or is going. The owner must learn of it: Err
	// says why, and Close takes the rest away. Close closes it too.
	Done() <-chan struct{}
	// Err says why the adapter can be read no more, once Done is closed.
	Err() error
	// Close ends the stack, with every connection and flow, and closes
	// the adapter. It returns when every goroutine of it has ended (rule
	// C3). Asked again, it does nothing.
	Close() error
}

// StackMaker makes what stands behind the adapter. It gets the ID of the
// adapter, which tells the sockets of the stack which routes to pass over
// when they look for the way out (netcfg.TunnelID), and what the stack is
// given. It is called for every "up": what it makes is used once.
type StackMaker func(tunnel uint64, o forward.Options) (Stack, error)

// newStack is the StackMaker of a server: the stack behind the adapter,
// with its sockets bound to the network card (netcfg.Bound). By the routes
// alone they would go into the adapter, which has the route to everything
// under capture, and come back to the stack that sent them.
func newStack(tunnel uint64, o forward.Options) (Stack, error) {
	bound := netcfg.NewBound(tunnel)
	o.Dial, o.ListenPacket = bound.Dial, bound.ListenPacket
	o.ListenEcho, o.Way6 = bound.ListenEcho, bound.Way6
	return &adapterStack{o: o, bound: bound, done: make(chan struct{})}, nil
}

// adapterStack is what stands behind the adapter: the stack of the program
// (forward.Local), and what the sockets of the stack are bound with.
type adapterStack struct {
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

// newAdapterStack makes what stands behind the adapter, with the sockets
// that o gives the stack.
func newAdapterStack(o forward.Options) *adapterStack {
	return &adapterStack{o: o, done: make(chan struct{})}
}

// Start puts the stack behind dev, which is the filter around the adapter,
// and begins its two ways. The stack is asked of every packet before the
// lists are (filter.Carrier): what it does not send on crosses nothing.
//
// However Start ends, the adapter is closed from here on (see the Stack
// interface).
func (t *adapterStack) Start(dev tun.Device) error {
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
	l, err := forward.New(flt, t.o)
	if err != nil {
		return errors.Join(err, dev.Close())
	}
	flt.Carry(l)
	if t.o.Decide != nil {
		// The connections are decided one by one (part 3): the filter asks
		// the deny list alone of every packet, and keeps what was decided
		// in its table.
		flt.DecideConnections()
	}
	if err := l.Start(); err != nil {
		return errors.Join(err, l.Close())
	}
	t.local = l
	return nil
}

// ForgetUDPPort ends every UDP flow that came to a port by this opening of
// it (R-Fixing-17): the engine asks for it when the program closed the port
// or its process ended, so that the flow does not go on to its replies
// after the port changed owner.
func (t *adapterStack) ForgetUDPPort(opening uint64) {
	t.mu.Lock()
	local := t.local
	t.mu.Unlock()
	if local != nil {
		local.ForgetUDPPort(opening)
	}
}

// Err says why the adapter can be read no more, when it cannot.
func (t *adapterStack) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.local == nil {
		return nil
	}
	return t.local.Err()
}

// Done returns a channel that is closed once the adapter can be read no
// more: it is gone, or is going, and the stack closed it, as a transport
// that stopped by itself took the adapter with it. The owner must learn of
// it: Err says why, and Close takes the rest away. Close closes it too.
func (t *adapterStack) Done() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.local == nil {
		return t.done
	}
	return t.local.Done()
}

// Close ends the stack, with every connection and flow, and closes the
// adapter. It returns when every goroutine of it has ended (rule C3).
// Asked again, or of a stack that was not started, it does nothing.
func (t *adapterStack) Close() error {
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

// An adapterStack is what stands behind the adapter.
var _ Stack = (*adapterStack)(nil)

// NewStack makes what stands behind the adapter with the sockets that o
// gives the stack, and none that is bound to a network card. It is for a
// StackMaker of a system that keeps the sockets of tuntap out of the
// adapter by itself, as Android does (package mobile).
func NewStack(o forward.Options) Stack { return newAdapterStack(o) }
