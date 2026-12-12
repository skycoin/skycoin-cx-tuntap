package wg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"

	wgdevice "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/transport"
)

// Options says what a transport uses.
type Options struct {
	// PrivateKey is the private key of this machine. The transport keeps
	// a copy, and clears it when it closes.
	PrivateKey key.Private
	// Port is the UDP port the transport listens on. 0 is a free port,
	// chosen by the system.
	Port uint16
	// Logf gets the errors of WireGuard, and what goes wrong in the
	// transport. nil is the standard logger.
	Logf func(format string, args ...any)
}

// Transport is the transport on WireGuard, over one wireguard-go device.
//
// It is safe for use from more than one goroutine.
type Transport struct {
	opts    Options
	secrets []string // the private key, in every form a program may print

	mu      sync.Mutex
	dev     device           // nil when the transport is not started
	wait    chan struct{}    // ends when the device it started is closed
	applied map[key.Key]peer // the peers the device has
	unknown bool             // the peers of the device are not known
	lastErr lastError
}

// New returns the transport of opts.
func New(opts Options) (*Transport, error) {
	if opts.PrivateKey.IsZero() {
		return nil, errors.New("the transport needs the private key of " +
			"this machine")
	}
	t := &Transport{opts: opts, secrets: secretForms(opts.PrivateKey.Bytes())}
	if t.opts.Logf == nil {
		t.opts.Logf = log.Printf
	}
	return t, nil
}

// device is what the transport needs of the WireGuard device
// (golang.zx2c4.com/wireguard/device.Device). A test stands in for it.
type device interface {
	IpcSet(conf string) error
	IpcGetOperation(w io.Writer) error
	Up() error
	Close()
	Wait() chan struct{}
}

var (
	// newDevice makes the WireGuard device of the adapter dev, on the
	// bind of newBind.
	newDevice = func(dev tun.Device, logger *wgdevice.Logger) device {
		return wgdevice.NewDevice(dev, newBind(), logger)
	}
	// lookupHost gives the addresses of a host by its name. An endpoint
	// that names a host is the only place where the transport looks a
	// name up: WireGuard takes an address and a port, and nothing else.
	lookupHost = func(ctx context.Context, host string) ([]netip.Addr,
		error) {
		names, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		addrs := make([]netip.Addr, 0, len(names))
		for _, name := range names {
			addr, err := netip.ParseAddr(name)
			if err != nil {
				return nil, fmt.Errorf("%s is not an address: %w", name,
					err)
			}
			addrs = append(addrs, addr)
		}
		return addrs, nil
	}
)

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

// Start makes the WireGuard device of dev and brings it up (see the
// Transport interface). However it ends, dev is closed before the
// transport is done with it: WireGuard closes the adapter when it closes,
// and Start closes it itself where WireGuard was not made yet.
func (t *Transport) Start(dev tun.Device) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev != nil {
		return refusing(dev, errors.New("the transport is started already"))
	}
	if t.opts.PrivateKey.IsZero() {
		return refusing(dev, errors.New("the transport is closed. A transport "+
			"is used once: make a new one"))
	}
	// WireGuard carries IP packets of at most MaxContentSize bytes. A
	// longer one does not fit its buffers. So the MTU is asked for, and
	// an adapter that does not say it is refused: nothing says then
	// whether its packets fit.
	mtu, err := dev.MTU()
	if err != nil {
		return refusing(dev, fmt.Errorf("asking the adapter for its MTU: %w",
			err))
	}
	if mtu > wgdevice.MaxContentSize {
		return refusing(dev, fmt.Errorf("the MTU %d of the adapter is above "+
			"%d, the largest packet the transport carries on this system. "+
			"Give the adapter a smaller MTU in config.json", mtu,
			wgdevice.MaxContentSize))
	}
	if t.opts.Port != 0 {
		// On Windows a bind does not fail when another program has the
		// port, so the system is asked first (netcfg.UDPPortFree).
		if err := netcfg.UDPPortFree(t.opts.Port); err != nil {
			return refusing(dev, t.listenError(err))
		}
	}
	d := newDevice(dev, t.logger())
	err = d.IpcSet(t.deviceConfig())
	if err == nil {
		err = d.Up()
	}
	if err != nil {
		d.Close()
		return t.listenError(err)
	}
	t.dev, t.wait = d, d.Wait()
	t.applied = map[key.Key]peer{}
	t.unknown = false
	return nil
}

// listenError is the error of a Start that could not listen. A hub gets
// its port from Up on, and the bind fails there when another program has
// the port: that is a PortError, since trying again cannot help. Without
// a port, the same failure is only a start that failed.
func (t *Transport) listenError(err error) error {
	err = t.withoutSecrets(err)
	if t.opts.Port == 0 {
		return fmt.Errorf("starting WireGuard: %w", err)
	}
	return &transport.PortError{Port: t.opts.Port, Err: err}
}

// SetPeers gives the peers to WireGuard (see the Transport interface).
//
// Only what changed is given. So a peer that did not change keeps its
// session and its learned endpoint: a hub that gets one more client does
// not make every other client shake hands again.
//
// When WireGuard takes only part of a change, the peers that were touched
// are put back as they were. When that fails too, the transport no longer
// knows which peers the device has, and the next SetPeers gives it every
// peer again.
func (t *Transport) SetPeers(ctx context.Context,
	peers []transport.Peer) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev == nil {
		return errors.New("the transport is not started")
	}
	next, err := resolvePeers(ctx, peers, lookupHost)
	if err != nil {
		return err
	}
	if t.unknown {
		err := t.dev.IpcSet(peerConfig(allPeers(next), true))
		if err != nil {
			return t.withoutSecrets(fmt.Errorf(
				"giving WireGuard its peers: %w", err))
		}
		t.applied, t.unknown = next, false
		return nil
	}
	changes := plan(t.applied, next)
	if len(changes) == 0 {
		return nil
	}
	err = t.dev.IpcSet(changes.text())
	if err == nil {
		t.applied = next
		return nil
	}
	err = fmt.Errorf("giving WireGuard its peers: %w", err)
	// WireGuard may have taken part of the change. What was touched is
	// put back: from what was asked for, to what was.
	if berr := t.dev.IpcSet(plan(next, t.applied).text()); berr != nil {
		t.unknown = true
		return t.withoutSecrets(errors.Join(err, fmt.Errorf("and the peers "+
			"could not be put back as they were: %w. Take the adapter down "+
			"and up", berr)))
	}
	return t.withoutSecrets(err)
}

// Status says what WireGuard knows of each peer (see the Transport
// interface).
func (t *Transport) Status() transport.Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := transport.Status{Peers: []transport.PeerStatus{},
		Err: t.lastErr.get()}
	if t.dev == nil {
		return st
	}
	// The text of "get" holds the private key too. It is read here, and
	// only what a status needs is kept.
	var buf bytes.Buffer
	if err := t.dev.IpcGetOperation(&buf); err != nil {
		// WireGuard may quote what it wrote, and that has the private key.
		st.Err = errors.Join(st.Err, t.withoutSecrets(
			fmt.Errorf("asking WireGuard for its peers: %w", err)))
		return st
	}
	data := buf.Bytes()
	defer clear(data)
	port, peers, err := readUAPI(data)
	if err != nil {
		st.Err = errors.Join(st.Err, err)
		return st
	}
	st.Port, st.Peers = port, peers
	return st
}

// Done returns the channel that ends when the WireGuard device is closed
// (see the Transport interface).
func (t *Transport) Done() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	// The channel of the last device stays after Close: Done says that
	// the transport stopped, however it stopped.
	if t.wait == nil {
		return never
	}
	return t.wait
}

// Close stops WireGuard (see the Transport interface).
//
// Device.Close waits for the goroutines of WireGuard, but for the one that
// reads the events of the adapter: WireGuard starts it and waits for it
// never. That one ends by itself once the adapter is closed, which
// Device.Close does first. A line it logs after that is made with what the
// logger was given at the start (see logger), and with nothing of the
// transport that changes.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev == nil {
		// A transport that never started has no device to stop, but it
		// has the copy of the private key (see Options) and the forms
		// that keep it out of the log. They go with the transport, also
		// when its Start failed.
		t.opts.PrivateKey.Clear()
		t.secrets = nil
		return nil
	}
	t.dev.Close()
	// WireGuard closes itself when it cannot read the adapter any more,
	// from a goroutine of its own. Close can come in the middle of that.
	// The channel of the device says when it is closed for good.
	<-t.wait
	t.dev, t.applied, t.unknown = nil, nil, false
	t.opts.PrivateKey.Clear()
	t.secrets = nil
	return nil
}

// lastError keeps the last error that WireGuard reported. It has a mutex
// of its own: WireGuard logs inside a call of the transport that failed,
// while the transport holds its own mutex.
type lastError struct {
	mu  sync.Mutex
	err error
}

func (l *lastError) set(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.err = err
}

func (l *lastError) get() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}
