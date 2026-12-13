package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/remote"
	"github.com/skycoin/tuntap/internal/state"
)

// The remote start of the CX instances (docs/design/CX-and-the-tunnel.md,
// section 6).
//
// An instance can be open to peers ("remote" in config.json): a peer with
// one of the addresses may start, stop and restart it, and read its
// state and its log, from its own machine. This file has the two sides
// of that. The machine that is asked listens on its address in the
// tunnel, while the tunnel is up and an instance is open to a peer, and
// checks who asks (package remote, and remoteDo here). The machine that
// asks connects through the tunnel, for its administrator (CXRemote).
// Nothing of it is in the packet path (rule C2): the connections are
// connections of the system, as those of every program.

// remoteEvery is how often the engine looks whether it should listen.
// The listener is there up to that long after the tunnel came up.
const remoteEvery = time.Second

// remoteDial is how long a connection to another machine may take to be
// made.
const remoteDial = 5 * time.Second

// RemoteOptions says how the engine listens for other machines and
// reaches them. The tests give connections in memory.
type RemoteOptions struct {
	// Listen listens on TCP at an address of this machine in the tunnel.
	// nil is net.Listen.
	Listen func(at netip.AddrPort) (net.Listener, error)
	// Dial connects to another machine of the tunnel, from an address of
	// this machine in the tunnel. nil is a net.Dialer.
	Dial func(ctx context.Context, from netip.Addr, to netip.AddrPort) (net.Conn, error)
}

// remoteListener is a listener of the remote start, with the goroutine
// that serves it.
type remoteListener struct {
	ln net.Listener
	// served gets what Serve returned, when it returned.
	served chan error
}

// watchRemote keeps the listeners of the remote start as they should be:
// one at each address of this machine in the tunnel while the tunnel is
// up and an instance is open to a peer, and none otherwise. It is one
// goroutine, and the goroutines that serve the listeners are its own: it
// ends when the server stops, after them, and Run waits for it (rule C3).
func (e *Engine) watchRemote(ctx context.Context) {
	defer e.watchers.Done()
	srv := remote.NewServer(remoteHost{e}, e.log.Printf)
	open := make(map[netip.AddrPort]*remoteListener)
	// said is the last error of a listener that the log has: an address
	// that is not there yet is tried again each time, and said once.
	var said string
	ticker := time.NewTicker(e.remoteEvery)
	defer ticker.Stop()
	for {
		want := e.remoteWanted()
		for at, l := range open {
			select {
			case err := <-l.served:
				// It ended by itself: the address is gone, as a rule.
				e.log.Printf("cx remote: listening on %s ended: %v", at, err)
				l.served <- err
				e.closeRemote(at, l)
				delete(open, at)
			default:
				if !slices.Contains(want, at) {
					e.closeRemote(at, l)
					delete(open, at)
					e.log.Printf("cx remote: no longer listening on %s", at)
				}
			}
		}
		for _, at := range want {
			if open[at] != nil {
				continue
			}
			ln, err := e.listenRemote(at)
			if err != nil {
				if now := at.String() + ": " + err.Error(); now != said {
					said = now
					e.log.Printf("cx remote: cannot listen on %s yet, and it is tried again: %v", at, err)
				}
				continue
			}
			said = ""
			l := &remoteListener{ln: ln, served: make(chan error, 1)}
			go func() { l.served <- srv.Serve(ln) }()
			open[at] = l
			e.log.Printf("cx remote: listening on %s, for the peers that an instance is open to", at)
		}
		select {
		case <-ctx.Done():
			for at, l := range open {
				e.closeRemote(at, l)
			}
			srv.Close()
			return
		case <-ticker.C:
		}
	}
}

// closeRemote closes the listener, and waits for the goroutine that
// served it.
func (e *Engine) closeRemote(at netip.AddrPort, l *remoteListener) {
	if err := l.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		e.log.Printf("cx remote: closing the listener on %s: %v", at, err)
	}
	<-l.served
}

// remoteWanted is where the engine should listen now: at the addresses
// of this machine in the tunnel, when the tunnel is up and a saved
// instance is open to a peer.
func (e *Engine) remoteWanted() []netip.AddrPort {
	dev, _, cfg, _ := e.parts()
	if dev == nil || cfg.NoTransport() {
		return nil // no tunnel between machines: no machine can ask (M-Fixing, section 2.1)
	}
	open := false
	for _, st := range e.cx.List() {
		open = open || (!st.Run && len(st.Instance.Remote) > 0)
	}
	if !open {
		return nil
	}
	var at []netip.AddrPort
	for _, addr := range cfg.Addresses() {
		at = append(at, netip.AddrPortFrom(addr, cfg.CX.Port()))
	}
	return at
}

func (e *Engine) listenRemote(at netip.AddrPort) (net.Listener, error) {
	if e.opts.Remote.Listen != nil {
		return e.opts.Remote.Listen(at)
	}
	return net.Listen("tcp", at.String())
}

func (e *Engine) dialRemote(ctx context.Context, from netip.Addr, to netip.AddrPort) (net.Conn, error) {
	if e.opts.Remote.Dial != nil {
		return e.opts.Remote.Dial(ctx, from, to)
	}
	// From the address of this machine in the tunnel: the other machine
	// knows the peer by it.
	dialer := net.Dialer{Timeout: remoteDial,
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, 0))}
	return dialer.DialContext(ctx, "tcp", to.String())
}

// remoteHost is what the engine gives the server of the remote start.
type remoteHost struct{ e *Engine }

// PeerKey is the public key of the peer of config.json with the address.
func (h remoteHost) PeerKey(from netip.Addr) (key.Key, bool) {
	return peerKeyAt(h.e.config(), from)
}

func (h remoteHost) Private() (key.Private, error) { return h.e.opts.Store.Private() }

func (h remoteHost) Do(from netip.Addr, req remote.Request) (remote.Result, error) {
	return h.e.remoteDo(from, req)
}

// CXOpen opens a saved instance to peers, and CXClose closes it to them:
// who may start and stop it from another machine. The change is saved in
// config.json, and holds from the next request of a peer on.
func (e *Engine) CXOpen(_ context.Context, name string, addresses []string) (api.CXStatus, error) {
	return e.cxAccess("cx open", name, func(i state.CXInstance) ([]string, error) {
		return i.OpenedTo(addresses)
	})
}

func (e *Engine) CXClose(_ context.Context, name string, addresses []string) (api.CXStatus, error) {
	return e.cxAccess("cx close", name, func(i state.CXInstance) ([]string, error) {
		return i.ClosedTo(addresses)
	})
}

// cxAccess changes who the instance is open to, in config.json and in
// the manager, by what change makes of the instance as it is.
func (e *Engine) cxAccess(what, name string,
	change func(state.CXInstance) ([]string, error)) (api.CXStatus, error) {
	e.log.Printf("%s %q: asked through the API", what, name)
	failed := func(err error) (api.CXStatus, error) {
		e.log.Printf("%s %q: %v", what, name, err)
		return api.CXStatus{}, err
	}
	e.cxMu.Lock()
	defer e.cxMu.Unlock()
	if cfg, err := e.opts.Store.Load(); err == nil {
		if err := noTunnel(cfg); err != nil {
			return failed(err) // no peer can ask: what the instance is says nothing
		}
	}
	st, err := e.cx.Status(name)
	if err != nil {
		return failed(cxError(err))
	}
	if st.Run {
		return failed(api.Conflict("%q is a run of \"cx run\", and a run is open to no other "+
			"machine. Save the program as an instance with \"cx add\" first", name))
	}
	next, err := change(st.Instance)
	if err != nil {
		return failed(api.Invalid("%v", err))
	}
	cfg, err := e.opts.Store.Load()
	if err != nil {
		return failed(err)
	}
	if err := noTunnel(cfg); err != nil {
		return failed(err)
	}
	before := cfg.CX.Instances
	instances := slices.Clone(before)
	at := slices.IndexFunc(instances, func(i state.CXInstance) bool { return i.Name == name })
	if at < 0 {
		return failed(api.NotFound("config.json has no instance with the name %q", name))
	}
	instances[at].Remote = next
	if err := e.opts.Store.SetCX(instances); err != nil {
		return failed(err)
	}
	st, err = e.cx.SetRemote(name, next)
	if err != nil {
		err = cxError(err)
		if rerr := e.opts.Store.SetCX(before); rerr != nil {
			err = errors.Join(err, fmt.Errorf("and config.json could not get its instances "+
				"back: %w", rerr))
		}
		return failed(err)
	}
	switch {
	case len(next) == 0:
		e.log.Printf("%s: the instance %s is open to no other machine", what, name)
	case slices.Contains(next, cxmgr.RemoteAny):
		e.log.Printf("%s: the instance %s is open to every peer of this machine", what, name)
	default:
		e.log.Printf("%s: the instance %s is open to %s", what, name, strings.Join(next, ", "))
	}
	return cxStatus(st), nil
}

// peerKeyAt is the public key of the peer of cfg that has the address in
// the tunnel.
func peerKeyAt(cfg state.Config, addr netip.Addr) (key.Key, bool) {
	for _, p := range cfg.Peers {
		if slices.Contains(p.Addresses(), addr) {
			k, err := key.Parse(p.PublicKey)
			return k, err == nil
		}
	}
	return key.Key{}, false
}

// remoteDo does what the peer with the address asked for. The server of
// the remote start checked that the request comes from the server of
// that peer. Here it is checked that the instance is a saved one that is
// open to the peer; a run of "cx run" is open to nobody. Every request
// is in the log, with the address it came from.
func (e *Engine) remoteDo(from netip.Addr, req remote.Request) (remote.Result, error) {
	if req.Command == remote.CommandList {
		var open []remote.Instance
		for _, st := range e.cx.List() {
			if !st.Run && st.Instance.OpenTo(from) {
				open = append(open, remoteInstance(st))
			}
		}
		if len(open) == 0 {
			// As for an instance: a peer that nothing is open to learns
			// nothing, not even that.
			return remote.Result{}, remote.Refuse("it asked for the list, and no instance is open to it")
		}
		e.log.Printf("cx remote: %s asked for the instances that are open to it: %d", from, len(open))
		return remote.Result{Instances: open}, nil
	}

	st, err := e.cx.Status(req.Name)
	if err != nil || st.Run || !st.Instance.OpenTo(from) {
		return remote.Result{}, remote.Refuse("it asked to %s %q, and no saved instance "+
			"of that name is open to it", req.Command, req.Name)
	}
	switch req.Command {
	case remote.CommandStart:
		st, err = e.cx.Start(req.Name)
	case remote.CommandStop:
		st, err = e.cx.Stop(req.Name)
	case remote.CommandRestart:
		st, err = e.cx.Restart(req.Name)
	case remote.CommandLogs:
		lines := req.Lines
		if lines == 0 {
			lines = remote.Lines
		}
		log, lerr := e.cx.Logs(req.Name, min(lines, remote.MaxLines))
		if lerr != nil {
			e.log.Printf("cx remote: %s asked for the log of %q: %v", from, req.Name, lerr)
			return remote.Result{}, errors.New("the log of the instance could not be read; " +
				"the log of the server of that machine says why")
		}
		e.log.Printf("cx remote: %s read the last %d lines of the log of %q", from, len(log), req.Name)
		return remote.Result{Lines: log}, nil
	default:
		return remote.Result{}, remote.Refuse("it asked for %q, which is no command", req.Command)
	}
	if err != nil {
		e.log.Printf("cx remote: %s asked to %s %q: %v", from, req.Command, req.Name, err)
		if errors.Is(err, cxmgr.ErrRunning) {
			return remote.Result{}, fmt.Errorf("the instance %q runs already", req.Name)
		}
		// What else goes wrong can name files of this machine: the peer
		// is told where it is said, and not what.
		return remote.Result{}, fmt.Errorf("the instance %q could not be asked to %s; the log "+
			"of the server of that machine says why", req.Name, req.Command)
	}
	e.log.Printf("cx remote: %s asked to %s %q: it is %s", from, req.Command, req.Name, st.State)
	return remote.Result{Instances: []remote.Instance{remoteInstance(st)}}, nil
}

// remoteInstance is what a peer is told of an instance: how it is, and
// nothing of its file, its arguments or what it may do.
func remoteInstance(st cxmgr.Status) remote.Instance {
	out := remote.Instance{Name: st.Instance.Name, State: string(st.State),
		Problem: st.Error != nil}
	if !st.StartedAt.IsZero() {
		out.StartedAt = st.StartedAt.UTC().Format(time.RFC3339)
	}
	if !st.EndedAt.IsZero() {
		out.EndedAt = st.EndedAt.UTC().Format(time.RFC3339)
	}
	if st.State == cxmgr.StateExited {
		out.Exited, out.Code, out.Signal = true, st.Exit.Code, st.Exit.Signal
	}
	return out
}

// CXRemote asks another machine of the tunnel for one of its CX
// instances, for the administrator of this machine.
//
// The other machine is a peer of this one: its public key is in
// config.json, and the proof of the request is made with it and with the
// private key of this machine (package remote). The connection goes from
// the address of this machine in the tunnel to the address of the other,
// so it goes through the tunnel, and the lists of both machines decide
// whether it passes.
func (e *Engine) CXRemote(ctx context.Context, ask api.CXRemote) (api.CXRemoteAnswer, error) {
	// What the API gave is quoted in the log: it is not checked yet.
	answer, err := e.cxRemote(ctx, ask)
	if err != nil {
		e.log.Printf("cx remote: asking %q for %q %q: %v", ask.Address, ask.Command, ask.Name, err)
	} else {
		e.log.Printf("cx remote: %q was asked for %q %q, and did it", ask.Address, ask.Command, ask.Name)
	}
	return answer, err
}

func (e *Engine) cxRemote(ctx context.Context, ask api.CXRemote) (api.CXRemoteAnswer, error) {
	to, err := netip.ParseAddr(ask.Address)
	if err != nil || to.Zone() != "" {
		return api.CXRemoteAnswer{}, api.Invalid("%q is no address of a machine in the tunnel, "+
			"as 10.10.0.1", ask.Address)
	}
	to = to.Unmap()
	if ask.Port < 0 || ask.Port > 65535 {
		return api.CXRemoteAnswer{}, api.Invalid("%d is no port: a port is a number from 1 to 65535", ask.Port)
	}
	req := remote.Request{Command: ask.Command, Name: ask.Name, Lines: ask.Lines}
	switch {
	case !slices.Contains(remote.Commands, req.Command):
		return api.CXRemoteAnswer{}, api.Invalid("%q is not what another machine can be asked: "+
			"it is list, start, stop, restart or logs", ask.Command)
	case req.Command == remote.CommandList && req.Name != "":
		return api.CXRemoteAnswer{}, api.Invalid("the list takes no name of an instance")
	case req.Command != remote.CommandList && !cxmgr.ValidName(req.Name):
		return api.CXRemoteAnswer{}, api.Invalid("%s takes the name of an instance of the other "+
			"machine, and %q is none", ask.Command, ask.Name)
	case req.Lines != 0 && req.Command != remote.CommandLogs:
		return api.CXRemoteAnswer{}, api.Invalid("%s takes no number of lines", ask.Command)
	case req.Lines < 0 || req.Lines > remote.MaxLines:
		return api.CXRemoteAnswer{}, api.Invalid("another machine sends at most %d lines of a log, "+
			"and %d were asked for", remote.MaxLines, ask.Lines)
	}

	dev, _, cfg, _ := e.parts()
	if err := noTunnel(cfg); err != nil {
		return api.CXRemoteAnswer{}, err
	}
	asked, ok := peerKeyAt(cfg, to)
	if !ok {
		return api.CXRemoteAnswer{}, api.NotFound("no peer of this machine has the address %s. "+
			"A machine can be asked by a peer of it: a client asks its hub, and a hub its "+
			"clients (\"peer list\" shows them)", to)
	}
	var from netip.Addr
	for _, addr := range cfg.Addresses() {
		if addr.Is4() == to.Is4() {
			from = addr
		}
	}
	if !from.IsValid() {
		return api.CXRemoteAnswer{}, api.Invalid("this machine has no address in the tunnel of "+
			"the kind of %s", to)
	}
	if dev == nil {
		return api.CXRemoteAnswer{}, api.Conflict("the tunnel is down, and %s is asked through "+
			"it. Bring it up first, with \"up\"", to)
	}
	port := uint16(ask.Port)
	if port == 0 {
		port = cfg.CX.Port()
	}
	at := netip.AddrPortFrom(to, port)

	conn, err := e.dialRemote(ctx, from, at)
	if err != nil {
		return api.CXRemoteAnswer{}, api.Conflict("%s cannot be reached at the port %d: %v. A machine "+
			"listens there while its tunnel is up and one of its instances is open to a peer "+
			"(\"cx open\"), and its lists must let this machine reach it", to, port, err)
	}
	// The request ends with the context, also while it waits.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			e.log.Printf("cx remote: closing the connection to %s: %v", at, err)
		}
	}()

	private, err := e.opts.Store.Private()
	if err != nil {
		return api.CXRemoteAnswer{}, fmt.Errorf("reading the private key of this machine: %w", err)
	}
	result, err := remote.Ask(conn, private, asked, req)
	private.Clear()
	var said *remote.AnswerError
	switch {
	case errors.Is(err, remote.ErrRefused):
		return api.CXRemoteAnswer{}, api.Conflict("%s refused. A machine does this for a peer that one "+
			"of its saved instances is open to: on that machine, \"cx open <name> %s\" opens "+
			"an instance to this one. It does not say what is missing", to, from)
	case errors.As(err, &said):
		return api.CXRemoteAnswer{}, api.Conflict("%s says: %s", to, said.Said)
	case errors.Is(err, remote.ErrNoProof):
		return api.CXRemoteAnswer{}, api.Conflict("what answered at %s is not the tuntap server of "+
			"the peer with that address: %v", at, err)
	case err != nil:
		return api.CXRemoteAnswer{}, api.Conflict("asking %s: %v", at, err)
	}

	answer := api.CXRemoteAnswer{Address: to.String(), Command: req.Command,
		Instances: make([]api.CXRemoteInstance, 0, len(result.Instances)), Lines: result.Lines}
	if answer.Lines == nil {
		answer.Lines = []string{}
	}
	for _, in := range result.Instances {
		one := api.CXRemoteInstance{Name: in.Name, State: in.State, StartedAt: in.StartedAt,
			EndedAt: in.EndedAt, Problem: in.Problem}
		if in.Exited {
			one.Exit = &api.CXExit{Code: in.Code, Signal: in.Signal}
		}
		answer.Instances = append(answer.Instances, one)
	}
	return answer, nil
}
