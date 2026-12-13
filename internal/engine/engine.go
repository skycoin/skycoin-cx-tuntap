package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/device"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/lock"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
	"github.com/skycoin/tuntap/internal/transport/ssh"
	"github.com/skycoin/tuntap/internal/transport/wg"
	"github.com/skycoin/tuntap/internal/version"
)

// StateStore is what the engine needs from the state folder.
type StateStore interface {
	// Load reads config.json.
	Load() (state.Config, error)
	// SetUp saves whether the adapter should be up.
	SetUp(up bool) error
	// SetPeers saves the peers of config.json.
	SetPeers(peers []state.Peer) error
	// SetKillSwitch saves the kill switch of config.json (M6).
	SetKillSwitch(on bool) error
	// SetFilter saves the lists of config.json.
	SetFilter(f state.Filter) error
	// SetCX saves the CX instances of config.json. Like the setters
	// before it, it is the one change that the server makes to a config
	// that exists.
	SetCX(instances []state.CXInstance) error
	// Private returns the private key of this machine, and makes it at
	// the first start.
	Private() (key.Private, error)
	// CXDir is the folder of the CX instances in the state folder: the
	// folder each of them works in, and its log.
	CXDir() string
	// OpenCXLog opens the log of the CX instance name, with a size limit,
	// and makes it when there is none.
	OpenCXLog(name string) (*state.Log, error)
	// TailCXLog returns the last lines of the log of the CX instance
	// name, the last line last.
	TailCXLog(name string, lines int) ([]string, error)
	// RemoveCXLog takes the log of the CX instance name away, with the
	// file before it.
	RemoveCXLog(name string) error
}

// NetworkConfigurer sets the address and the routes of the adapter.
// Apply ends at once when its context ends.
type NetworkConfigurer interface {
	Apply(ctx context.Context, dev tun.Device, cfg netcfg.Config) error
	Reset(dev tun.Device, cfg netcfg.Config) error
}

// TransportMaker makes the transport of the adapter. It gets the private
// key of this machine and the port the transport listens on (a UDP port
// for WireGuard, a TCP port for SSH): 0 unless this machine is a hub. It
// is called for every "up": a transport is used once (package transport).
type TransportMaker func(private key.Private, port uint16) (transport.Transport, error)

// HubFirewall keeps the rules of tuntap right in the firewall of the
// machine. The rule of a hub: the port of a hub is open, as UDP, or as TCP
// when the transport is the one on SSH (AllowHubTCP), and a machine
// that is not a hub has no such rule. The engine asks at every start (a
// machine that is not a hub takes the rule away then) and after the adapter
// came up (a hub makes the rule, a client takes it away). And the rule of
// the tunnel (R2-02): Windows Firewall lets nothing come in on the adapter
// of the tunnel that has no rule. The engine makes it after the adapter
// came up, on a hub as on a client, and takes it away when the adapter
// goes (S4-12). On Windows it is svc.Firewall; on other systems a hub needs
// no rule.
type HubFirewall interface {
	AllowHub(port uint16) error
	// AllowHubTCP makes the rule of a hub for a TCP port, in the place of
	// the one for a UDP port: a hub has one rule, for the port of its
	// transport.
	AllowHubTCP(port uint16) error
	RemoveRule() error
	// AllowTunnel makes the rule that lets what arrives on the adapter come
	// in. What arrives there has passed the filter.
	AllowTunnel(adapter string) error
	// RemoveTunnelRule takes the rule of the tunnel away.
	RemoveTunnelRule() error
}

// Options says what the engine uses.
type Options struct {
	// Store keeps config.json and the private key. It must not be nil.
	Store StateStore
	// Open makes the adapter. nil is device.Open.
	Open func(name string, mtu int) (tun.Device, error)
	// Network sets the address and the routes. nil is
	// netcfg.Configurer{}.
	Network NetworkConfigurer
	// Transport makes the transport of the adapter. nil is the WireGuard
	// transport (package wg), which logs to Logger.
	Transport TransportMaker
	// SSH makes the transport of the adapter when config.json says that
	// the transport is "ssh". nil is the transport on SSH (package ssh),
	// which logs to Logger.
	SSH TransportMaker
	// None makes what stands behind the adapter when config.json says that
	// there is no transport ("none", M-Fixing, part 1): the stack of the
	// program itself (none.go). nil is that stack, with its sockets bound
	// to the network card.
	None StackMaker
	// Firewall keeps the rule of a hub's UDP port right (open for a hub,
	// and taken away when this machine is a client), and makes the rule of
	// the tunnel when the adapter came up. nil is none.
	Firewall HubFirewall
	// Lock puts the network lock on and off in full-tunnel mode (M6).
	// nil is lock.Locker{}.
	Lock LockController
	// Find finds where the endpoint of the hub is, before the routes of a
	// full tunnel are set (M6). nil is wg.FindEndpoint.
	Find Finder
	// Routes6 gives the networks of IPv6 that the machine has a route to:
	// a hub carries its clients there without a way to the IPv6 internet
	// (package forward). nil is netcfg.Routes6.
	Routes6 func() ([]netip.Prefix, error)
	// Logger is where the engine logs. nil is log.Default().
	Logger *log.Logger
	// AdapterName is the name of the adapter. "" is device.Name.
	AdapterName string
	// CX says what the engine gives the CX manager (playbook, M4). The
	// zero value is none: the manager is there, and an instance says that
	// it cannot be started.
	CX CXOptions
	// Remote says how the engine reaches the other machines of the tunnel
	// for the remote start of CX instances (cxremote.go). The zero value
	// is the network of the system.
	Remote RemoteOptions
}

// CXOptions says what the engine gives the CX manager (package cxmgr).
type CXOptions struct {
	// Program is the cx program, and Programs the folder that the .cx
	// files come from: both as svc.CXFiles gives them.
	Program, Programs string
	// System starts the processes as the system needs it
	// (svc.CXProcesses{}). nil is none.
	System cxmgr.System
}

// retryPolicy is how long and how often the engine tries to bring the
// adapter up again when Windows does not let it through yet.
type retryPolicy struct {
	// budget is how long to try again in all.
	budget time.Duration
	// min and max are the waits between two tries. The wait doubles,
	// up to max.
	min, max time.Duration
}

var (
	// startPolicy: after a boot, the service of Windows that installs
	// network devices is sometimes not ready for minutes. Tailscale
	// waits five minutes for the same reason. The API is up meanwhile.
	startPolicy = retryPolicy{
		budget: 5 * time.Minute, min: time.Second, max: 10 * time.Second}
	// apiPolicy: a request "up" must not wait that long.
	apiPolicy = retryPolicy{budget: 20 * time.Second,
		min: 500 * time.Millisecond, max: 2 * time.Second}
)

// minUpBeforeRestart says how long the adapter must have been up before
// the engine brings it up again on its own when the transport stopped by
// itself. A transport that stops right after it started would otherwise be
// started again until the server stops. "up" through the API brings the
// adapter up at any time.
const minUpBeforeRestart = time.Minute

// askTheFirewall is how often the server asks the firewall whether the
// lock is still on while it has it on (watchLock). A reading older than
// readingStaleFor says nothing of now: a change may have happened since,
// and "status" asks again (S6-12).
const (
	askTheFirewall  = 2 * time.Second
	readingStaleFor = 3 * askTheFirewall
	answeringWithin = 2 * time.Second // what "status" gives the firewall to answer
)

// Engine owns the adapter and its transport, and answers the API. It is
// the backend of api.Server.
//
// Two mutexes: opMu has one change of the adapter at a time (an "up", a
// "down", or a peer that goes to the transport), and mu keeps the status
// consistent. Status only takes mu, so it answers also while an "up" waits
// for Windows.
type Engine struct {
	opts    Options
	log     *log.Logger
	adapter string

	// startRetry and apiRetry say how long to try again (see the
	// policies above). The tests make them short. permanent says which
	// errors cannot go away; the tests change it, because they cannot
	// make a Windows error on another system.
	startRetry   retryPolicy
	apiRetry     retryPolicy
	permanent    func(error) bool
	restartAfter time.Duration // see minUpBeforeRestart
	opMu         sync.Mutex
	// watchers counts the goroutines that wait for a transport to stop.
	// Run returns only when they ended (rule C3).
	watchers sync.WaitGroup

	mu sync.Mutex
	// cfg is the last config that was read. While the adapter is up it
	// is the one the adapter was made with. Zero when none could be.
	cfg state.Config
	// dev is the adapter, flt the filter around it, and tr its transport;
	// all nil when the adapter is down. The transport has flt and never
	// dev (playbook, section 5.1).
	dev tun.Device
	flt *filter.Device
	tr  transport.Transport
	// fwd is the way to the internet that a hub gives its clients (M6),
	// above the filter; nil on a client.
	fwd *forward.Device
	// pin is the endpoint of the hub as it was found before the routes of
	// a full tunnel were set (M6); not valid when none is.
	pin pinned
	// locked says whether the network lock is on, and lockErr what went
	// wrong with it: "" when nothing did. apart says that config.json and
	// the rules of the lock are apart, after a change of the kill switch
	// that could not be made nor put back (R6-R02): "" when they are not.
	locked  bool
	lockErr string
	apart   string
	// seen is what the firewall had of the lock when it was asked last,
	// and when (S6-12), while the watcher asks (watching). asking says
	// that the firewall is being asked and has not answered: no second
	// asking is started then.
	seen     lockSeen
	asking   bool
	watching bool
	// askEvery is how often the firewall is asked (askTheFirewall); the
	// tests make it short.
	askEvery time.Duration
	// tellEvery is how often the engine looks for what the CX programs
	// are told of (cxevents.go); the tests make it short.
	tellEvery time.Duration
	// remoteEvery is how often the engine looks whether it should listen
	// for what peers ask of the CX instances (cxremote.go); the tests
	// make it short.
	remoteEvery time.Duration
	// public is the public key of this machine. Zero when the private
	// key could not be read.
	public  key.Key
	busy    bool
	lastErr error
	// unread says that config.json or the private key could not be read
	// at the start, so that Status reads them again (reread), until one
	// can: an administrator corrects config.json while the server runs.
	unread bool
	// warning is what went wrong without keeping the adapter from coming
	// up: "" when there is nothing.
	warning string
	// upAt is when the adapter came up last.
	upAt time.Time
	// cancelUp ends the "up" that runs; nil when none runs.
	cancelUp context.CancelFunc
	// runCtx is the context of Run. It ends when the server stops, and
	// with it the "up" that the engine begins on its own.
	runCtx context.Context

	// cx is the CX manager. It is outside the packet path above, and
	// keeps a mutex of its own: cx.go.
	cx *cxmgr.Manager
	// cxMu has one change of the CX instances of config.json at a time,
	// so that two of them do not lose what the other saved.
	cxMu sync.Mutex
}

// New returns the engine of opts.
func New(opts Options) (*Engine, error) {
	if opts.Store == nil {
		return nil, errors.New("the engine needs a config store")
	}
	if opts.Open == nil {
		opts.Open = device.Open
	}
	if opts.Network == nil {
		opts.Network = netcfg.Configurer{}
	}
	if opts.Lock == nil {
		opts.Lock = lock.Locker{}
	}
	if opts.Find == nil {
		opts.Find = wg.FindEndpoint
	}
	if opts.Routes6 == nil {
		opts.Routes6 = netcfg.Routes6
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.Transport == nil {
		logger := opts.Logger
		opts.Transport = func(private key.Private, port uint16) (transport.Transport, error) {
			return wg.New(wg.Options{PrivateKey: private, Port: port,
				Logf: logger.Printf})
		}
	}
	if opts.SSH == nil {
		logger := opts.Logger
		opts.SSH = func(private key.Private, port uint16) (transport.Transport, error) {
			return ssh.New(ssh.Options{PrivateKey: private, Port: port,
				Logf: logger.Printf})
		}
	}
	if opts.None == nil {
		opts.None = newStack
	}
	name := opts.AdapterName
	if name == "" {
		name = device.Name
		opts.AdapterName = name
	}
	e := &Engine{
		opts:         opts,
		log:          opts.Logger,
		adapter:      name,
		startRetry:   startPolicy,
		apiRetry:     apiPolicy,
		permanent:    device.Permanent,
		restartAfter: minUpBeforeRestart,
		askEvery:     askTheFirewall,
		tellEvery:    tellEvery,
		remoteEvery:  remoteEvery,
	}
	cx, err := cxmgr.New(cxmgr.Options{
		Program:  opts.CX.Program,
		Programs: opts.CX.Programs,
		Files:    cxFiles{opts.Store},
		System:   opts.CX.System,
		// What a program asks is done here, by what does it for the CLI
		// (cxcontrol.go).
		Control: e.control,
		Logger:  opts.Logger,
	})
	if err != nil {
		return nil, err
	}
	e.cx = cx
	return e, nil
}

// Run starts the engine and serves the API on ln until ctx ends or the
// listener fails.
//
// When config.json says that the adapter should be up, Run brings it up
// while the API already answers: after a boot that can take minutes. When
// ctx ends, the API stops first, then the adapter goes away. The setting
// in config.json is not changed: the adapter is back at the next start.
// No goroutine of the engine is left when Run returns.
func (e *Engine) Run(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.mu.Lock()
	e.runCtx = ctx
	e.mu.Unlock()
	// The firewall is asked from time to time whether the lock is still
	// on (S6-12). The goroutine ends with ctx, and Run waits for it.
	e.watchers.Add(1)
	go e.watchLock(ctx)
	// What the CX programs are told of the tunnel is looked at from time
	// to time, outside the packet path (rule C2). The goroutine ends with
	// ctx too.
	e.watchers.Add(1)
	go e.watchEvents(ctx)
	// What peers ask of the CX instances is listened for while the tunnel
	// is up and an instance is open to a peer (cxremote.go). The
	// goroutine ends with ctx too.
	e.watchers.Add(1)
	go e.watchRemote(ctx)

	e.opMu.Lock()
	loaded, loadErr := e.opts.Store.Load()
	if loadErr != nil {
		loaded = state.Config{} // what Load gave with the error is not used
	}
	// The private key is made at the first start, and read at every start,
	// so that "status" says the public key before any "up". With no
	// transport no key is read, and none is made (M-Fixing, section 2.1).
	// Of a file that cannot be read it is not known whether it says none:
	// the key is read as before then.
	var private key.Private
	var keyErr error
	if loadErr != nil || !loaded.NoTransport() {
		private, keyErr = e.opts.Store.Private()
	}
	e.mu.Lock()
	e.cfg, e.lastErr = loaded, errors.Join(loadErr, keyErr)
	e.unread = loadErr != nil || keyErr != nil
	if keyErr == nil {
		e.public = private.Public()
		private.Clear() // the engine keeps only the public key
	}
	e.mu.Unlock()

	// A machine that was a hub and is a client now has no rule for a
	// port: the rule of the hub is taken away before the API answers,
	// also when the adapter stays down. A hub's rule is made after its
	// adapter came up, so that a port is not opened for a hub that
	// cannot listen. And with the tunnel down, the rule of the tunnel
	// goes too: it is for an adapter that is not there, and one that a
	// server which died left is not left to match one that is made with
	// the name (S4-12).
	if loadErr != nil || !isHub(loaded) || !loaded.Up {
		e.firewallRule(loaded, loadErr != nil || !loaded.Up)
	}

	started := make(chan struct{})
	if loadErr == nil && loaded.Up {
		startCtx, stop := e.beginUp(ctx)
		go func() {
			defer close(started)
			defer e.opMu.Unlock()
			defer stop()
			e.start(startCtx, loaded)
		}()
	} else {
		// The adapter stays down, as config.json says. Then the lock is
		// off, whatever the kill switch says: it keeps the lock only while
		// the tunnel should be up. A server that died in a change may have
		// left rules on, and this server knows nothing of them: they go
		// now (R6-R01).
		if loadErr == nil && loaded.FullTunnel() && e.device() == nil {
			e.lockOff()
		}
		e.opMu.Unlock()
		close(started)
		if loadErr != nil {
			e.log.Printf("config.json cannot be used, so the adapter stays down: %v", loadErr)
		} else {
			e.log.Printf("the adapter is down, as config.json says")
		}
	}
	if keyErr != nil {
		e.log.Printf("the private key cannot be read, so no tunnel can come up: %v", keyErr)
	}

	// The CX instances are outside the packet path (rule C2): they need
	// nothing of the adapter, and start while it may still wait for
	// Windows after a boot.
	e.giveCX(loaded.CX.Instances)

	err := api.NewServer(e, e.log.Printf).Serve(ctx, ln)

	// The API is closed, so no request comes any more. The CX instances
	// stop next, while the tunnel is still there for them to end, and the
	// adapter goes last. The setting in config.json stays as it is.
	cancel() // also when the listener failed: it ends an "up" of the start
	<-started
	err = errors.Join(err, e.stopCX())
	e.stopAdapter()
	// The watchers of the transport end once the adapter is gone.
	e.watchers.Wait()
	return err
}

// start brings the adapter up as the caller's config says: at the start
// of the server, or again after the transport stopped by itself. The
// caller has opMu.
//
// An adapter that is up already is left alone. One can be: an "up" that
// came before the start of the server did it. A second one, made over
// it, would leave the first behind with nobody to close it, and with it
// the watcher of its transport: Run would never return (rule C3).
func (e *Engine) start(ctx context.Context, cfg state.Config) {
	if e.device() != nil {
		e.log.Printf("the adapter %q is up already: the start leaves it as it is", e.adapter)
		return
	}
	e.log.Printf("bringing the adapter %q up, as config.json says "+
		"(address %s, routes %v, mtu %d)",
		e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
	dev, flt, tr, err := e.retry(ctx, e.startRetry, cfg)
	if err != nil {
		e.setResult(cfg, nil, nil, nil, err)
		if !errors.Is(err, context.Canceled) {
			e.log.Printf("the adapter did not come up: %v", err)
		}
		return
	}
	// Said here, and not in cameUp: an "up" through the API says it with a
	// line of its own. So a log has a line for when the tunnel began to
	// work after a boot (R2-05).
	e.log.Printf("the adapter %q is up (address %s, routes %v, mtu %d)",
		e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
	e.cameUp(dev, flt, tr, cfg)
}

// cameUp keeps what "status" says after the adapter came up, and begins
// what runs while it is up: the watcher of the transport, the rule of the
// tunnel, and the firewall rule of a hub. The caller has opMu.
func (e *Engine) cameUp(dev tun.Device, flt *filter.Device,
	tr transport.Transport, cfg state.Config) {
	e.mu.Lock()
	e.cfg, e.dev, e.flt, e.tr = cfg, dev, flt, tr
	e.lastErr, e.upAt = nil, time.Now()
	e.watchers.Add(1)
	e.mu.Unlock()
	go e.watch(dev, tr)
	e.warnOf(e.tunnelRule(), e.hubRule(cfg))
}

// watch waits until the transport of the adapter stops. When it stopped by
// itself, the adapter is gone with it: WireGuard closes it when it cannot
// read from it any more. Nothing else would know, so the engine takes
// note, and brings the adapter up again when it was up long enough.
//
// The goroutine ends when the adapter goes on purpose ("down", or the stop
// of the server), and Run waits for it (rule C3).
func (e *Engine) watch(dev tun.Device, tr transport.Transport) {
	defer e.watchers.Done()
	select {
	case <-e.runContext().Done():
		return
	case <-tr.Done():
	}
	e.stoppedByItself(dev, tr)
}

// stoppedByItself acts on a transport that stopped by itself. Like any
// change of the adapter, it has opMu.
func (e *Engine) stoppedByItself(dev tun.Device, tr transport.Transport) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.device() != dev {
		return // it stopped because the adapter went on purpose
	}
	cfg, upAt := e.config(), e.upSince()
	st := tr.Status()
	reason := st.Err
	if reason == nil {
		reason = errors.New("without saying why")
	}
	e.log.Printf("the transport stopped by itself, and the adapter with it: %v", reason)
	if err := e.takeDown(false); err != nil {
		e.log.Printf("taking the rest of the adapter down after that: %v", err)
	}
	e.setResult(cfg, nil, nil, nil,
		fmt.Errorf("the transport stopped by itself: %w", reason))

	upFor := time.Since(upAt)
	if upFor < e.restartAfter {
		e.log.Printf("the adapter was up for only %v, so it is not brought "+
			"up again. \"tuntap up\" does that", upFor.Round(time.Second))
		return
	}
	e.log.Printf("bringing the adapter up again, as after a boot")
	ctx, stop := e.beginUp(e.runContext())
	defer stop()
	e.start(ctx, cfg)
}

// runContext is the context of Run, which ends when the server stops.
// Before Run, and after it returned, it is context.Background().
func (e *Engine) runContext() context.Context {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.runCtx == nil {
		return context.Background()
	}
	return e.runCtx
}

// reread reads config.json and the private key again when one could not
// be read at the start, so that what an administrator corrected is used
// without a new start of the server: "Read it again" of the GUI is a
// status, and so is every poll of it. While the file still cannot be read,
// the status goes on saying why, with what is wrong now.
//
// When it can: the status shows what the file holds, and the CX instances
// of config.json are given to the manager, with those of autostart
// started, as at the start of the server. The adapter stays down also when
// the file says it should be up: "up" is what brings it up.
//
// Nothing is read again while the adapter is up (it has the config it was
// made with), or while a change runs: an "up" reads the file itself. A
// status never waits for either.
func (e *Engine) reread() {
	e.mu.Lock()
	unread := e.unread
	e.mu.Unlock()
	if !unread || !e.opMu.TryLock() {
		return
	}
	defer e.opMu.Unlock()
	e.mu.Lock()
	unread = e.unread && e.dev == nil
	e.mu.Unlock()
	if !unread {
		return
	}

	// cxMu is held from the read to giveCX, as "cx add" and "cx remove"
	// hold it: the instances that are given to the manager are those of
	// the file as it was read, with no change in between.
	e.cxMu.Lock()
	defer e.cxMu.Unlock()
	loaded, loadErr := e.opts.Store.Load()
	if loadErr != nil {
		loaded = state.Config{} // what Load gave with the error is not used
	}
	// With no transport no key is read, as at the start.
	var private key.Private
	var keyErr error
	if loadErr != nil || !loaded.NoTransport() {
		private, keyErr = e.opts.Store.Private()
	}
	e.mu.Lock()
	e.cfg, e.lastErr = loaded, errors.Join(loadErr, keyErr)
	if keyErr == nil {
		e.public = private.Public()
		private.Clear() // the engine keeps only the public key
	}
	e.unread = loadErr != nil || keyErr != nil
	e.mu.Unlock()
	if e.unread {
		return // the status says what is wrong with it now
	}
	e.log.Printf("config.json and the private key are read again, and can be used now.")
	e.log.Printf("the adapter is down: \"up\" brings it up")
	e.giveCX(loaded.CX.Instances)
}

// lockWords is what went wrong with the lock: the last word of the lock,
// and whether config.json and the rules are apart. The caller has mu.
func (e *Engine) lockWords() string {
	switch {
	case e.apart == "":
		return e.lockErr
	case e.lockErr == "":
		return e.apart
	}
	return e.lockErr + "; " + e.apart
}

// Status returns what "status" says.
func (e *Engine) Status() api.Status {
	e.reread()
	e.mu.Lock()
	cfg, dev, tr := e.cfg, e.dev, e.tr
	// Whether the lock is on is what the firewall has, and not what this
	// process put on (S6-12): the reading of the watcher when it is
	// fresh, and else one of now.
	lock, lockError := e.locked, e.lockWords()
	if e.locked {
		state, err := e.readLock()
		if err != nil {
			lockError = strings.TrimSpace(lockError + "; whether the network lock is on is not known: " +
				err.Error())
		} else {
			lock = state.On
		}
	}
	st := api.Status{
		Version:    version.Version,
		State:      api.StateDown,
		Busy:       e.busy,
		Routes:     []string{},
		Peers:      []api.PeerStatus{},
		Filter:     filterStatus(cfg.Filter),
		MTU:        cfg.MTU,
		Role:       string(cfg.Role),
		Transport:  transportName(cfg),
		Warning:    e.warning,
		FullTunnel: cfg.FullTunnel(),
		KillSwitch: cfg.KillSwitch,
		DNS:        []string{},
		Lock:       lock,
		LockError:  lockError,
	}
	for _, server := range cfg.Servers() {
		st.DNS = append(st.DNS, server.String())
	}
	if e.public.IsZero() {
		st.PublicKey = ""
	} else {
		st.PublicKey = e.public.String()
	}
	if cfg.Address.IsValid() {
		st.Address = cfg.Address.String()
	}
	if cfg.SecondAddress.Is4() {
		st.Address4 = cfg.SecondAddress.String()
	} else if cfg.SecondAddress.IsValid() {
		st.Address6 = cfg.SecondAddress.String()
	}
	for _, route := range cfg.Routes {
		st.Routes = append(st.Routes, route.String())
	}
	if e.lastErr != nil {
		st.Error = e.lastErr.Error()
	}
	e.mu.Unlock() // asking the transport can take a moment

	// The adapter is down: the peers are those of config.json, and the
	// transport says nothing of them.
	if dev == nil || tr == nil {
		if !cfg.NoTransport() {
			st.Peers = peerStatuses(cfg, nil, time.Now())
		}
		return st
	}
	// When the transport stopped by itself, the adapter is gone with it,
	// whether or not the engine took the rest down yet. The status says so
	// from the first moment.
	live := tr.Status()
	// With no transport there is no port and no peer: the role, the port
	// and the peers of the file are not used (M-Fixing, section 2.1).
	switch {
	case cfg.OverSSH():
		st.TCPPort = int(live.Port)
	case !cfg.NoTransport():
		st.UDPPort = int(live.Port)
	}
	if !cfg.NoTransport() {
		st.Peers = peerStatuses(cfg, live.Peers, time.Now())
	}
	if stopped(tr) {
		if live.Err != nil {
			st.Error = "the transport stopped by itself: " + live.Err.Error()
		}
		return st
	}
	st.State = api.StateUp
	st.Adapter = e.adapter
	return st
}

// Up brings the adapter up and saves that it should be up. When it is up
// already, nothing changes. ctx says how long to wait for Windows.
func (e *Engine) Up(ctx context.Context) error {
	e.log.Printf("up: asked %s", asker(ctx))
	_, err := e.up(ctx, e.apiRetry)
	return err
}

// Down takes the adapter away and saves in config.json that it should be
// down: an administrator asked to leave the tunnel. In a full tunnel the
// network lock goes with it, whatever the kill switch says. When the
// adapter is down already, the setting and the lock are made sure of.
func (e *Engine) Down(ctx context.Context) error {
	_, err := e.down(ctx, true)
	return err
}

// down takes the adapter away. leaving says who asked.
//
// An administrator leaves the tunnel (Down). A CX program with the word
// "tunnel" does not: its "down" is what a server that dies is. While the
// kill switch holds the network lock, the lock stays, and config.json
// still says that the tunnel should be up, so that the lock also stays
// when the server starts again. Nothing leaves the machine until the
// tunnel is up again, or an administrator asks "down" or turns the kill
// switch off (CXT-06 of the security review). stays says that this is so.
func (e *Engine) down(ctx context.Context, leaving bool) (stays bool, err error) {
	e.log.Printf("down: asked %s", asker(ctx))
	e.stopUp()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	e.mu.Lock()
	stays = !leaving && e.locked && e.cfg.KillSwitch
	e.mu.Unlock()
	err = e.takeDown(leaving)
	if stays {
		e.log.Printf("down: the network lock stays, as the kill switch says: only an " +
			"administrator leaves the tunnel")
	} else if serr := e.opts.Store.SetUp(false); serr != nil {
		err = errors.Join(err,
			fmt.Errorf("saving that the adapter should be down: %w", serr))
	}
	e.setResult(e.config(), nil, nil, nil, err)
	if err != nil {
		e.log.Printf("down: %v", err)
	}
	return stays, err
}

// up applies and saves the change requested through the API.
func (e *Engine) up(ctx context.Context, policy retryPolicy) (
	tun.Device, error) {
	// An "up" that runs ends before this one. That is wanted for the one
	// of the start, which can wait for minutes after a boot. An "up" of
	// an older request ends too, and answers "context canceled" while
	// this one brings the adapter up, which is what both asked for. R2
	// left it so: the newer request has the whole time of the CLI, which
	// matters most when Windows fails and the tries are many.
	e.stopUp()
	e.opMu.Lock()
	defer e.opMu.Unlock()

	ctx, stop := e.beginUp(ctx)
	defer stop()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// A transport that stopped by itself took the adapter with it. What
	// the engine keeps of it goes, and the adapter is made again below.
	if tr := e.transport(); tr != nil && stopped(tr) {
		if err := e.takeDown(false); err != nil {
			e.log.Printf("up: taking the rest of an adapter whose "+
				"transport stopped by itself: %v", err)
		}
	}

	running := e.device()
	cfg, err := e.opts.Store.Load()
	if err != nil {
		applied := state.Config{}
		if running != nil {
			applied = e.config()
		}
		e.setResult(applied, running, e.filter(), e.transport(), err)
		return nil, err
	}
	// The file is read: from here the status shows what it holds, also
	// when the adapter does not come up.
	e.mu.Lock()
	e.unread = false
	e.mu.Unlock()
	// The setting is saved first: when the adapter comes up and the save
	// would fail after it, nobody would know that it should be up after
	// a reboot.
	wasUp := cfg.Up
	if err := e.opts.Store.SetUp(true); err != nil {
		err = fmt.Errorf("saving that the adapter should be up: %w", err)
		if running != nil {
			cfg = e.config()
		}
		e.setResult(cfg, running, e.filter(), e.transport(), err)
		return nil, err
	}

	if running == nil {
		var (
			dev tun.Device
			flt *filter.Device
			tr  transport.Transport
		)
		dev, flt, tr, err = e.retry(ctx, policy, cfg)
		if err != nil {
			// What was made is gone again, and the setting is as
			// it was, unless it said "up" already.
			if !wasUp {
				if rerr := e.opts.Store.SetUp(false); rerr != nil {
					err = errors.Join(err, fmt.Errorf(
						"restoring that the adapter should be down: %w", rerr))
				}
			}
			e.setResult(cfg, nil, nil, nil, err)
			e.log.Printf("up: %v", err)
			return nil, err
		}
		e.log.Printf("up: the adapter %q is up (address %s, routes %v, mtu %d)",
			e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
		e.cameUp(dev, flt, tr, cfg)
		return dev, nil
	}

	// The adapter is up already. It keeps the address, the routes and
	// the MTU it was made with: a changed config.json is used after
	// "down" and "up" (docs/BUILD.md). So status goes on showing that
	// config, and the log says when the file changed.
	applied := e.keepResult()
	if !sameNetwork(applied, cfg) {
		e.log.Printf("up: the adapter %q is up already, with the address "+
			"%s, the routes %v and mtu %d. config.json says something "+
			"else now; \"down\" and \"up\" apply it",
			e.adapter, applied.Address, applied.Routes, applied.MTU)
	}
	if applied.Role != cfg.Role || applied.Port != cfg.Port ||
		applied.Transport != cfg.Transport ||
		!slices.Equal(applied.Peers, cfg.Peers) {
		e.log.Printf("up: the adapter %q is up already with the peers, the "+
			"role, the port and the transport it was given. config.json has "+
			"others now; \"down\" and \"up\" apply them", e.adapter)
	}
	if applied.Filter.Default != cfg.Filter.Default ||
		!slices.Equal(applied.Filter.Allow, cfg.Filter.Allow) ||
		!slices.Equal(applied.Filter.Deny, cfg.Filter.Deny) {
		e.log.Printf("up: the adapter %q is up already with the lists it was "+
			"given. config.json has others now; \"down\" and \"up\" apply "+
			"them", e.adapter)
	}
	return running, nil
}

func (e *Engine) beginUp(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.cancelUp, e.busy = cancel, true
	e.mu.Unlock()
	return ctx, func() {
		cancel()
		e.setBusy(false)
	}
}

// retry makes the adapter, and tries it again while Windows does not let
// it through yet. When ctx ends, the error says that too: an "up" that
// was ended on purpose is not a failure of the adapter.
func (e *Engine) retry(ctx context.Context, policy retryPolicy,
	cfg state.Config) (tun.Device, *filter.Device, transport.Transport,
	error) {
	begin := time.Now()
	wait := policy.min
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		dev, flt, tr, err := e.makeAdapter(ctx, cfg)
		if err == nil {
			return dev, flt, tr, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, nil, nil, errors.Join(err, cerr)
		}
		// A peer with the public key of this machine is as wrong the next
		// second as it is now, and so are a UDP port that another program
		// has and a private key that cannot be read: the server never
		// replaces a key that is there. So is a network lock that cannot
		// be put on: trying it again would put the rules on and off for
		// minutes. After a boot, the engine would otherwise try for
		// minutes before it says so.
		var port *transport.PortError
		if e.permanent(err) || errors.As(err, &port) || errors.Is(err, errLock) ||
			errors.Is(err, errNoHub) || errors.Is(err, state.ErrInvalid) ||
			errors.Is(err, errPrivateKey) ||
			time.Since(begin) >= policy.budget {
			return nil, nil, nil, err
		}
		e.log.Printf("up: %v; trying again in %v", err, wait)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, nil, errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		wait = min(2*wait, policy.max)
	}
}

// errPrivateKey marks the error of a private key that cannot be read. Trying
// again cannot change it: the server never replaces a key that is there, and
// an administrator decides (state.Store.Private).
var errPrivateKey = errors.New("reading the private key")

// makeAdapter makes the adapter, puts the filter around it, sets its
// address and routes, and starts its transport with the peers of cfg. In a
// full tunnel the way to the hub is found and the network lock goes on
// first, before the adapter. When any part fails, or ctx ends while it
// runs, the adapter is gone again before the error is returned.
func (e *Engine) makeAdapter(ctx context.Context, cfg state.Config) (
	tun.Device, *filter.Device, transport.Transport, error) {
	// With no transport there is no key, and no transport is made before
	// the adapter: the stack behind the adapter is made after it (below),
	// as it is given the adapter.
	var tr transport.Transport
	if !cfg.NoTransport() {
		var err error
		if tr, err = e.makeTransport(cfg); err != nil {
			return nil, nil, nil, err
		}
	}
	pin, outside := pinned{}, []netip.Addr(nil)
	if cfg.FullTunnel() {
		if !cfg.NoTransport() {
			// The way to the hub is found now, and kept outside the tunnel:
			// after the routes, the name of the hub would be looked up
			// through a tunnel that is not made yet.
			var found error
			if pin, outside, found = e.wayTo(ctx, cfg, cfg.KillSwitch); found != nil {
				found = fmt.Errorf("%w: the tunnel cannot be made to the hub "+
					"with a route to everything", found)
				return nil, nil, nil, errors.Join(found, tr.Close())
			}
		}
		// The lock goes on before the adapter is made. Windows answers a
		// new adapter with traffic of its own, and for a moment it went by
		// the machine's own way to the internet (R6). There is no tunnel
		// yet, so there is no rule for it: nothing goes through, but for
		// the program's connection to the hub, and with no transport for
		// the program itself, to everything (M-Fixing, section 2.5). The
		// rules are made anew with the rule for the adapter before its
		// routes.
		if err := e.lockOn(cfg, nil, pin.at); err != nil {
			return nil, nil, nil, errors.Join(err, closeUnstarted(nil, tr),
				e.releaseUnlessStaying(cfg))
		}
	}
	dev, err := e.opts.Open(e.adapter, cfg.MTU)
	if err != nil {
		err = fmt.Errorf("making the adapter: %w", err)
		return nil, nil, nil, errors.Join(err, closeUnstarted(nil, tr),
			e.releaseUnlessStaying(cfg))
	}
	// The filter goes around the adapter, with the lists of cfg. From
	// here on it is what the transport gets, and never the adapter itself:
	// no packet from the adapter to the transport skips the lists
	// (playbook, section 5.1). The address and the routes go on the
	// adapter itself: the network configuration asks it for what it is.
	flt, err := filter.New(dev, cfg.Filter.Rules())
	if err != nil {
		err = fmt.Errorf("making the filter: %w", err)
		return nil, nil, nil, errors.Join(err, closeUnstarted(dev, tr),
			e.releaseUnlessStaying(cfg))
	}
	network, given := networkOf(cfg), []transport.Peer(nil)
	if !cfg.NoTransport() {
		given = transportPeers(cfg, cfg.Peers)
	}
	// The DNS servers of the adapter are those of the file, and in
	// full-tunnel mode with none there, the defaults.
	network.DNS = cfg.Servers()
	var toWireGuard tun.Device = flt
	var fwd *forward.Device
	switch {
	case cfg.NoTransport():
		// Nothing is behind the adapter but the program: its stack takes
		// the place of the transport (none.go). The sockets of the stack
		// are bound to the network card, and pass the routes of the
		// adapter over when they look for the way out.
		var err error
		if tr, err = e.opts.None(netcfg.TunnelID(dev), e.stackOptions(cfg)); err != nil {
			err = fmt.Errorf("making the stack behind the adapter: %w", err)
			return nil, nil, nil, errors.Join(err, closeUnstarted(dev, nil),
				e.releaseUnlessStaying(cfg))
		}
	case isHub(cfg):
		// A hub gives its clients the way to the internet (M6): what is
		// not for the hub itself, or for another machine of the tunnel,
		// goes on from here. The device sits above the lists, which say
		// of a forwarded packet what they say of one of the hub itself.
		// The routes of a hub are the networks of the tunnel: config.json
		// refuses a default route on a hub. What a client sends there is
		// for another machine of the tunnel, and does not go on (S6-01).
		fwd, err = forward.New(flt, forward.Options{
			Local: cfg.Addresses(), Tunnel: cfg.Routes, MTU: uint32(cfg.MTU),
			Routes: e.opts.Routes6, Logf: e.log.Printf})
		if err != nil {
			err = fmt.Errorf("making the way to the internet for the "+
				"clients: %w", err)
			return nil, nil, nil, errors.Join(err, closeUnstarted(dev, tr))
		}
		toWireGuard = fwd
	case cfg.FullTunnel():
		network.Outside = outside
		given = transportPeers(cfg, mustNotMove(cfg.Peers, pin))
	}
	if cfg.FullTunnel() {
		// The rules of the lock are made anew with the tunnel, before the
		// routes: from the first route to everything, nothing goes around
		// the tunnel. A lock that is not as asked fails the "up": all
		// traffic would go through the tunnel by the routes, and nothing
		// would stop what goes around it.
		if err := e.lockOn(cfg, dev, pin.at); err != nil {
			return nil, nil, nil, errors.Join(err, closeUnstarted(dev, tr),
				e.releaseUnlessStaying(cfg))
		}
	}
	if err := e.opts.Network.Apply(ctx, dev, network); err != nil {
		// The transport did not start, so the adapter is still the one
		// of the engine to close.
		err = fmt.Errorf("setting the address, the routes and the DNS "+
			"servers: %w", err)
		err = errors.Join(err, closeUnstarted(dev, tr),
			e.releaseUnlessStaying(cfg))
		return nil, nil, nil, err
	}
	if err := tr.Start(toWireGuard); err != nil {
		// However Start ended, the transport closes the adapter, with
		// what is above it (see the Transport interface). Close gives
		// back its copy of the private key too.
		err = fmt.Errorf("starting the transport: %w", err)
		if cerr := tr.Close(); cerr != nil {
			err = errors.Join(err,
				fmt.Errorf("closing the transport after that: %w", cerr))
		}
		return nil, nil, nil, errors.Join(err, e.releaseUnlessStaying(cfg))
	}
	if err := tr.SetPeers(ctx, given); err != nil {
		err = fmt.Errorf("giving the peers to the transport: %w", err)
		return nil, nil, nil, errors.Join(err,
			takeAway(dev, cfg, tr, e.opts.Network, true, fwd),
			e.releaseUnlessStaying(cfg))
	}
	e.mu.Lock()
	e.fwd, e.pin = fwd, pin
	e.mu.Unlock()
	return dev, flt, tr, nil
}

// closeUnstarted closes an adapter whose transport did not start, and
// that transport. Either may be nil: with no transport the adapter is
// closed here alone.
func closeUnstarted(dev tun.Device, tr transport.Transport) error {
	var errs []error
	if dev != nil {
		errs = append(errs, dev.Close()) // removes the adapter
	}
	if tr != nil {
		if terr := tr.Close(); terr != nil {
			errs = append(errs, fmt.Errorf("closing the transport after that: %w", terr))
		}
	}
	return errors.Join(errs...)
}

// makeTransport reads the private key of this machine and makes the
// transport that config.json names for cfg: WireGuard, or SSH. With no
// transport it is not asked for: then no key is read.
func (e *Engine) makeTransport(cfg state.Config) (transport.Transport, error) {
	private, err := e.opts.Store.Private()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPrivateKey, err)
	}
	if err := ownKeyError(cfg, private.Public()); err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.public = private.Public()
	e.mu.Unlock()
	maker := e.opts.Transport
	if cfg.OverSSH() {
		maker = e.opts.SSH
	}
	tr, err := maker(private, portOf(cfg))
	// From here on the transport has the only copy of the key, and it
	// clears that when it closes.
	private.Clear()
	if err != nil {
		return nil, fmt.Errorf("making the transport: %w", err)
	}
	return tr, nil
}

// stackOptions is what the stack behind the adapter is given for cfg: the
// addresses of the machine in the adapter, and as what is not sent on to
// the network of the adapter, and not the routes of the file. Under
// capture those have the route to everything, and nothing would go on
// (M-Fixing, section 2.2).
func (e *Engine) stackOptions(cfg state.Config) forward.Options {
	return forward.Options{
		Local: cfg.Addresses(), Tunnel: cfg.AdapterNetworks(), MTU: uint32(cfg.MTU),
		Routes: e.opts.Routes6, Logf: e.log.Printf}
}

// releaseUnlessStaying takes the lock off after an "up" that failed, when
// the kill switch is off. With it on the rules stay, as they would after a
// crash: nothing leaves the machine until the tunnel is up.
//
// The caller has opMu.
func (e *Engine) releaseUnlessStaying(cfg state.Config) error {
	e.mu.Lock()
	locked := e.locked
	e.mu.Unlock()
	if locked && !cfg.KillSwitch {
		return e.release()
	}
	return nil
}

// takeAway takes the adapter away: the address and the routes off, then
// the transport stopped. The adapter is gone when it returns, whatever
// went wrong; the errors say what did not go as it should.
//
// The transport closes the adapter when it closes, however it stopped (see
// the Transport interface), so the adapter is not closed here again: the
// channel adapter of WireGuard's own tests does not survive that. It is
// closed only when the transport failed to. The forwarder of a hub (fwd)
// is closed by the transport too, and again here when it was not: its
// closing can be asked for twice.
//
// reset says whether the address and the routes are taken off first. They
// are not when the adapter is gone already: the transport stopped by
// itself, and WireGuard closed it with it.
func takeAway(dev tun.Device, cfg state.Config, tr transport.Transport,
	network NetworkConfigurer, reset bool, fwd *forward.Device) error {
	var errs []error
	if reset {
		if err := network.Reset(dev, networkOf(cfg)); err != nil {
			errs = append(errs,
				fmt.Errorf("taking the address and the routes off: %w", err))
		}
	}
	if err := tr.Close(); err != nil {
		err = fmt.Errorf("stopping the transport: %w", err)
		// An adapter must not stay because the transport could not close
		// it.
		if cerr := dev.Close(); cerr != nil {
			err = errors.Join(err,
				fmt.Errorf("closing the adapter after that: %w", cerr))
		}
		errs = append(errs, err)
	}
	if fwd != nil {
		if err := fwd.Close(); err != nil {
			errs = append(errs, fmt.Errorf("ending the way to the internet: %w", err))
		}
	}
	return errors.Join(errs...)
}

// takeDown takes the adapter away without changing the setting in
// config.json, and ends the network lock as the kill switch says.
//
// leaving says that the user asked to leave the tunnel ("down"): then the
// lock goes whatever the kill switch says. Otherwise the lock goes only
// with the kill switch off: on, it stays until the tunnel is up again, and
// nothing leaves the machine in between.
//
// The caller has opMu.
func (e *Engine) takeDown(leaving bool) error {
	e.mu.Lock()
	dev, cfg, tr, fwd := e.dev, e.cfg, e.tr, e.fwd
	locked := e.locked
	// The lock goes after the routes: nothing goes around the tunnel
	// while they are still on the adapter. Without an adapter there are
	// no routes, and the lock is still as the kill switch left it.
	keep := locked && !leaving && cfg.KillSwitch
	// The hub as it was found goes with the lock. It stays while a lock
	// that stays is on: the next "up" finds the hub by it, as the name
	// cannot be looked up under the lock (S6-13).
	pin := pinned{}
	if keep {
		pin = e.pin
	}
	e.dev, e.flt, e.fwd, e.tr, e.warning, e.pin = nil, nil, nil, nil, "", pin
	e.mu.Unlock()
	if dev == nil {
		if locked && !keep {
			return e.release()
		}
		return nil
	}
	err := takeAway(dev, cfg, tr, e.opts.Network, !stopped(tr), fwd)
	// The rule of the tunnel goes with the adapter (S4-12).
	err = errors.Join(err, e.tunnelRuleAway())
	if locked && !keep {
		err = errors.Join(err, e.release())
	}
	return err
}

// release takes the network lock off and gives what went wrong with it.
//
// The caller has opMu.
func (e *Engine) release() error {
	e.lockOff()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lockErr != "" {
		return errors.New(e.lockErr)
	}
	return nil
}

// stopAdapter takes the adapter away when the server stops.
func (e *Engine) stopAdapter() {
	e.stopUp()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	// The kill switch on keeps the lock: nothing leaves the machine until
	// the server is back and the tunnel is up.
	if err := e.takeDown(false); err != nil {
		e.log.Printf("taking the adapter down when the server stopped: %v", err)
	}
	e.mu.Lock()
	e.cfg, e.dev, e.flt, e.lastErr, e.tr = state.Config{}, nil, nil, nil, nil
	e.fwd, e.pin, e.public, e.warning = nil, pinned{}, key.Key{}, ""
	e.mu.Unlock()
}

// firewallRule makes the firewall say what it needs at a start, while the
// adapter is not up: no rule of the tunnel (S4-12), and no rule of a hub
// when this machine is not a hub. So a rule does not stay after a hub is
// made a client, and a client is not left with a port that another program
// could listen on. A hub's rule is made after its adapter came up, so that
// a port is not opened for a hub that cannot listen; with the tunnel up at
// the start both rules are made then, and nothing is asked now. What goes
// wrong is a warning: it is tried again at the next start or "up". The
// caller has opMu.
func (e *Engine) firewallRule(cfg state.Config, tunnelDown bool) {
	var errs []error
	if tunnelDown {
		errs = append(errs, e.tunnelRuleAway())
	}
	if !isHub(cfg) {
		errs = append(errs, e.hubRule(cfg))
	}
	e.warnOf(errs...)
}

// isHub says whether cfg makes this machine a hub of a tunnel between
// machines. With no transport the role of the file is not asked of
// anything (M-Fixing, section 2.1): there is no hub, and no port is opened.
func isHub(cfg state.Config) bool {
	return cfg.Role == state.RoleHub && !cfg.NoTransport()
}

// tunnelRule makes the rule that lets what the filter passed come in on the
// adapter (R2-02). Without it nothing comes in on the adapter of the tunnel
// on a default Windows, whatever the lists say. The caller has opMu.
func (e *Engine) tunnelRule() error {
	if e.opts.Firewall == nil {
		return nil
	}
	if err := e.opts.Firewall.AllowTunnel(e.adapter); err != nil {
		return fmt.Errorf("the firewall rule for the tunnel adapter %q could "+
			"not be made: %w", e.adapter, err)
	}
	return nil
}

// tunnelRuleAway takes the rule of the tunnel away: the adapter it is for
// goes, or is not there. A rule that stays would be for whatever is made
// with the name of the adapter (S4-12). What goes wrong is said, and tried
// again at the next start or "up". The caller has opMu.
func (e *Engine) tunnelRuleAway() error {
	if e.opts.Firewall == nil {
		return nil
	}
	if err := e.opts.Firewall.RemoveTunnelRule(); err != nil {
		return fmt.Errorf("the firewall rule of the tunnel could not be "+
			"taken away: %w", err)
	}
	return nil
}

// hubRule makes the firewall say what cfg needs for a hub: the port of a
// hub open, as UDP or, with the transport on SSH, as TCP, and no rule of
// ours when this machine is not a hub. The caller has opMu.
func (e *Engine) hubRule(cfg state.Config) error {
	if e.opts.Firewall == nil {
		return nil
	}
	if isHub(cfg) {
		port := uint16(cfg.Port)
		allow, kind := e.opts.Firewall.AllowHub, "UDP"
		if cfg.OverSSH() {
			allow, kind = e.opts.Firewall.AllowHubTCP, "TCP"
		}
		if err := allow(port); err != nil {
			return fmt.Errorf("the firewall rule for the %s port %d of the hub "+
				"could not be made: %w", kind, port, err)
		}
		return nil
	}
	if err := e.opts.Firewall.RemoveRule(); err != nil {
		return fmt.Errorf("the firewall rule of a hub could not be taken away: %w", err)
	}
	return nil
}

// warnOf keeps what went wrong of the firewall without keeping the adapter
// from coming up: "status" carries it as a warning, and the log says it. It
// is tried again at the next start or "up". Nothing of it, and there is no
// warning. The caller has opMu.
func (e *Engine) warnOf(errs ...error) {
	var said []string
	for _, err := range errs {
		if err != nil {
			said = append(said, err.Error())
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.warning = strings.Join(said, "; ")
	if len(said) > 0 {
		// Said here: nobody else sees that it went wrong, the adapter being
		// up all the same.
		e.log.Print(e.warning)
	}
}

// parts is the adapter, the filter around it, the config it was made with,
// and its transport.
func (e *Engine) parts() (tun.Device, *filter.Device, state.Config,
	transport.Transport) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dev, e.flt, e.cfg, e.tr
}

// config is the last config that was read.
func (e *Engine) config() state.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

// device is the adapter, or nil when it is down.
func (e *Engine) device() tun.Device {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dev
}

// filter is the filter around the adapter, or nil when it is down.
func (e *Engine) filter() *filter.Device {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.flt
}

// transport is the transport of the adapter, or nil when it is down.
func (e *Engine) transport() transport.Transport {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tr
}

// upSince is when the adapter came up last.
func (e *Engine) upSince() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.upAt
}

// stopUp ends an "up" that runs. "down" and the stop of the server call
// it, so that they do not wait for the minutes of a boot.
func (e *Engine) stopUp() {
	e.mu.Lock()
	cancel := e.cancelUp
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// setBusy says whether an "up" or a "down" runs.
func (e *Engine) setBusy(busy bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.busy = busy
	if !busy {
		e.cancelUp = nil
	}
}

// setResult keeps what "status" says after the adapter came up or went
// away.
func (e *Engine) setResult(cfg state.Config, dev tun.Device,
	flt *filter.Device, tr transport.Transport, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg, e.dev, e.flt, e.tr, e.lastErr = cfg, dev, flt, tr, err
	if dev == nil {
		e.fwd, e.pin = nil, pinned{}
	}
}

// keepResult keeps the config and the adapter that "status" shows, and
// clears the last error: the "up" went well. It returns the config.
func (e *Engine) keepResult() state.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastErr = nil
	return e.cfg
}

// stopped says whether the transport stopped by itself.
func stopped(tr transport.Transport) bool {
	select {
	case <-tr.Done():
		return true
	default:
		return false
	}
}

// sameNetwork says whether two configs give the adapter the same
// addresses, routes and MTU. The routes are normalized when they are read
// (sorted and without doubles), so they compare as slices.
// transportName is the transport of a config as "status" names it. A
// config that could not be read has none, as it has no role. One of an
// older version, which names none in its file, has WireGuard.
func transportName(cfg state.Config) string {
	switch {
	case cfg.OverSSH():
		return string(state.TransportSSH)
	case cfg.Role == "":
		return ""
	case cfg.NoTransport():
		return string(state.TransportNone)
	}
	return string(state.TransportWireGuard)
}

func sameNetwork(a, b state.Config) bool {
	return a.Address == b.Address && a.SecondAddress == b.SecondAddress &&
		a.MTU == b.MTU && slices.Equal(a.Routes, b.Routes)
}

// mustNotMove gives the peers as the transport gets them in a full tunnel:
// with the endpoint of the hub as it was found. There is one peer, and it
// is the hub (state.ValidatePeers), so none can have moved; if one did,
// it is not given an endpoint it could be looked up for.
func mustNotMove(peers []state.Peer, pin pinned) []state.Peer {
	given, _ := asPinned(peers, pin)
	return given
}

// networkOf is the part of the config that goes on the adapter.
func networkOf(cfg state.Config) netcfg.Config {
	network := netcfg.Config{
		Address: netip.PrefixFrom(cfg.Address, cfg.Address.BitLen()),
		Routes:  cfg.Routes,
		MTU:     uint32(cfg.MTU),
	}
	if cfg.SecondAddress.IsValid() {
		network.SecondAddress = netip.PrefixFrom(cfg.SecondAddress,
			cfg.SecondAddress.BitLen())
	}
	return network
}
