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

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// StateStore is what the engine needs from the state folder.
type StateStore interface {
	// Load reads config.json.
	Load() (state.Config, error)
	// SetUp saves whether the adapter should be up.
	SetUp(up bool) error
	// SetKillSwitch saves the kill switch of config.json (M6).
	SetKillSwitch(on bool) error
	// SetFilter saves the lists of config.json.
	SetFilter(f state.Filter) error
	// SetRoutes saves the routes of config.json (capture.go, part 5).
	SetRoutes(routes []netip.Prefix) error
	// SetCX saves the CX instances of config.json. Like the setters
	// before it, it is the one change that the server makes to a config
	// that exists.
	SetCX(instances []state.CXInstance) error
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
// Apply ends at once when its context ends. Gone takes away what does not go
// with an adapter that is closed without Reset; dev is nil for the adapter
// of a server before this one.
type NetworkConfigurer interface {
	Apply(ctx context.Context, dev tun.Device, cfg netcfg.Config) error
	Reset(dev tun.Device, cfg netcfg.Config) error
	Gone(dev tun.Device) error
}

// Firewall keeps the rules of tuntap right in the firewall of the machine.
// One is the rule of the adapter (R2-02): Windows Firewall lets nothing
// come in on the adapter that has no rule. The engine makes it after the
// adapter came up, and takes it away when the adapter goes (S4-12). The
// other is the rule of a hub's port, which a program of before M-Fixing,
// part 6, made for the tunnel between machines: the engine has it taken
// away at every start, as it had it away on a machine that was no hub.
// On Windows it is svc.Firewall; on other systems the adapter needs no
// rule.
type Firewall interface {
	// RemoveRule takes the rule of a hub's port away, which a program of
	// before made.
	RemoveRule() error
	// AllowTunnel makes the rule that lets what arrives on the adapter come
	// in. What arrives there has passed the filter.
	AllowTunnel(adapter string) error
	// RemoveTunnelRule takes the rule of the adapter away.
	RemoveTunnelRule() error
}

// Options says what the engine uses.
type Options struct {
	// Store keeps config.json. It must not be nil.
	Store StateStore
	// Open makes the adapter. nil is device.Open.
	Open func(name string, mtu int) (tun.Device, error)
	// Network sets the address and the routes. nil is
	// netcfg.Configurer{}.
	Network NetworkConfigurer
	// Stack makes what stands behind the adapter. nil is the stack of the
	// program itself (stack.go), with its sockets bound to the network
	// card, which logs to Logger.
	Stack StackMaker
	// Firewall makes the rule of the adapter when it came up, and takes
	// the rule of a hub's port away, which a program of before made. nil
	// is none.
	Firewall Firewall
	// Lock puts the network lock on and off in full-tunnel mode (M6).
	// nil is lock.Locker{}.
	Lock LockController
	// Routes6 gives the networks of IPv6 that the machine has a route to:
	// what a program sends there goes on without a way to the IPv6
	// internet (package forward). nil is netcfg.Routes6.
	Routes6 func() ([]netip.Prefix, error)
	// Local makes what keeps the routes of the local networks on the
	// adapter under capture (M-Fixing, part 5, section 2.4). It is asked
	// with the adapter, at every "up" under capture. nil is
	// netcfg.NewLocalRoutes.
	Local func(tunnel uint64) netcfg.LocalRouter
	// Logger is where the engine logs. nil is log.Default().
	Logger *log.Logger
	// AdapterName is the name of the adapter. "" is device.Name.
	AdapterName string
	// CX says what the engine gives the CX manager (playbook, M4). The
	// zero value is none: the manager is there, and an instance says that
	// it cannot be started.
	CX CXOptions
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
// the engine brings it up again on its own when the stack behind it
// stopped by itself. A stack that stops right after it started would
// otherwise be started again until the server stops. "up" through the API
// brings the adapter up at any time.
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

// Engine owns the adapter and what stands behind it, and answers the API.
// It is the backend of api.Server.
//
// Two mutexes: opMu has one change of the adapter at a time (an "up" or a
// "down"), and mu keeps the status consistent. Status only takes mu, so it
// answers also while an "up" waits for Windows.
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
	// watchers counts the goroutines that wait for the stack to stop.
	// Run returns only when they ended (rule C3).
	watchers sync.WaitGroup

	mu sync.Mutex
	// cfg is the last config that was read. While the adapter is up it
	// is the one the adapter was made with. Zero when none could be.
	cfg state.Config
	// dev is the adapter, flt the filter around it, and stack what stands
	// behind it; all nil when the adapter is down. The stack has flt and
	// never dev (playbook, section 5.1).
	dev   tun.Device
	flt   *filter.Device
	stack Stack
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
	busy      bool
	lastErr   error
	// unread says that config.json could not be read at the start, so
	// that Status reads it again (reread), until it can: an administrator
	// corrects config.json while the server runs.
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

	// What was decided of the connections that are open (decide.go, part
	// 3): the question of each, what was answered and by whom, and how
	// many open connections one connection of the table has (a ping of
	// the same ends is several connections of the stack, and one of the
	// table). decidedMu is its own: the stack asks while the packets are
	// read, and the mutex of the engine is not taken for that.
	decidedMu sync.Mutex
	decided   map[uint64]*live
	tuples    map[connKey]int
	// What the log of the questions said last, and how many there were
	// since (sections 4.4 and 4.5: at most once a second).
	askLogMu  sync.Mutex
	askCount  int
	askSaidAt time.Time

	// locals keeps the routes of the local networks on the adapter under
	// capture (capture.go, part 5, section 2.4): nil when the adapter is
	// down or the capture is off. It has opMu over its own making.
	locals netcfg.LocalRouter
	// localsLeft is the routes of the local networks that the last one
	// could not take off: the next one takes them over (localsStart).
	localsLeft []netip.Prefix

	// Open ports of CX programs (ports.go, part 4, section 5.3).
	// nextOpening numbers the openings of a port (openPort.id).
	portsMu     sync.Mutex
	ports       map[portKey]openPort
	nextOpening uint64
	// checkListener and checkTCPPeer check loopback port ownership for an
	// instance (section 5.1). nil uses e.cx.OwnsListener / e.cx.OwnsTCPPeer.
	checkListener func(instance string, procID uint64, proto string, port uint16) (bool, error)
	checkTCPPeer  func(instance string, procID uint64, ownPort, clientPort uint16) (bool, error)
	// owners is what is remembered for a moment of whose port it is, for the
	// datagrams of the flows of UDP (owner.go). It has its own mutex.
	owners owners

	// atVerdict is asked between the answer to a question and the moment at
	// which the connection is in the table of what was decided (decide): a
	// test changes the lists there. nil outside of the tests.
	atVerdict func(forward.Question)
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
	if opts.Routes6 == nil {
		opts.Routes6 = netcfg.Routes6
	}
	if opts.Local == nil {
		opts.Local = netcfg.NewLocalRoutes
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.Stack == nil {
		opts.Stack = newStack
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
	}
	cx, err := cxmgr.New(cxmgr.Options{
		Program:  opts.CX.Program,
		Programs: opts.CX.Programs,
		Files:    cxFiles{opts.Store},
		System:   opts.CX.System,
		// What a program asks is done here, by what does it for the CLI
		// (cxcontrol.go).
		Control: e.control,
		// What a CX process had ends as soon as it does: its open ports,
		// and the flows of UDP that were given to it (ports.go).
		OnEnd:  e.processEnded,
		Logger: opts.Logger,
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
	// What the CX programs are told of the adapter is looked at from time
	// to time, outside the packet path (rule C2). The goroutine ends with
	// ctx too.
	e.watchers.Add(1)
	go e.watchEvents(ctx)

	e.opMu.Lock()
	loaded, loadErr := e.opts.Store.Load()
	if loadErr != nil {
		loaded = state.Config{} // what Load gave with the error is not used
	}
	e.mu.Lock()
	e.cfg, e.lastErr = loaded, loadErr
	e.unread = loadErr != nil
	e.mu.Unlock()
	e.sayLeftOut(loaded)

	// The rule of a hub's port, which a program of before M-Fixing, part
	// 6, made, is taken away before the API answers, at every start: no
	// port stays open with nothing behind it. And with the adapter down,
	// the rule of the adapter goes too: it is for an adapter that is not
	// there, and one that a server which died left is not left to match
	// one that is made with the name (S4-12).
	e.firewallRule(loadErr != nil || !loaded.Up)

	e.takeLeftAway(loaded, loadErr)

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
		e.opMu.Unlock()
		close(started)
		if loadErr != nil {
			e.log.Printf("config.json cannot be used, so the adapter stays down: %v", loadErr)
		} else {
			e.log.Printf("the adapter is down, as config.json says")
		}
	}

	// The CX instances are outside the packet path (rule C2): they need
	// nothing of the adapter, and start while it may still wait for
	// Windows after a boot.
	e.giveCX(loaded.CX.Instances)

	err := api.NewServer(e, e.log.Printf).Serve(ctx, ln)

	// The API is closed, so no request comes any more. The CX instances
	// stop next, while the adapter is still there for them to end, and
	// the adapter goes last. The setting in config.json stays as it is.
	cancel() // also when the listener failed: it ends an "up" of the start
	<-started
	err = errors.Join(err, e.stopCX())
	e.stopAdapter()
	// The watchers end once the adapter is gone.
	e.watchers.Wait()
	return err
}

// takeLeftAway takes away what a server that died left in the system, before
// the adapter is made: the DNS servers of its adapter, and the rules of the
// lock when this server does not put them on itself.
//
// That is so when the adapter stays down, as config.json says. Then the lock
// is off, whatever the kill switch says: it keeps the lock only while the
// adapter should be up (R6-R01). And it is so when there is no route to
// everything: a server that died in "capture off" left the rules on. With a
// config.json that cannot be read the rules stay.
//
// The caller has opMu.
func (e *Engine) takeLeftAway(cfg state.Config, loadErr error) {
	if e.device() != nil {
		return // an "up" that came before the start of the server
	}
	if err := e.opts.Network.Gone(nil); err != nil {
		e.log.Printf("what the adapter of a server before this one left: %v", err)
	}
	switch {
	case loadErr != nil, cfg.Up && cfg.FullTunnel():
	case cfg.FullTunnel():
		e.lockOff()
	default:
		what, err := inTime(e.opts.Lock.State, answeringWithin)
		if err != nil {
			e.log.Printf("whether a server before this one left the network lock on is not known: %v", err)
		} else if what.On {
			e.lockOff()
		}
	}
}

// sayLeftOut says in the log what a file of an older version said of the
// tunnel between machines, which was left out when it was read
// (state.Config.LeftOut). It is said once for a reading: at the start of
// the server, and when a file that could not be read can be. The file is
// of this version when it is saved next.
func (e *Engine) sayLeftOut(cfg state.Config) {
	if len(cfg.LeftOut) == 0 {
		return
	}
	e.log.Printf("config.json is of a version with the tunnel between machines, "+
		"which the program no longer has. What the file says of it was left out: %s",
		strings.Join(cfg.LeftOut, ", "))
}

// start brings the adapter up as the caller's config says: at the start
// of the server, or again after the stack behind it stopped by itself. The
// caller has opMu.
//
// An adapter that is up already is left alone. One can be: an "up" that
// came before the start of the server did it. A second one, made over
// it, would leave the first behind with nobody to close it, and with it
// the watcher of what stands behind it: Run would never return (rule C3).
func (e *Engine) start(ctx context.Context, cfg state.Config) {
	if e.device() != nil {
		e.log.Printf("the adapter %q is up already: the start leaves it as it is", e.adapter)
		return
	}
	e.log.Printf("bringing the adapter %q up, as config.json says "+
		"(address %s, routes %v, mtu %d)",
		e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
	dev, flt, stack, err := e.retry(ctx, e.startRetry, cfg)
	if err != nil {
		e.setResult(cfg, nil, nil, nil, err)
		if !errors.Is(err, context.Canceled) {
			e.log.Printf("the adapter did not come up: %v", err)
		}
		return
	}
	// Said here, and not in cameUp: an "up" through the API says it with a
	// line of its own. So a log has a line for when the adapter began to
	// work after a boot (R2-05).
	e.log.Printf("the adapter %q is up (address %s, routes %v, mtu %d)",
		e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
	e.cameUp(dev, flt, stack, cfg)
}

// cameUp keeps what "status" says after the adapter came up, and begins
// what runs while it is up: the watcher of what stands behind it, and the
// rule of the adapter. The caller has opMu.
func (e *Engine) cameUp(dev tun.Device, flt *filter.Device,
	stack Stack, cfg state.Config) {
	e.mu.Lock()
	e.cfg, e.dev, e.flt, e.stack = cfg, dev, flt, stack
	e.lastErr, e.upAt = nil, time.Now()
	e.watchers.Add(1)
	e.mu.Unlock()
	go e.watch(dev, stack)
	e.warnOf(e.tunnelRule())
	// Under capture the routes of the local networks are made, so that
	// what a program sends to a network it is in is decided as everything
	// else is (M-Fixing, part 5, section 2.4).
	if cfg.FullTunnel() {
		e.localsStart(dev, cfg)
	}
}

// watch waits until the stack behind the adapter stops. When it stopped by
// itself, the adapter is gone with it: the stack closes it when it cannot
// read from it any more. Nothing else would know, so the engine takes
// note, and brings the adapter up again when it was up long enough.
//
// The goroutine ends when the adapter goes on purpose ("down", or the stop
// of the server), and Run waits for it (rule C3).
func (e *Engine) watch(dev tun.Device, stack Stack) {
	defer e.watchers.Done()
	select {
	case <-e.runContext().Done():
		return
	case <-stack.Done():
	}
	e.stoppedByItself(dev, stack)
}

// stoppedByItself acts on a stack behind the adapter that stopped by
// itself. Like any change of the adapter, it has opMu.
func (e *Engine) stoppedByItself(dev tun.Device, stack Stack) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.device() != dev {
		return // it stopped because the adapter went on purpose
	}
	cfg, upAt := e.config(), e.upSince()
	reason := stack.Err()
	if reason == nil {
		reason = errors.New("without saying why")
	}
	fault := fmt.Errorf("the stack behind the adapter stopped by itself: %w", reason)
	e.log.Printf("the stack behind the adapter stopped by itself, and the adapter with it: %v", reason)
	// The reason is kept before the adapter is taken away. From the moment
	// it is gone "status" says down, and it says why from then on: kept
	// after, it said down with no error for that moment.
	e.mu.Lock()
	e.lastErr = fault
	e.mu.Unlock()
	if err := e.takeDown(false); err != nil {
		e.log.Printf("taking the rest of the adapter down after that: %v", err)
	}
	e.setResult(cfg, nil, nil, nil, fault)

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

// reread reads config.json again when it could not be read at the start,
// so that what an administrator corrected is used without a new start of
// the server: "Read it again" of the GUI is a status, and so is every poll
// of it. While the file still cannot be read, the status goes on saying
// why, with what is wrong now.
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
	e.mu.Lock()
	e.cfg, e.lastErr = loaded, loadErr
	e.unread = loadErr != nil
	e.mu.Unlock()
	if e.unread {
		return // the status says what is wrong with it now
	}
	e.sayLeftOut(loaded)
	e.log.Printf("config.json is read again, and can be used now.")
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
	cfg, dev, stack := e.cfg, e.dev, e.stack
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
		Version: version.Version,
		State:   api.StateDown,
		Busy:    e.busy,
		Routes:  []string{},
		Filter:  filterStatus(cfg.Filter),
		MTU:     cfg.MTU,
		Warning: e.warning,
		// The capture of the traffic of the machine is what the routes
		// say (M-Fixing, part 5, section 6). While the adapter is down it
		// says what "up" will do.
		Capture:    cfg.FullTunnel(),
		KillSwitch: cfg.KillSwitch,
		DNS:        []string{},
		Lock:       lock,
		LockError:  lockError,
		// Decider is the name of the instance that decides, outside the
		// mutex of the status: the manager has one of its own.
		Decider: e.cx.Decider(),
	}
	for _, server := range cfg.Servers() {
		st.DNS = append(st.DNS, server.String())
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
	e.mu.Unlock()

	if dev == nil || stack == nil {
		return st
	}
	// When the stack behind the adapter stopped by itself, the adapter is
	// gone with it, whether or not the engine took the rest down yet. The
	// status says so from the first moment.
	if stopped(stack) {
		if err := stack.Err(); err != nil {
			st.Error = "the stack behind the adapter stopped by itself: " + err.Error()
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
			"administrator takes it off")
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

	// A stack that stopped by itself took the adapter with it. What the
	// engine keeps of it goes, and the adapter is made again below.
	if stack := e.theStack(); stack != nil && stopped(stack) {
		if err := e.takeDown(false); err != nil {
			e.log.Printf("up: taking the rest of an adapter whose stack "+
				"stopped by itself: %v", err)
		}
	}

	running := e.device()
	cfg, err := e.opts.Store.Load()
	if err != nil {
		applied := state.Config{}
		if running != nil {
			applied = e.config()
		}
		e.setResult(applied, running, e.filter(), e.theStack(), err)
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
		e.setResult(cfg, running, e.filter(), e.theStack(), err)
		return nil, err
	}

	if running == nil {
		var (
			dev   tun.Device
			flt   *filter.Device
			stack Stack
		)
		dev, flt, stack, err = e.retry(ctx, policy, cfg)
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
		e.cameUp(dev, flt, stack, cfg)
		return dev, nil
	}

	// The adapter is up already. It keeps the address, the routes and the
	// MTU it was made with: a changed config.json is used after
	// "down" and "up" (docs/BUILD.md). So status goes on showing that
	// config, and the log says when the file changed.
	applied := e.keepResult()
	if !sameNetwork(applied, cfg) {
		e.log.Printf("up: the adapter %q is up already, with the address "+
			"%s, the routes %v and mtu %d. config.json says something "+
			"else now; \"down\" and \"up\" apply it",
			e.adapter, applied.Address, applied.Routes, applied.MTU)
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
	cfg state.Config) (tun.Device, *filter.Device, Stack, error) {
	begin := time.Now()
	wait := policy.min
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		dev, flt, stack, err := e.makeAdapter(ctx, cfg)
		if err == nil {
			return dev, flt, stack, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, nil, nil, errors.Join(err, cerr)
		}
		// A network lock that cannot be put on is as wrong the next
		// second as it is now: trying it again would put the rules on and
		// off for minutes. After a boot, the engine would otherwise try
		// for minutes before it says so.
		if e.permanent(err) || errors.Is(err, errLock) ||
			errors.Is(err, state.ErrInvalid) ||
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

// makeAdapter makes the adapter, puts the filter around it, sets its
// address and routes, and starts what stands behind it, the stack of the
// program itself (stack.go). Under capture the network lock goes on first,
// before the adapter. When any part fails, or ctx ends while it runs, the
// adapter is gone again before the error is returned.
func (e *Engine) makeAdapter(ctx context.Context, cfg state.Config) (
	tun.Device, *filter.Device, Stack, error) {
	if cfg.FullTunnel() {
		// The lock goes on before the adapter is made. Windows answers a
		// new adapter with traffic of its own, and for a moment it went by
		// the machine's own way to the internet (R6). There is no adapter
		// yet, so there is no rule for it: nothing goes through but for
		// the program itself, to everything (M-Fixing, section 2.5). The
		// rules are made anew with the rule for the adapter before its
		// routes.
		if err := e.lockOn(cfg, nil); err != nil {
			return nil, nil, nil, errors.Join(err, e.releaseUnlessStaying(cfg))
		}
	}
	dev, err := e.opts.Open(e.adapter, cfg.MTU)
	if err != nil {
		err = fmt.Errorf("making the adapter: %w", err)
		return nil, nil, nil, errors.Join(err, e.releaseUnlessStaying(cfg))
	}
	// The filter goes around the adapter, with the lists of cfg. From
	// here on it is what stands behind the adapter that gets, and never
	// the adapter itself: no packet from the adapter to the stack skips
	// the lists (playbook, section 5.1). The address and the routes go on
	// the adapter itself: the network configuration asks it for what it
	// is.
	flt, err := filter.New(dev, cfg.Filter.Rules())
	if err != nil {
		err = fmt.Errorf("making the filter: %w", err)
		return nil, nil, nil, errors.Join(err, dev.Close(), e.releaseUnlessStaying(cfg))
	}
	// What the machine sends to its own address on the adapter is the
	// machine's own, and does not cross the lists: the kernel loops it back
	// on Windows, and on macOS the filter writes it back.
	flt.LoopBack(cfg.Addresses())
	// The filter is what the decisions see, from the first packet the
	// stack takes: it is published before the stack is started, so that
	// no decision is made without it (R-Fixing-05). If bringing the
	// adapter up fails from here on, e.flt is cleared back to nil so no
	// abandoned filter stays visible. cameUp says the rest of what status
	// shows.
	e.mu.Lock()
	e.flt = flt
	e.mu.Unlock()
	clearFilter := func() {
		e.mu.Lock()
		if e.flt == flt {
			e.flt = nil
		}
		e.mu.Unlock()
	}
	network := networkOf(cfg)
	// The DNS servers of the adapter are those of the file, and under
	// capture with none there, the defaults.
	network.DNS = cfg.Servers()
	if cfg.FullTunnel() {
		// The rules of the lock are made anew with the adapter, before
		// the routes: from the first route to everything, nothing goes
		// around it. A lock that is not as asked fails the "up": all
		// traffic would go through the adapter by the routes, and nothing
		// would stop what goes around it.
		if err := e.lockOn(cfg, dev); err != nil {
			clearFilter()
			return nil, nil, nil, errors.Join(err, dev.Close(),
				e.releaseUnlessStaying(cfg))
		}
	}
	if err := e.opts.Network.Apply(ctx, dev, network); err != nil {
		// Nothing stands behind the adapter yet, so it is still the one
		// of the engine to close.
		clearFilter()
		err = fmt.Errorf("setting the address, the routes and the DNS "+
			"servers: %w", err)
		return nil, nil, nil, errors.Join(err, dev.Close(), e.opts.Network.Gone(dev),
			e.releaseUnlessStaying(cfg))
	}
	// The stack is what stands behind the adapter. The sockets of the
	// stack are bound to the network card, and pass the routes of the
	// adapter over when they look for the way out.
	behind, err := e.opts.Stack(netcfg.TunnelID(dev), e.stackOptions(cfg))
	if err != nil {
		clearFilter()
		err = fmt.Errorf("making the stack behind the adapter: %w", err)
		return nil, nil, nil, errors.Join(err, dev.Close(), e.opts.Network.Gone(dev),
			e.releaseUnlessStaying(cfg))
	}
	if err := behind.Start(flt); err != nil {
		// However Start ended, what was to stand behind the adapter
		// closed it, or closes it now (see the Stack interface).
		err = fmt.Errorf("starting the stack behind the adapter: %w", err)
		if cerr := behind.Close(); cerr != nil {
			err = errors.Join(err,
				fmt.Errorf("closing it after that: %w", cerr))
		}
		clearFilter()
		return nil, nil, nil, errors.Join(err, e.opts.Network.Gone(dev),
			e.releaseUnlessStaying(cfg))
	}
	return dev, flt, behind, nil
}

// stackOptions is what the stack behind the adapter is given for cfg: the
// addresses of the machine on the adapter, and as what is not sent on to
// the network of the adapter, and not the routes of the file. Under
// capture those have the route to everything, and nothing would go on
// (M-Fixing, section 2.2). Decide and Ended are the question of a
// connection and its end (part 3, sections 4.1 and 4.6): the engine asks
// the lists, and then the instance that decides.
func (e *Engine) stackOptions(cfg state.Config) forward.Options {
	return forward.Options{
		Local: cfg.Addresses(), Adapter: cfg.AdapterNetworks(),
		Tuntap: cfg.TuntapAddresses(), MTU: uint32(cfg.MTU),
		Routes: e.opts.Routes6, Logf: e.log.Printf,
		Decide: e.decide, OpenPort: e.openPort, Ended: e.forgot}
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
// what stands behind it stopped. The adapter is gone when it returns,
// whatever went wrong; the errors say what did not go as it should.
//
// What stands behind the adapter closes the adapter when it closes,
// however it stopped (see the Stack interface), so the adapter is not
// closed here again: the channel adapter of the tests does not survive
// that. It is closed only when the other could not.
//
// reset says whether the address and the routes are taken off first. They
// are not when the adapter is gone already: the stack stopped by itself,
// and closed it. What does not go with the adapter is taken away then.
func takeAway(dev tun.Device, cfg state.Config, stack Stack,
	network NetworkConfigurer, reset bool) error {
	var errs []error
	if reset {
		if err := network.Reset(dev, networkOf(cfg)); err != nil {
			errs = append(errs,
				fmt.Errorf("taking the address and the routes off: %w", err))
		}
	} else if err := network.Gone(dev); err != nil {
		errs = append(errs, err)
	}
	if err := stack.Close(); err != nil {
		err = fmt.Errorf("stopping what stands behind the adapter: %w", err)
		// An adapter must not stay because it could not be closed.
		if cerr := dev.Close(); cerr != nil {
			err = errors.Join(err,
				fmt.Errorf("closing the adapter after that: %w", cerr))
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// takeDown takes the adapter away without changing the setting in
// config.json, and ends the network lock as the kill switch says.
//
// leaving says that the user asked to take the adapter down ("down"): then
// the lock goes whatever the kill switch says. Otherwise the lock goes only
// with the kill switch off: on, it stays until the adapter is up again,
// and nothing leaves the machine in between.
//
// The caller has opMu.
func (e *Engine) takeDown(leaving bool) error {
	e.mu.Lock()
	dev, cfg, stack := e.dev, e.cfg, e.stack
	locked := e.locked
	// The lock goes after the routes: nothing goes around the adapter
	// while they are still on it. Without an adapter there are no routes,
	// and the lock is still as the kill switch left it.
	keep := locked && !leaving && cfg.KillSwitch
	e.dev, e.flt, e.stack, e.warning = nil, nil, nil, ""
	e.mu.Unlock()
	// What was decided of the open connections is of an adapter that is
	// not there any more: the connections went with the stack, and their
	// entries of the table went with the filter (part 3).
	e.decidedMu.Lock()
	e.decided, e.tuples = nil, nil
	e.decidedMu.Unlock()
	// The routes of the local networks go with the routes of the adapter
	// (capture.go, part 5).
	e.localsStop()
	if dev == nil {
		if locked && !keep {
			return e.release()
		}
		return nil
	}
	err := takeAway(dev, cfg, stack, e.opts.Network, !stopped(stack))
	e.forgetLeftLocals() // the adapter is gone, and every route of it
	// The rule of the adapter goes with it (S4-12).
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
	// the server is back and the adapter is up.
	if err := e.takeDown(false); err != nil {
		e.log.Printf("taking the adapter down when the server stopped: %v", err)
	}
	e.mu.Lock()
	e.cfg, e.dev, e.flt, e.lastErr, e.stack = state.Config{}, nil, nil, nil, nil
	e.warning = ""
	e.mu.Unlock()
}

// firewallRule makes the firewall say what it needs at a start, while the
// adapter is not up: no rule of a hub's port, which a program of before
// M-Fixing, part 6, made, at every start. So a port is not left open with
// nothing listening behind it, also at a start where the adapter comes
// up. With the adapter down, the rule of the adapter goes too (S4-12):
// it is made again after it came up, and nothing is asked of it now.
// What goes wrong is a warning: the rule of the adapter is tried again
// at "up", and both at the next start. The caller has opMu.
func (e *Engine) firewallRule(adapterDown bool) {
	var errs []error
	if adapterDown {
		errs = append(errs, e.tunnelRuleAway())
	}
	errs = append(errs, e.hubRuleAway())
	e.warnOf(errs...)
}

// tunnelRule makes the rule that lets what the filter passed come in on the
// adapter (R2-02). Without it nothing comes in on the adapter on a default
// Windows, whatever the lists say. The caller has opMu.
func (e *Engine) tunnelRule() error {
	if e.opts.Firewall == nil {
		return nil
	}
	if err := e.opts.Firewall.AllowTunnel(e.adapter); err != nil {
		return fmt.Errorf("the firewall rule for the adapter %q could "+
			"not be made: %w", e.adapter, err)
	}
	return nil
}

// tunnelRuleAway takes the rule of the adapter away: the adapter it is for
// goes, or is not there. A rule that stays would be for whatever is made
// with the name of the adapter (S4-12). What goes wrong is said, and tried
// again at the next start or "up". The caller has opMu.
func (e *Engine) tunnelRuleAway() error {
	if e.opts.Firewall == nil {
		return nil
	}
	if err := e.opts.Firewall.RemoveTunnelRule(); err != nil {
		return fmt.Errorf("the firewall rule of the adapter could not be "+
			"taken away: %w", err)
	}
	return nil
}

// hubRuleAway has the rule of a hub's port taken away, which a program of
// before M-Fixing, part 6, made: there is no hub, and nothing listens
// behind the port. The caller has opMu.
func (e *Engine) hubRuleAway() error {
	if e.opts.Firewall == nil {
		return nil
	}
	if err := e.opts.Firewall.RemoveRule(); err != nil {
		return fmt.Errorf("the firewall rule of a hub's port, which a program "+
			"of before made, could not be taken away: %w", err)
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
// and what stands behind it.
func (e *Engine) parts() (tun.Device, *filter.Device, state.Config, Stack) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dev, e.flt, e.cfg, e.stack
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

// theStack is what stands behind the adapter, or nil when it is down.
func (e *Engine) theStack() Stack {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stack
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
	flt *filter.Device, stack Stack, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg, e.dev, e.flt, e.stack, e.lastErr = cfg, dev, flt, stack, err
}

// keepResult keeps the config and the adapter that "status" shows, and
// clears the last error: the "up" went well. It returns the config.
func (e *Engine) keepResult() state.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastErr = nil
	return e.cfg
}

// stopped says whether what stands behind the adapter stopped by itself.
func stopped(stack Stack) bool {
	select {
	case <-stack.Done():
		return true
	default:
		return false
	}
}

// sameNetwork says whether two configs give the adapter the same
// addresses, routes and MTU. The routes are normalized when they are read
// (sorted and without doubles), so they compare as slices.

func sameNetwork(a, b state.Config) bool {
	return a.Address == b.Address && a.SecondAddress == b.SecondAddress &&
		a.MTU == b.MTU && slices.Equal(a.Routes, b.Routes)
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
