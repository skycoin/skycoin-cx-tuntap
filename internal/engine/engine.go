package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/device"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/version"
)

// ConfigStore is what the engine needs from the state folder.
type ConfigStore interface {
	// Load reads config.json.
	Load() (state.Config, error)
	// SetUp saves whether the adapter should be up.
	SetUp(up bool) error
}

// NetworkConfigurer sets the address and the routes of the adapter.
// Apply ends at once when its context ends.
type NetworkConfigurer interface {
	Apply(ctx context.Context, dev tun.Device, cfg netcfg.Config) error
	Reset(dev tun.Device, cfg netcfg.Config) error
}

// Options says what the engine uses.
type Options struct {
	// Store keeps config.json. It must not be nil.
	Store ConfigStore
	// Open makes the adapter. nil is device.Open.
	Open func(name string, mtu int) (tun.Device, error)
	// Network sets the address and the routes. nil is
	// netcfg.Configurer{}.
	Network NetworkConfigurer
	// Logger is where the engine logs. nil is log.Default().
	Logger *log.Logger
	// AdapterName is the name of the adapter. "" is device.Name.
	AdapterName string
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

// Engine owns the adapter and answers the API. It is the backend of
// api.Server.
//
// Two mutexes: opMu has one "up" or "down" at a time, and mu keeps the
// status consistent. Status only takes mu, so it answers also while an
// "up" waits for Windows.
type Engine struct {
	opts    Options
	log     *log.Logger
	adapter string

	// startRetry and apiRetry say how long to try again (see the
	// policies above). The tests make them short. permanent says which
	// errors cannot go away; the tests change it, because they cannot
	// make a Windows error on another system.
	startRetry retryPolicy
	apiRetry   retryPolicy
	permanent  func(error) bool

	opMu sync.Mutex

	mu sync.Mutex
	// cfg is the last config that was read. While the adapter is up it
	// is the one the adapter was made with. Zero when none could be.
	cfg      state.Config
	dev      tun.Device // nil when the adapter is down
	busy     bool
	lastErr  error
	cancelUp context.CancelFunc // ends the "up" that runs; nil when none runs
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
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	name := opts.AdapterName
	if name == "" {
		name = device.Name
		opts.AdapterName = name
	}
	return &Engine{
		opts:       opts,
		log:        opts.Logger,
		adapter:    name,
		startRetry: startPolicy,
		apiRetry:   apiPolicy,
		permanent:  device.Permanent,
	}, nil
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

	e.opMu.Lock()
	loaded, loadErr := e.opts.Store.Load()
	if loadErr != nil {
		loaded = state.Config{} // what Load gave with the error is not used
	}
	e.mu.Lock()
	e.cfg, e.lastErr = loaded, loadErr
	e.mu.Unlock()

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

	err := api.NewServer(e, e.log.Printf).Serve(ctx, ln)

	// The API is closed, so no request comes any more. The adapter goes
	// last, and the setting in config.json stays as it is.
	cancel() // also when the listener failed: it ends an "up" of the start
	<-started
	e.stopAdapter()
	return err
}

// start restores the saved state before any API change. The caller holds opMu.
func (e *Engine) start(ctx context.Context, cfg state.Config) {
	e.log.Printf("bringing the adapter %q up, as config.json says "+
		"(address %s, routes %v, mtu %d)",
		e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
	dev, err := e.retry(ctx, e.startRetry, cfg)
	e.setResult(cfg, dev, err)
	if err != nil && !errors.Is(err, context.Canceled) {
		e.log.Printf("the adapter did not come up: %v", err)
	}
}

// Status returns what "status" says.
func (e *Engine) Status() api.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := api.Status{
		Version: version.Version,
		State:   api.StateDown,
		Busy:    e.busy,
		Routes:  []string{},
		MTU:     e.cfg.MTU,
	}
	if e.cfg.Address.IsValid() {
		st.Address = e.cfg.Address.String()
	}
	for _, route := range e.cfg.Routes {
		st.Routes = append(st.Routes, route.String())
	}
	if e.dev != nil {
		st.State = api.StateUp
		st.Adapter = e.adapter
	}
	if e.lastErr != nil {
		st.Error = e.lastErr.Error()
	}
	return st
}

// Up brings the adapter up and saves that it should be up. When it is up
// already, nothing changes. ctx says how long to wait for Windows.
func (e *Engine) Up(ctx context.Context) error {
	e.log.Printf("up: asked through the API")
	_, err := e.up(ctx, e.apiRetry)
	return err
}

// Down takes the adapter down and saves that it should be down. When it is
// down already, only the setting is made sure of.
func (e *Engine) Down(ctx context.Context) error {
	e.log.Printf("down: asked through the API")
	e.stopUp()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	err := e.takeDown()
	if serr := e.opts.Store.SetUp(false); serr != nil {
		err = errors.Join(err,
			fmt.Errorf("saving that the adapter should be down: %w", serr))
	}
	e.setResult(e.config(), nil, err)
	if err != nil {
		e.log.Printf("down: %v", err)
	}
	return err
}

// up applies and saves the change requested through the API.
func (e *Engine) up(ctx context.Context, policy retryPolicy) (
	tun.Device, error) {
	e.stopUp() // an older "up" of the start ends before this one
	e.opMu.Lock()
	defer e.opMu.Unlock()

	ctx, stop := e.beginUp(ctx)
	defer stop()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	running := e.device()
	cfg, err := e.opts.Store.Load()
	if err != nil {
		applied := state.Config{}
		if running != nil {
			applied = e.config()
		}
		e.setResult(applied, running, err)
		return nil, err
	}
	// The setting is saved first: when the adapter comes up and the save
	// would fail after it, nobody would know that it should be up after
	// a reboot.
	wasUp := cfg.Up
	if err := e.opts.Store.SetUp(true); err != nil {
		err = fmt.Errorf("saving that the adapter should be up: %w", err)
		if running != nil {
			cfg = e.config()
		}
		e.setResult(cfg, running, err)
		return nil, err
	}

	if running == nil {
		var dev tun.Device
		dev, err = e.retry(ctx, policy, cfg)
		if err != nil {
			// What was made is gone again, and the setting is as
			// it was, unless it said "up" already.
			if !wasUp {
				if rerr := e.opts.Store.SetUp(false); rerr != nil {
					err = errors.Join(err, fmt.Errorf(
						"restoring that the adapter should be down: %w", rerr))
				}
			}
			e.setResult(cfg, nil, err)
			e.log.Printf("up: %v", err)
			return nil, err
		}
		running = dev
		e.log.Printf("up: the adapter %q is up "+
			"(address %s, routes %v, mtu %d)",
			e.adapter, cfg.Address, cfg.Routes, cfg.MTU)
		e.setResult(cfg, running, nil)
		return running, nil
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
	cfg state.Config) (tun.Device, error) {
	begin := time.Now()
	wait := policy.min
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dev, err := e.makeAdapter(ctx, cfg)
		if err == nil {
			return dev, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, errors.Join(err, cerr)
		}
		if e.permanent(err) || time.Since(begin) >= policy.budget {
			return nil, err
		}
		e.log.Printf("up: %v; trying again in %v", err, wait)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		wait = min(2*wait, policy.max)
	}
}

// makeAdapter makes the adapter and sets its address and routes. When the
// second part fails, or ctx ends while it runs, the adapter is gone again
// before the error is returned.
func (e *Engine) makeAdapter(ctx context.Context,
	cfg state.Config) (tun.Device, error) {
	dev, err := e.opts.Open(e.adapter, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("making the adapter: %w", err)
	}
	if err := e.opts.Network.Apply(ctx, dev, networkOf(cfg)); err != nil {
		err = fmt.Errorf("setting the address and the routes: %w", err)
		if cerr := dev.Close(); cerr != nil { // removes the adapter
			err = errors.Join(err,
				fmt.Errorf("closing the adapter after that: %w", cerr))
		}
		return nil, err
	}
	return dev, nil
}

// takeDown takes the adapter away without changing the setting in
// config.json. The caller has opMu.
func (e *Engine) takeDown() error {
	e.mu.Lock()
	dev, cfg := e.dev, e.cfg
	e.mu.Unlock()
	if dev == nil {
		return nil
	}
	var errs []error
	if err := e.opts.Network.Reset(dev, networkOf(cfg)); err != nil {
		errs = append(errs,
			fmt.Errorf("taking the address and the routes off: %w", err))
	}
	if err := dev.Close(); err != nil {
		errs = append(errs, fmt.Errorf("closing the adapter: %w", err))
	}
	e.mu.Lock()
	// It is gone, or broken: either way it is not the adapter any more.
	e.dev = nil
	e.mu.Unlock()
	return errors.Join(errs...)
}

// stopAdapter takes the adapter away when the server stops.
func (e *Engine) stopAdapter() {
	e.stopUp()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := e.takeDown(); err != nil {
		e.log.Printf("taking the adapter down when the server stopped: %v", err)
	}
	e.mu.Lock()
	e.cfg, e.dev, e.lastErr = state.Config{}, nil, nil
	e.mu.Unlock()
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

// setResult keeps what "status" says after an "up" or a "down".
func (e *Engine) setResult(cfg state.Config, dev tun.Device, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg, e.dev, e.lastErr = cfg, dev, err
}

// keepResult keeps the config and the adapter that "status" shows, and
// clears the last error: the "up" went well. It returns the config.
func (e *Engine) keepResult() state.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastErr = nil
	return e.cfg
}

// sameNetwork says whether two configs give the adapter the same
// address, routes and MTU. The routes are normalized when they are read
// (sorted and without doubles), so they compare as slices.
func sameNetwork(a, b state.Config) bool {
	return a.Address == b.Address && a.MTU == b.MTU &&
		slices.Equal(a.Routes, b.Routes)
}

// networkOf is the part of the config that goes on the adapter.
func networkOf(cfg state.Config) netcfg.Config {
	return netcfg.Config{
		Address: netip.PrefixFrom(cfg.Address, cfg.Address.BitLen()),
		Routes:  cfg.Routes,
		MTU:     uint32(cfg.MTU),
	}
}
