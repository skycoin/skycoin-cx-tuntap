package engine

// The capture of the traffic of the machine (M-Fixing, part 5, sections
// 2.4 and 6). Capture is what "routes" says: a route to everything on the
// adapter, 0.0.0.0/0, and ::/0 when the adapter has an address of that
// family. "capture on" puts those routes into config.json and applies
// them; "capture off" takes them out, and takes the routes of the local
// networks with them. The network lock goes with the capture, as it does
// at every "up": nothing comes into the machine from outside while it is
// on, and nothing goes around the adapter.
//
// The routes of the local networks (the networks the machine is in by a
// card) are made in Windows while the adapter is up under capture, and
// are never in "routes": what a program sends to the local network is
// decided as everything else is, and still reaches it.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Capture turns the capture of the traffic of the machine on or off, and
// saves it in config.json.
//
// While the adapter is down, the routes are written alone: "up" puts them
// on, with the lock, as it does for the routes of the file. While the
// adapter is up, the change is applied at once:
//
//	on   the lock goes on first, with the rule of the adapter, so that
//	     nothing goes by the card while the routes are still the old
//	     ones; then the address, the routes, the DNS servers and the
//	     metric of the adapter are set again from the file, and the
//	     routes of the local networks are made.
//	off  the routes of the local networks are taken off with the routes
//	     that replace them, and the lock goes off after them: nothing
//	     goes around the adapter while the route to everything is still
//	     on it.
//
// Neither form changes the kill switch: it says what happens when the
// adapter goes down by itself, and capture says nothing of it. When the
// lock or the routes could not follow, config.json and the adapter are put
// back to what they had, and nothing is changed. The error says it. When the
// adapter could not be put back either, what is on it is not known: the
// network lock stays on then, whatever was asked, so that nothing goes
// around the adapter, and the error says what takes it off.
func (e *Engine) Capture(ctx context.Context, on bool) error {
	e.log.Printf("capture %v: asked %s", onOrOff(on), asker(ctx))
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	saved, err := e.opts.Store.Load()
	if err != nil {
		return fmt.Errorf("the capture is not changed: %w", err)
	}
	routes := withCapture(saved.Routes, on, saved)
	if !slices.Equal(saved.Routes, routes) {
		if err := e.opts.Store.SetRoutes(routes); err != nil {
			return fmt.Errorf("the capture is not changed: %w", err)
		}
	}
	saved.Routes = routes
	if saved.FullTunnel() != on {
		// Not reachable: withCapture puts the routes to everything in for
		// on, and takes them out for off, of both families or of the one
		// the adapter has.
		return fmt.Errorf("the capture is not changed: the routes %v do not say it", routes)
	}

	dev, _, cfg, stack := e.parts()
	live := dev != nil && !stopped(stack)
	if !live {
		// The adapter is down. The file says it, and "up" does the rest:
		// the lock goes on with the routes, as it does at every "up".
		e.mu.Lock()
		e.cfg = saved
		e.mu.Unlock()
		if on {
			e.log.Printf("capture on: the routes to everything are in config.json; " +
				"\"up\" puts them on, with the network lock")
		} else {
			e.log.Printf("capture off: the routes to everything are out of config.json")
		}
		return nil
	}

	// The adapter is up. The config it was made with is what the rules of
	// the lock and the routes of the adapter go by: it is what e.cfg
	// keeps, and what is changed here is its routes.
	applied := cfg
	applied.Routes = routes
	if on {
		if err := e.applyCapture(ctx, dev, applied, cfg); err != nil {
			return err
		}
		e.mu.Lock()
		e.cfg = applied
		e.mu.Unlock()
		e.log.Printf("capture on: the routes to everything are on the adapter, and the " +
			"network lock is on. Nothing comes into the machine from outside, and what the " +
			"lists let through goes on by the network card")
		return nil
	}
	// off. The watcher of the local networks ends first: it makes no
	// route anew while the routes of the adapter are changed under it.
	e.localsStop()
	// The DNS servers of the file stay on the adapter, as an "up" with this
	// file puts them there. The defaults go: they are of the capture.
	network := networkOf(applied)
	network.DNS = applied.Servers()
	if err := e.opts.Network.Apply(ctx, dev, network); err != nil {
		// The capture stays as it was, and the lock with it: the routes of
		// the adapter are put back to what they were (in case Apply changed
		// a part of them), the file says them again, and the routes of the
		// local networks are watched again, whatever of the two went wrong:
		// what the adapter has is the capture (R-Fixing-08).
		err = fmt.Errorf("taking the routes to everything off the adapter: %w", err)
		if back := e.wayBack(ctx, dev, cfg); back != nil {
			err = errors.Join(err, back, errors.New("the network lock stays on: "+
				"\"tuntap capture off\" tries it again, and \"tuntap down\" takes "+
				"the adapter and the lock away"))
		}
		if back := e.opts.Store.SetRoutes(cfg.Routes); back != nil {
			err = errors.Join(err, fmt.Errorf("config.json could not be put back "+
				"to the routes %v it had: %w", cfg.Routes, back))
		}
		e.localsStart(dev, cfg)
		e.log.Printf("capture off: %v", err)
		return err
	}
	e.forgetLeftLocals()
	if err := e.release(); err != nil {
		// The routes are off, and the lock could not follow: the error is
		// said, and not read as a success (R-Fixing-08). status says what
		// the firewall has of the lock, by LockError.
		e.mu.Lock()
		e.cfg = applied
		e.mu.Unlock()
		return fmt.Errorf("the routes to everything are off the adapter, and the "+
			"network lock could not be taken off: %w", err)
	}
	e.mu.Lock()
	e.cfg = applied
	e.mu.Unlock()
	e.log.Printf("capture off: the routes to everything are off the adapter, and the " +
		"network lock is off")
	if servers := applied.RoutedDNS(); len(servers) > 0 {
		e.log.Printf("capture off: the DNS servers %v of config.json have a route of their "+
			"own on the adapter", servers)
	}
	return nil
}

// wayBackWithin is how long the way back to what the adapter had may take:
// longer than Apply tries while Windows is not ready for it.
const wayBackWithin = 20 * time.Second

// wayBack puts the address, the routes, the DNS servers and the metric of
// cfg back on the adapter, after a change of them that failed. It has a time
// of its own, and does not end with the request: a request that ended is one
// of the reasons why the change failed, and the way back is needed then too
// (R-Fixing-08). The caller has opMu.
func (e *Engine) wayBack(ctx context.Context, dev tun.Device, cfg state.Config) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wayBackWithin)
	defer cancel()
	network := networkOf(cfg)
	network.DNS = cfg.Servers()
	if err := e.opts.Network.Apply(ctx, dev, network); err != nil {
		return fmt.Errorf("putting the routes %v back on the adapter: %w", cfg.Routes, err)
	}
	e.forgetLeftLocals()
	return nil
}

// applyCapture puts the capture on the adapter that is up: the lock goes
// on first, then the address, the routes, the DNS servers and the metric
// from the file, and then the routes of the local networks. When the lock
// or the routes could not follow, the adapter and config.json are put back
// to what they had, and the lock goes off again (when it was not on before):
// the machine is not left locked while status says capture is off
// (R-Fixing-08). When the adapter could not be put back, a part of the
// capture may be on it, and the lock stays on. The caller has opMu.
func (e *Engine) applyCapture(ctx context.Context, dev tun.Device, applied,
	before state.Config) error {
	wasLocked := e.lockedOn()
	if err := e.lockOn(applied, dev); err != nil {
		err = e.captureBack(fmt.Errorf("the network lock could not go on: %w", err),
			before)
		if !wasLocked {
			if rerr := e.release(); rerr != nil {
				err = errors.Join(err, fmt.Errorf("taking the network lock back off: %w", rerr))
			}
		}
		return err
	}
	network := networkOf(applied)
	network.DNS = applied.Servers()
	if err := e.opts.Network.Apply(ctx, dev, network); err != nil {
		err = fmt.Errorf("setting the routes to everything on the adapter: %w", err)
		back := e.wayBack(ctx, dev, before)
		if back != nil {
			err = errors.Join(err, back, errors.New("the network lock stays on, for a "+
				"part of the capture may be on the adapter: \"tuntap capture off\" "+
				"takes both off, and so does \"tuntap down\""))
		}
		err = e.captureBack(err, before)
		if back == nil && !wasLocked {
			if rerr := e.release(); rerr != nil {
				err = errors.Join(err, fmt.Errorf("taking the network lock back off: %w", rerr))
			}
		}
		return err
	}
	e.forgetLeftLocals()
	e.localsStart(dev, applied)
	return nil
}

// captureBack puts config.json back to the routes it had, when the
// capture could not be put on the adapter that is up: what the file says
// is what the adapter has. The caller has opMu.
func (e *Engine) captureBack(err error, before state.Config) error {
	if back := e.opts.Store.SetRoutes(before.Routes); back != nil {
		err = errors.Join(err, fmt.Errorf("config.json could not be put back "+
			"to the routes %v it had: %w", before.Routes, back))
	}
	e.log.Printf("capture on: %v", err)
	return err
}

// onOrOff says a setting as "on" or "off", as the log says it.
func onOrOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// withCapture is routes with the routes to everything in it, or without
// them, as on says. What the file has besides stays: the network of the
// adapter, and whatever an administrator wrote. ::/0 comes only when the
// adapter has an address of that family, as a route of a family needs an
// address of it.
//
// A DNS server of the file has to be reached through the adapter. One that
// only the route to everything reaches gets a route of its own when that
// goes, of one address; when the capture comes back, it goes again.
func withCapture(routes []netip.Prefix, on bool, cfg state.Config) []netip.Prefix {
	has4 := cfg.HasFamily(netip.IPv4Unspecified())
	has6 := cfg.HasFamily(netip.IPv6Unspecified())
	out := make([]netip.Prefix, 0, len(routes)+2)
	for _, r := range routes {
		if !r.IsValid() {
			continue
		}
		r = r.Masked()
		if on && cfg.RouteOfDNS(r) {
			continue
		}
		if r.Bits() == 0 {
			// A route to everything: kept only for capture on, and only
			// of a family the adapter has an address of.
			if on && (r.Addr().Is4() || has6) {
				out = append(out, r)
			}
			continue
		}
		out = append(out, r)
	}
	if on {
		for _, r := range []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		} {
			// A route of a family needs an address of that family: an
			// adapter of IPv6 alone is captured with ::/0 alone
			// (R-Fixing-18), and one of IPv4 alone with 0.0.0.0/0.
			if r.Addr().Is6() && !has6 || r.Addr().Is4() && !has4 {
				continue
			}
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	for _, server := range cfg.DNS {
		if !on && server.IsValid() && !slices.ContainsFunc(out, func(r netip.Prefix) bool {
			return r.Contains(server)
		}) {
			out = append(out, netip.PrefixFrom(server, server.BitLen()))
		}
	}
	return withAdapterNetworks(out, cfg)
}

// withAdapterNetworks is routes in which every address of the machine is
// in a route that is not to everything. Under capture the network of the
// adapter is what those routes say (section 2.2), and a file with the
// route to everything and no network of the machine in it is refused. A
// machine whose address had no network has the one that is usual for its
// family, as the error of such a file says it: a network of 24 bits for
// IPv4, and one of 64 for IPv6.
func withAdapterNetworks(routes []netip.Prefix, cfg state.Config) []netip.Prefix {
	out := slices.Clone(routes)
	for _, a := range cfg.Addresses() {
		if slices.ContainsFunc(out, func(r netip.Prefix) bool {
			return r.IsValid() && r.Bits() != 0 && r.Contains(a)
		}) {
			continue
		}
		bits := 64
		if a.Is4() {
			bits = 24
		}
		n := netip.PrefixFrom(a, bits).Masked()
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			if a.Addr().Is4() {
				return -1
			}
			return 1
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// localsStart starts the routes of the local networks on the adapter that
// is up under capture, and gives the one that keeps them what the one
// before could not take off. What went wrong is a warning: the capture
// stays on, and the network lock stops the local network (section 2.4). The
// caller has opMu.
func (e *Engine) localsStart(dev tun.Device, cfg state.Config) {
	e.localsStop()
	e.mu.Lock()
	left := e.localsLeft
	e.localsLeft = nil
	e.mu.Unlock()
	locals := e.opts.Local(netcfg.TunnelID(dev))
	err := locals.Start(cfg.RoutesAll(netip.IPv4Unspecified()),
		cfg.RoutesAll(netip.IPv6Unspecified()), left,
		func(err error) { e.warnOf(err) })
	if err != nil {
		e.warnOf(fmt.Errorf("the routes of the local networks could not be made: %w. "+
			"The capture stays on, and the network lock stops the local network", err))
		e.localsClose(locals)
		return
	}
	e.mu.Lock()
	e.locals = locals
	e.mu.Unlock()
}

// localsStop ends the routes of the local networks: the making anew ends,
// and the routes that were made go. The caller has opMu.
func (e *Engine) localsStop() {
	e.mu.Lock()
	locals := e.locals
	e.locals = nil
	e.mu.Unlock()
	if locals != nil {
		e.localsClose(locals)
	}
}

// localsClose closes what kept the routes of the local networks, and keeps
// what it could not take off, for the next one (localsStart). It is said in
// the log, and is no warning of "status": what comes after it takes those
// routes off, or says that it could not. That is the new routes of the
// adapter, the end of the adapter, or the next one.
func (e *Engine) localsClose(locals netcfg.LocalRouter) {
	left, err := locals.Close()
	if err != nil {
		e.log.Printf("ending the routes of the local networks: %v", err)
	}
	e.mu.Lock()
	e.localsLeft = left
	e.mu.Unlock()
}

// forgetLeftLocals says that no route of the local networks is left on the
// adapter: its routes were all set anew, or it is gone.
func (e *Engine) forgetLeftLocals() {
	e.mu.Lock()
	e.localsLeft = nil
	e.mu.Unlock()
}
