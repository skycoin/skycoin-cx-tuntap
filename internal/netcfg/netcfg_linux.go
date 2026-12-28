//go:build !android

package netcfg

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Addresses, routes and DNS servers of the adapter on Linux (playbook, M9;
// docs/design/M9-linux.md, section 2). The kernel is asked by netlink
// (netlink_linux.go), and the DNS servers are in dns_linux.go.
//
// The routes of the adapter are in a table of their own (Table), and a rule
// asks that table before those of the machine:
//
//	ip route add 10.10.0.0/24 dev tuntap table 29813
//	ip rule add priority 5000 not fwmark 0x7475/0xffff lookup 29813
//
// So no route of the machine is changed, and none has to be won from: a
// route of the card has often no metric at all, and the adapter would have
// to be better than that. What the table has no route to goes on to the
// tables of the machine. With the route to everything in it, everything goes
// into the adapter, also what is for the networks the machine is in.
//
// The sockets of tuntap itself have the mark (Mark), and the rule passes
// them over: they go the way the machine had without the adapter
// (bound_linux.go). wg-quick and Tailscale do it the same way.
//
// The routes go with the adapter. The rule does not: it is taken away at
// Reset, and Gone takes away one that a server left that died. Until then it
// asks a table with nothing in it, and changes nothing.

const (
	// Mark is what the sockets of tuntap have in the bits of MarkMask of
	// their mark. The other bits are left to other programs: Tailscale has
	// 0xff0000. Only a program with CAP_NET_ADMIN can set a mark. The network
	// lock lets through what has it (package lock).
	Mark     = 0x7475
	MarkMask = 0xffff

	// Table is the table of the routes of the adapter, by the same number.
	Table = Mark

	// rulePriority is the place of the rule: before the tables of the
	// machine (32766), and before the rules of Tailscale (5210 to 5270), for
	// under capture everything goes into the adapter.
	rulePriority = 5000
)

// routesFirst says that the address comes before the routes, as on macOS:
// the kernel takes the address of the adapter for what goes by a route.
const routesFirst = false

// confFolder is where the settings of the kernel for the networks are. A
// test points it at a folder of its own.
var confFolder = "/proc/sys/net"

func setConf(name, value string) error {
	return os.WriteFile(filepath.Join(confFolder, filepath.FromSlash(name)), []byte(value), 0o644)
}

func apply(ctx context.Context, dev tun.Device, cfg Config) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a, err := adapterOf(dev)
	if err != nil {
		return err
	}
	if err := a.prepare(cfg); err != nil {
		return fmt.Errorf("putting the adapter up: %w", err)
	}
	if err := setFamilies(a, cfg); err != nil {
		return fmt.Errorf("setting the address and the routes of the adapter: %w", err)
	}
	// A family that cfg has nothing of keeps nothing of a cfg before it.
	address4, address6 := cfg.ByFamily()
	for _, family := range []struct{ ipv4, has bool }{{true, address4.IsValid()}, {false, address6.IsValid()}} {
		if family.has || slices.ContainsFunc(cfg.Routes, func(r netip.Prefix) bool { return r.Addr().Is4() == family.ipv4 }) {
			continue
		}
		if err := a.SetRoutes(family.ipv4, nil); err != nil {
			return err
		}
	}
	all4, all6 := routesAll(cfg.Routes)
	if err := answersFollowTheMark(all4 || all6); err != nil {
		return err
	}
	if err := setDNS(a.name, cfg.DNS); err != nil {
		return fmt.Errorf("setting the DNS servers: %w", err)
	}
	return nil
}

// onLinux is the adapter that Apply sets (onAdapter).
type onLinux struct {
	name  string
	index uint32
}

func adapterOf(dev tun.Device) (*onLinux, error) {
	name, err := dev.Name()
	if err != nil {
		return nil, fmt.Errorf("reading the name of the adapter: %w", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("finding the adapter %q: %w", name, err)
	}
	return &onLinux{name: name, index: uint32(iface.Index)}, nil
}

// prepare puts the adapter up: a route can only be made on an adapter that
// is. Before, the kernel is told to give it no address of IPv6 of its own:
// the adapter has the addresses of config.json, and what the kernel would
// send from another one is nothing that the lists know.
func (a *onLinux) prepare(cfg Config) error {
	const noneByItself = "1" // IN6_ADDR_GEN_MODE_NONE
	err := setConf("ipv6/conf/"+a.name+"/addr_gen_mode", noneByItself)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, address6 := cfg.ByFamily(); address6.IsValid() {
		// A machine may have IPv6 off for every new interface.
		if err := setConf("ipv6/conf/"+a.name+"/disable_ipv6", "0"); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("the adapter is to have the address %s, and this machine has "+
					"IPv6 turned off in its kernel", address6)
			}
			return err
		}
	}
	return setLink(a.index, cfg.MTU)
}

// SetRoutes makes routes the routes of the family in the table of tuntap.
// What is wanted is made first, and then what is not goes: no network is
// without its route in between. The rule comes after the routes, and goes
// when the family has none.
func (a *onLinux) SetRoutes(ipv4 bool, routes []netip.Prefix) error {
	have, err := routesOfOurs(a.index, ipv4)
	if noFamily(err) && len(routes) == 0 {
		return nil // there is nothing of it to take off
	}
	if err != nil {
		return err
	}
	for _, to := range routes {
		if err := addKernelRoute(a.index, to); err != nil {
			return err
		}
	}
	if len(routes) > 0 {
		if err := addRule(ipv4); err != nil {
			return err
		}
	} else if err := deleteRule(ipv4); err != nil {
		return err
	}
	for _, to := range have {
		if !slices.Contains(routes, to) {
			if err := deleteKernelRoute(a.index, to); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetAddress gives the adapter its address of the family, and takes others
// of the family off.
func (a *onLinux) SetAddress(ipv4 bool, address netip.Prefix) error {
	have, err := addressesOn(a.index, ipv4)
	if err != nil {
		return err
	}
	if !slices.Contains(have, address) {
		if err := change(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_REPLACE,
			addressMessage(a.index, address)); err != nil {
			return fmt.Errorf("giving the adapter the address %s: %w", address, err)
		}
	}
	for _, other := range have {
		if other == address {
			continue
		}
		if err := change(unix.RTM_DELADDR, 0, addressMessage(a.index, other)); err != nil &&
			!errors.Is(err, unix.EADDRNOTAVAIL) {
			return fmt.Errorf("taking the address %s off the adapter: %w", other, err)
		}
	}
	return nil
}

// SetInterface has nothing left to do: the MTU is one for both families and
// was set as the adapter was put up (prepare), and the rule puts the adapter
// before every other network.
func (a *onLinux) SetInterface(bool, uint32, bool) error { return nil }

// SetDNS has nothing to do: the servers of both families are set together,
// after both (apply).
func (a *onLinux) SetDNS(bool, []netip.Addr) error { return nil }

// followMark is the setting of the kernel that makes it look for the way
// back with the mark of a packet.
const followMark = "ipv4/conf/all/src_valid_mark"

// markFollowed says that this process turned followMark on, and is to turn
// it off again.
var (
	markMu       sync.Mutex
	markFollowed bool
)

// answersFollowTheMark turns followMark on under capture, and puts it back
// after it. Where the kernel checks strictly that a packet came by the way
// back to its sender (rp_filter is 1), it would drop every answer to the
// sockets of tuntap: by the routes the way back is the adapter. The network
// lock puts the mark on those answers (package lock), and with it the way
// back is the card.
//
// A server that is killed leaves it on. That changes nothing on a machine
// where no other program marks what comes in.
func answersFollowTheMark(on bool) error {
	markMu.Lock()
	defer markMu.Unlock()
	switch {
	case on && !markFollowed:
		was, err := os.ReadFile(filepath.Join(confFolder, filepath.FromSlash(followMark)))
		if err != nil {
			return fmt.Errorf("reading a setting of the kernel: %w", err)
		}
		if strings.TrimSpace(string(was)) == "1" {
			return nil // it is on already, and is not ours to put back
		}
		if err := setConf(followMark, "1"); err != nil {
			return fmt.Errorf("changing a setting of the kernel: %w", err)
		}
		markFollowed = true
	case !on && markFollowed:
		if err := setConf(followMark, "0"); err != nil {
			return fmt.Errorf("putting a setting of the kernel back: %w", err)
		}
		markFollowed = false
	}
	return nil
}

// reset takes the routes, the rules and the DNS servers off. The address
// goes with the adapter right after.
func reset(dev tun.Device, _ Config) error {
	var errs []error
	if a, err := adapterOf(dev); err != nil {
		errs = append(errs, err)
	} else {
		errs = append(errs, a.SetRoutes(true, nil), a.SetRoutes(false, nil), takeDNSOff(a.name))
	}
	return errors.Join(append(errs, gone(dev))...)
}

// gone takes away what does not go with the adapter: the rules, the setting
// of the kernel, and the DNS servers where they are of the machine and not
// of the adapter (dns_linux.go). dev may be nil: what is left is known by
// what it is.
func gone(tun.Device) error {
	return errors.Join(deleteRule(true), deleteRule(false), answersFollowTheMark(false), putResolvConfBack())
}

// TunnelID is the index of the adapter of dev, as the network lock names it.
// 0 when it cannot be read, and when dev is no adapter of the kernel: one of a test
// can have the name of one that is there.
func TunnelID(dev tun.Device) uint64 {
	if _, ok := dev.(*tun.NativeTun); !ok {
		return 0
	}
	a, err := adapterOf(dev)
	if err != nil {
		return 0
	}
	return uint64(a.index)
}

// routes6 is the routes of IPv6 of the machine: of every table but that of
// tuntap, and those to a network. A machine without IPv6 has none.
func routes6() ([]route6, error) {
	all, err := readKernelRoutes(false)
	if noFamily(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("reading the interfaces of the machine: %w", err)
	}
	flags := map[uint32]net.Flags{}
	for _, iface := range ifaces {
		flags[uint32(iface.Index)] = iface.Flags
	}
	var table []route6
	for _, r := range all {
		if r.table == Table {
			continue
		}
		table = append(table, route6{to: r.to, up: flags[r.oif]&net.FlagUp != 0,
			loopback: r.kind != unix.RTN_UNICAST || flags[r.oif]&net.FlagLoopback != 0})
	}
	return table, nil
}
