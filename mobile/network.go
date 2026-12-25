package mobile

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"

	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
)

// Network is the network that the phone uses now, below the adapter, as the
// app says it. The zero value is none.
type Network struct {
	// Addresses are the addresses of the phone in it, each with the length
	// of its network.
	Addresses []netip.Prefix `json:"addresses"`
	// Names are its servers of names, the first one first.
	Names []netip.Addr `json:"names"`
	// Way6 says whether it has a way to the IPv6 internet.
	Way6 bool `json:"way6"`
}

// Networks keeps the network of now. It is changed by the app and asked by
// the stack, from more than one goroutine.
type Networks struct{ now atomic.Pointer[Network] }

// Set makes n the network of now.
func (s *Networks) Set(n Network) { s.now.Store(&n) }

func (s *Networks) get() Network {
	if n := s.now.Load(); n != nil {
		return *n
	}
	return Network{}
}

// errNoWay6 is that the network has no way to the IPv6 internet.
var errNoWay6 = errors.New("the network of the phone has no way to the IPv6 internet")

// Fill gives the stack what it would ask the system for: an app of Android
// may not list the network cards.
func (s *Networks) Fill(o *forward.Options) {
	o.Own = func() ([]netip.Addr, error) {
		var own []netip.Addr
		for _, p := range s.get().Addresses {
			own = append(own, p.Addr().Unmap())
		}
		return own, nil
	}
	o.Networks = func() ([]netip.Prefix, error) {
		var in []netip.Prefix
		for _, p := range s.get().Addresses {
			in = append(in, p.Masked())
		}
		return in, nil
	}
	o.Broadcasts = func() ([]netip.Addr, error) {
		var casts []netip.Addr
		for _, p := range s.get().Addresses {
			if a, ok := broadcastOf(p); ok {
				casts = append(casts, a)
			}
		}
		return casts, nil
	}
	o.Way6 = func() error {
		if s.get().Way6 {
			return nil
		}
		return errNoWay6
	}
}

// broadcastOf is the last address of a network of IPv4. One of a single
// address, as mobile data gives it, and one of two (RFC 3021) have none.
func broadcastOf(p netip.Prefix) (netip.Addr, bool) {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() > 30 {
		return netip.Addr{}, false
	}
	b := p.Addr().As4()
	last := binary.BigEndian.Uint32(b[:]) | ^uint32(0)>>p.Bits()
	binary.BigEndian.PutUint32(b[:], last)
	return netip.AddrFrom4(b), true
}
