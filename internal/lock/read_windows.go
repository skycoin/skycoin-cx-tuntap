//go:build windows

package lock

import (
	"errors"
	"math/bits"
	"net/netip"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Reading the rules of tuntap from the firewall, by the calls of the
// firewall itself (S6-15).
//
// The library (github.com/tailscale/wf) lists the rules of every product
// in the system together, and it fails on one it cannot read: a rule of
// another product, at a layer or with a value the library does not know,
// kept the lock from going on (it fails closed). The firewall has a call
// that lists the rules of one provider only. Those are ours. What is not
// read of a rule here is passed over, and is never an error.
//
// The structures are those of the Windows SDK (fwptypes.h, fwpmtypes.h),
// as the library has them too, for a program of 64 bits. Should one change
// its size, a test says so (TestTheStructuresAreThoseOfTheFirewall).

// The kinds of values of conditions (FWP_DATA_TYPE) that are read here.
const (
	kindUint8       = 1
	kindUint16      = 2
	kindUint32      = 3
	kindUint64      = 4
	kindByteArray16 = 11
	kindV4AddrMask  = 256
	kindV6AddrMask  = 257
)

// The flags of a rule (FWPM_FILTER_FLAGS).
const (
	ruleStays  = 0x0001 // it is kept across restarts of the filtering engine
	ruleAtBoot = 0x0002 // it is in force at the start of Windows only
)

type fwpByteBlob struct {
	size uint32
	_    uint32
	data *byte
}

// fwpValue is FWP_VALUE0: the kind, and a number or a pointer to one. The
// pointer is kept as the number it is in the structure of the firewall,
// as the library keeps it: it is taken as a pointer only where it is
// read (pointer).
type fwpValue struct {
	kind uint32
	_    uint32
	a    uintptr
}

// number is the value as a number, of as many bytes as the kind says.
func (v *fwpValue) number() uint64 {
	switch v.kind {
	case kindUint8:
		return uint64(*(*uint8)(unsafe.Pointer(&v.a)))
	case kindUint16:
		return uint64(*(*uint16)(unsafe.Pointer(&v.a)))
	case kindUint32:
		return uint64(*(*uint32)(unsafe.Pointer(&v.a)))
	case kindUint64:
		return *(*uint64)(unsafe.Pointer(&v.a))
	}
	return 0
}

// pointer is the value as a pointer, to an address or a mask that the
// firewall keeps.
func (v *fwpValue) pointer() unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&v.a))
}

type fwpmCondition struct {
	field wf.FieldID
	match uint32
	_     uint32
	value fwpValue
}

type fwpmAction struct {
	kind    uint32
	callout windows.GUID
}

// fwpmContext is a union that tuntap never uses: the context of a
// provider, or the key of one. It is aligned as a number of 64 bits.
type fwpmContext struct {
	_ [0]uint64
	_ [16]byte
}

type fwpmFilter struct {
	id           wf.RuleID
	name         *uint16
	tell         *uint16
	flags        uint32
	_            uint32
	provider     *windows.GUID
	providerData fwpByteBlob
	layer        wf.LayerID
	sublayer     wf.SublayerID
	weight       fwpValue
	conditions   uint32
	_            uint32
	list         *fwpmCondition
	action       fwpmAction
	context      fwpmContext
	reserved     *windows.GUID
	kernel       uint64
	effective    fwpValue
}

// fwpmFilterEnumTemplate is FWPM_FILTER_ENUM_TEMPLATE0: what rules are
// listed. The provider, the layer and every action are named, and the rest
// is left at zero. A layer has to be named: with none the firewall says
// "the layer does not exist", and by provider alone it says nothing will
// ever match. And a mask of no action matches nothing either. (Both
// measured on Windows 10: the rules are listed layer by layer.)
type fwpmFilterEnumTemplate struct {
	provider *windows.GUID
	layer    windows.GUID
	kind     uint32
	flags    uint32
	context  uintptr // the template of a context of a provider: none
	number   uint32
	_        uint32
	given    uintptr // conditions: none
	actions  uint32
	_        uint32
	callout  uintptr // a callout: none
}

// The address and the mask of a network, as the firewall has them
// (FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK).
type fwpV4AddrAndMask struct {
	addr, mask uint32
}

type fwpV6AddrAndMask struct {
	addr   [16]byte
	length uint8
}

var (
	filterCreateEnumHandle0  = fwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	filterEnum0              = fwpuclnt.NewProc("FwpmFilterEnum0")
	filterDestroyEnumHandle0 = fwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	freeMemory0              = fwpuclnt.NewProc("FwpmFreeMemory0")
)

// errNeverMatch is what the firewall gives when nothing can match a
// listing (FWP_E_NEVER_MATCH): a provider that is not there. It is an
// empty list, and no error.
var errNeverMatch = syscall.Errno(windows.FWP_E_NEVER_MATCH)

// rulesUnder is the rules the firewall has under a provider that are in
// force once Windows has started, read on the handle of a session. It is
// what a reading of the state needs, and it is cheap: the firewall lists
// the rules of a provider layer by layer, and those of the lock are asked
// for, where its blocks are. (What an older version left is at the first
// four of the layers.)
//
// The twins for the start of Windows are not among them (S6-14): the
// firewall keeps them in the store of the start of Windows, which a
// listing by provider does not give. For a change they are listed by
// rulesEverywhere.
func rulesUnder(handle windows.Handle, provider wf.ProviderID) ([]*wf.Rule, error) {
	id := windows.GUID(provider)
	var rules []*wf.Rule
	for _, at := range blockLayers {
		if err := rulesAtLayer(handle, &fwpmFilterEnumTemplate{provider: &id,
			layer: windows.GUID(at), actions: 0xffffffff}, &rules); err != nil {
			return nil, err
		}
	}
	return rules, nil
}

// rulesEverywhere is every rule the firewall has under a provider, the
// twins for the start of Windows too. The whole system is listed for it,
// and what is not ours is left out: so nothing that has to go is missed
// (the firewall refuses to take a sublayer off while a rule is in it).
// What a rule of another product names is passed over by the reader, and
// is no error (S6-15).
func rulesEverywhere(handle windows.Handle, provider wf.ProviderID) ([]*wf.Rule, error) {
	var all, rules []*wf.Rule
	if err := rulesAtLayer(handle, nil, &all); err != nil {
		return nil, err
	}
	for _, r := range all {
		if r.Provider == provider {
			rules = append(rules, r)
		}
	}
	return rules, nil
}

// rulesAtLayer lists the rules of a template, a page at a time, and adds
// them to rules. With no template, every rule of the system is listed.
func rulesAtLayer(handle windows.Handle, t *fwpmFilterEnumTemplate, rules *[]*wf.Rule) error {
	var (
		enum   windows.Handle
		array  **fwpmFilter
		number uint32
	)
	if err := call(filterCreateEnumHandle0, uintptr(handle),
		uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(&enum))); err != nil {
		if errors.Is(err, errNeverMatch) {
			return nil
		}
		return err
	}
	defer call(filterDestroyEnumHandle0, uintptr(handle), uintptr(enum))
	for {
		array, number = nil, 0
		err := call(filterEnum0, uintptr(handle), uintptr(enum), 100,
			uintptr(unsafe.Pointer(&array)), uintptr(unsafe.Pointer(&number)))
		if err != nil {
			return err
		}
		if number == 0 {
			return nil
		}
		for _, f := range unsafe.Slice(array, int(number)) {
			*rules = append(*rules, readRule(f))
		}
		// The page is memory of the firewall's, and what a rule in it
		// points to is in it: it is given back after all is read.
		runtime.KeepAlive(array)
		call(freeMemory0, uintptr(unsafe.Pointer(&array)))
	}
}

// readRule is a rule of the firewall as the lock sees it. A condition
// whose value is not read here is left out.
func readRule(f *fwpmFilter) *wf.Rule {
	r := &wf.Rule{ID: f.id, KernelID: f.kernel, Name: windows.UTF16PtrToString(f.name),
		Layer: f.layer, Sublayer: f.sublayer, Action: wf.Action(f.action.kind),
		Persistent: f.flags&ruleStays != 0, BootTime: f.flags&ruleAtBoot != 0}
	if f.provider != nil {
		r.Provider = wf.ProviderID(*f.provider)
	}
	switch f.weight.kind {
	case kindUint8, kindUint64:
		r.Weight = f.weight.number()
	}
	for _, c := range unsafe.Slice(f.list, int(f.conditions)) {
		if v, read := readValue(c.field, &c.value); read {
			r.Conditions = append(r.Conditions, &wf.Match{Field: c.field, Op: wf.MatchType(c.match), Value: v})
		}
	}
	return r
}

// readValue is the value of a condition as the lock made it. A number is
// a number; where a number of 32 bits stands for an address of IPv4 it is
// one, in the order of the machine.
func readValue(field wf.FieldID, v *fwpValue) (value any, read bool) {
	address := field == wf.FieldIPRemoteAddress || field == wf.FieldIPLocalAddress
	switch v.kind {
	case kindUint8:
		return uint8(v.number()), true
	case kindUint16:
		return uint16(v.number()), true
	case kindUint32:
		n := uint32(v.number())
		if address {
			return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
		}
		return n, true
	case kindUint64:
		return v.number(), true
	case kindByteArray16:
		if !address {
			return nil, false
		}
		return netip.AddrFrom16(*(*[16]byte)(v.pointer())).Unmap(), true
	case kindV4AddrMask:
		if !address {
			return nil, false
		}
		m := (*fwpV4AddrAndMask)(v.pointer())
		return prefixOf(netip.AddrFrom4([4]byte{byte(m.addr >> 24), byte(m.addr >> 16), byte(m.addr >> 8), byte(m.addr)}),
			bits.OnesCount32(m.mask)), true
	case kindV6AddrMask:
		if !address {
			return nil, false
		}
		m := (*fwpV6AddrAndMask)(v.pointer())
		return prefixOf(netip.AddrFrom16(m.addr).Unmap(), int(m.length)), true
	}
	return nil, false
}

// prefixOf is the network of an address with the length of it, with what
// is beyond the network taken off. A length that is none gives the
// address alone, in the family it is.
func prefixOf(addr netip.Addr, length int) netip.Prefix {
	if length < 0 || length > addr.BitLen() {
		length = addr.BitLen()
	}
	return netip.PrefixFrom(addr, length).Masked()
}

// pathTooLong says whether the library cannot hand a path to the
// firewall: it panics on one of more than 2046 units of UTF-16, as it
// gives the string a buffer of 4096 bytes with its end (S6-15).
func pathTooLong(path string) bool {
	return len(utf16.Encode([]rune(path))) > 2046
}
