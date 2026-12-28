//go:build windows

package lock

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// The network lock on Windows: rules in the Windows Filtering Platform,
// under a provider and a sublayer of tuntap (playbook, M6, part 2). They
// are made after those of Tailscale (wf/firewall.go): what is allowed is
// permitted by rules of the highest weight, then what a network needs to
// work, and a rule of no weight blocks everything else.
//
// Every change of the rules is one change of the firewall, a transaction
// of the Windows Filtering Platform: nothing of it is in the system until
// it is committed, and then all of it is. So (R6-R01):
//
//   - A set is on only whole, with a block for every family and way, at
//     every place of the lock (see place). What is on is said to be on
//     only when a reading of the firewall finds those ten blocks.
//   - A change that is refused changes nothing: the rules that were on
//     still are, whole.
//   - A server that dies in a change leaves the rules as they were before
//     it: the firewall drops what was not committed when the session of
//     the server ends.
//   - What a server before this one left is replaced in one change: the
//     set asked for is made and what was left goes, together.

const (
	providerName = "tuntap"
	sublayerName = "tuntap"
	sessionName  = "tuntap network lock"
	sessionTell  = "rules that stop traffic from going around the tunnel"
	sublayerTell = "permits and blocks of tuntap"

	// sublayerDepth is the weight of our sublayer: the highest there is,
	// as WireGuard's. Sublayers are taken by weight, the highest first,
	// and a permit of another product in a sublayer above ours could
	// outrank the lock (S6-11). A sublayer of another weight, from a
	// version before this, is made again in the change that puts the
	// lock on (Enable).
	sublayerDepth = 0xffff
)

// The identifiers of our providers and sublayers are fixed, so that what a
// server that died left is found again. They were made once, for this.
//
// The lock can be on in two ways, and each has a provider and a sublayer
// of its own (see mode). The two share no object.
var (
	offMode = mode{
		name: providerName,
		provider: wf.ProviderID{Data1: 0x55a4ecf6, Data2: 0x2869, Data3: 0x498b,
			Data4: [8]byte{0x9a, 0x48, 0x38, 0xe4, 0x2c, 0x6c, 0x21, 0x4e}},
		sublayer: wf.SublayerID{Data1: 0x5a5a5c22, Data2: 0xeb08, Data3: 0x4c13,
			Data4: [8]byte{0x8b, 0xe5, 0x70, 0xf9, 0x73, 0x44, 0xf5, 0x0f}},
	}
	onMode = mode{
		name: providerName + " (kill switch)",
		provider: wf.ProviderID{Data1: 0x4bbf8fc4, Data2: 0x4585, Data3: 0x4cae,
			Data4: [8]byte{0x98, 0x5e, 0x20, 0x0f, 0xdb, 0x3c, 0x99, 0x00}},
		sublayer: wf.SublayerID{Data1: 0xcd4dd51d, Data2: 0x1923, Data3: 0x4686,
			Data4: [8]byte{0xb9, 0x65, 0x3b, 0x59, 0xe5, 0xce, 0x32, 0x05}},
		stay: true,
	}
)

// mode is one way the rules can be on. With the kill switch off they are
// made in a dynamic session, and go when the session ends: with the
// process, or at "down". With it on they are persistent, and stay until
// they are taken off by name.
//
// Each mode has a provider and a sublayer of its own. So one set is made
// complete before the other goes, and a whole set goes at once: a dynamic
// session ends, or a provider is taken off. A provider cannot be both, and
// taking one off and making it again would be a moment without the lock.
type mode struct {
	name     string
	provider wf.ProviderID
	sublayer wf.SublayerID
	stay     bool
}

// A rule of the lock stands at a place of the firewall, for a family and
// a way.
type place uint8

const (
	// atConnect is where a connection is made: by a program of this
	// machine, or by another machine to it. Only there can a rule name a
	// program and its user.
	atConnect place = iota
	// atTransport is where every packet of a connection goes by. The
	// blocks are there too (S6-17): a connection that was made while the
	// lock was off is cut when the lock goes on, as one made after it is
	// refused. What is permitted there is asked where the connection is
	// made; the permits are at both places, and at this one they name no
	// program and no user.
	atTransport
	// atForward is where Windows forwards a packet of another machine: a
	// virtual machine, WSL, or a machine behind this one (S6-04). A
	// client forwards nothing. A rule there names no way: a forwarded
	// packet is in at one card and out at another.
	atForward
	// atDiscard is where Windows throws away a packet that came in and
	// that nobody gets, and says whether the sender is told. Without a
	// rule there Windows answers a packet of TCP with a reset, though a
	// block threw it away, and the reset goes by none of the other
	// places. The firewall of Windows keeps it from that, but only while
	// its service runs: at a start of Windows that is seconds after the
	// lock (seen on Windows 11, 29 December 2026).
	atDiscard
)

// The parts of Windows that throw a packet away without a word, for the
// rules at atDiscard (FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP and
// the one of V6, fwpmu.h). The library knows them and does not give them.
var (
	silentDropV4 = wf.CalloutID{Data1: 0xeda08606, Data2: 0x2494, Data3: 0x4d78,
		Data4: [8]byte{0x89, 0xbc, 0x67, 0x83, 0x7c, 0x03, 0xb9, 0x69}}
	silentDropV6 = wf.CalloutID{Data1: 0x8693cc74, Data2: 0xa075, Data3: 0x4156,
		Data4: [8]byte{0xb4, 0x76, 0x92, 0x86, 0xee, 0xce, 0x81, 0x4e}}
)

// layerAt is the layer of a place, for a family and a way.
func layerAt(v4, outbound bool, at place) wf.LayerID {
	switch at {
	case atForward:
		if v4 {
			return wf.LayerIPForwardV4
		}
		return wf.LayerIPForwardV6
	case atDiscard:
		if v4 {
			return wf.LayerInboundTransportV4Discard
		}
		return wf.LayerInboundTransportV6Discard
	case atTransport:
		if v4 {
			if outbound {
				return wf.LayerOutboundTransportV4
			}
			return wf.LayerInboundTransportV4
		}
		if outbound {
			return wf.LayerOutboundTransportV6
		}
		return wf.LayerInboundTransportV6
	}
	if v4 {
		if outbound {
			return wf.LayerALEAuthConnectV4
		}
		return wf.LayerALEAuthRecvAcceptV4
	}
	if outbound {
		return wf.LayerALEAuthConnectV6
	}
	return wf.LayerALEAuthRecvAcceptV6
}

// The weights of our rules. Windows takes the rule with the highest weight
// that matches first, in these numbers from 0 to 15.
const (
	weightOurs  = 15 // the tunnel, the program's own way to the network, loopback
	weightKnown = 12 // DHCP, and the neighbour discovery of IPv6
	weightRest  = 0  // everything else
)

// linkLocal is fe80::/10, and the routers of it are asked at ff02::2.
// The servers of DHCP are asked at the broadcast of IPv4, and for IPv6 at
// ff02::1:2 and ff05::1:3 (RFC 8415, section 7.1).
var (
	linkLocal        = netip.MustParsePrefix("fe80::/10")
	linkLocalRouters = netip.MustParseAddr("ff02::2")
	broadcast        = netip.MustParseAddr("255.255.255.255")
	dhcpServers6     = netip.MustParseAddr("ff02::1:2")
	dhcpServers6Site = netip.MustParseAddr("ff05::1:3")
)

// session is what the lock does with one session on the firewall. It is
// a realSession there, and in the tests a stand-in that can fail at any
// step.
type session interface {
	AddProvider(*wf.Provider) error
	DeleteProvider(wf.ProviderID) error
	AddSublayer(*wf.Sublayer) error
	DeleteSublayer(wf.SublayerID) error
	AddRule(*wf.Rule) error
	DeleteRule(wf.RuleID) error
	// Rules is every rule the firewall has under one provider of ours,
	// the rules for the start of Windows too.
	Rules(provider wf.ProviderID) ([]*wf.Rule, error)
	Sublayers(providers ...wf.ProviderID) ([]*wf.Sublayer, error)
	Providers() ([]*wf.Provider, error)
	Close() error
	// begin, commit and abort make what the session changes in between
	// one change of the firewall: nothing of it is in the system until
	// it is committed, and then all of it is. A session that ends, with
	// a process that dies, ends its change uncommitted.
	begin() error
	commit() error
	abort() error
	// ended says whether the session is known to be gone: the firewall
	// ended it and said so, or it was closed. A change that fails, a
	// rule that cannot be read, say nothing of the kind (R6-R01g,
	// R6-R01h).
	ended() bool
}

// realSession is a session of the library of the firewall, with the
// change of one transaction of the Windows Filtering Platform.
//
// The library (github.com/tailscale/wf) has no call for a transaction,
// although the firewall has one, and it keeps the handle of its session
// to itself. So the three calls are made here, on that handle. The handle
// is found by its name in the session of the library, and if the library
// changes it is an error and not a guess (TestTheLibraryKeepsItsHandle).
type realSession struct {
	*wf.Session
	handle windows.Handle
	// aborted says that the firewall ended the session itself, and said
	// so (R6-R01h). closed says that this process ended it.
	aborted bool
	closed  bool
}

var (
	fwpuclnt           = windows.NewLazySystemDLL("fwpuclnt.dll")
	transactionBegin0  = fwpuclnt.NewProc("FwpmTransactionBegin0")
	transactionCommit0 = fwpuclnt.NewProc("FwpmTransactionCommit0")
	transactionAbort0  = fwpuclnt.NewProc("FwpmTransactionAbort0")
	engineClose0       = fwpuclnt.NewProc("FwpmEngineClose0")
)

// errSessionAborted is what the firewall gives when it ended the session
// itself. It is the one word of the firewall that a session is gone,
// handle or no handle.
var errSessionAborted = syscall.Errno(windows.FWP_E_SESSION_ABORTED)

// errEnded is what a session gives that is gone: nothing is asked of the
// firewall with its handle. (Closing a handle that is closed is not an
// error from the firewall: it is a crash of the process in it, as the
// live test found.)
var errEnded = errors.New("the session is gone")

// of is what a call on the session gave.
func (s *realSession) of(err error) error {
	if errors.Is(err, errSessionAborted) {
		s.aborted = true
	}
	return err
}

// gone is errEnded when the session is gone, and nil when it can be used.
func (s *realSession) gone() error {
	if s.ended() {
		return errEnded
	}
	return nil
}

// ended says whether the session is gone: the firewall ended it and said
// so, this process ended it, or it was closed and the library keeps no
// handle.
func (s *realSession) ended() bool {
	return s.closed || s.aborted || closedHandle(s.Session)
}

// closedHandle says whether the library closed the session: it keeps no
// handle then.
func closedHandle(s *wf.Session) bool {
	h, err := handleOf(s)
	return err == nil && h == 0
}

// Close ends the session, once, with the handle kept here. It can be
// asked again when the firewall refused it, because the library forgets
// its own handle after one try, closed or not (R6-R01i). The library is
// not asked to close too: that would close the same handle twice. A
// session the firewall ended is gone: there is nothing to close.
func (s *realSession) Close() error {
	if s.ended() {
		return nil
	}
	if err := call(engineClose0, uintptr(s.handle)); err != nil {
		return fmt.Errorf("closing the session on the firewall: %w", err)
	}
	s.closed = true
	return nil
}

func (s *realSession) AddProvider(p *wf.Provider) error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(s.Session.AddProvider(p))
}

func (s *realSession) DeleteProvider(id wf.ProviderID) error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(s.Session.DeleteProvider(id))
}

func (s *realSession) AddSublayer(sl *wf.Sublayer) error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(s.Session.AddSublayer(sl))
}

func (s *realSession) DeleteSublayer(id wf.SublayerID) error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(s.Session.DeleteSublayer(id))
}

func (s *realSession) AddRule(r *wf.Rule) error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(s.Session.AddRule(r))
}

func (s *realSession) DeleteRule(id wf.RuleID) error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(s.Session.DeleteRule(id))
}

// Rules is every rule the firewall has under a provider, the twins for
// the start of Windows too: a change works with them (read_windows.go).
// They are listed by the calls of the firewall itself, on the handle of
// the session: the library lists every rule of the system too, and fails
// on one it cannot read.
func (s *realSession) Rules(provider wf.ProviderID) ([]*wf.Rule, error) {
	if err := s.gone(); err != nil {
		return nil, err
	}
	rules, err := rulesEverywhere(s.handle, provider)
	return rules, s.of(err)
}

func (s *realSession) Sublayers(providers ...wf.ProviderID) ([]*wf.Sublayer, error) {
	if err := s.gone(); err != nil {
		return nil, err
	}
	sublayers, err := s.Session.Sublayers(providers...)
	return sublayers, s.of(err)
}

func (s *realSession) Providers() ([]*wf.Provider, error) {
	if err := s.gone(); err != nil {
		return nil, err
	}
	providers, err := s.Session.Providers()
	return providers, s.of(err)
}

func (s *realSession) begin() error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(call(transactionBegin0, uintptr(s.handle), 0))
}

func (s *realSession) commit() error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(call(transactionCommit0, uintptr(s.handle)))
}

func (s *realSession) abort() error {
	if err := s.gone(); err != nil {
		return err
	}
	return s.of(call(transactionAbort0, uintptr(s.handle)))
}

// call is one call on the interface of the firewall. What it gives that
// is not zero is the error of Windows.
func call(proc *windows.LazyProc, args ...uintptr) error {
	result, _, _ := proc.Call(args...)
	if result != 0 {
		return syscall.Errno(result)
	}
	return nil
}

// handleOf is the handle of a session of the library: a field of the
// library's that it does not give out (see realSession).
func handleOf(s *wf.Session) (windows.Handle, error) {
	field := reflect.ValueOf(s).Elem().FieldByName("handle")
	if !field.IsValid() || field.Kind() != reflect.Uintptr {
		return 0, errors.New("the library of the firewall changed: the handle of its session is not " +
			"where it was, and a change of the rules cannot be one change")
	}
	return windows.Handle(field.Uint()), nil
}

// newSession opens a session on the firewall of Windows. With dynamic,
// everything the session makes goes when it ends.
var newSession = func(dynamic bool) (session, error) {
	s, err := wf.New(&wf.Options{Name: sessionName, Description: sessionTell,
		Dynamic: dynamic})
	if err != nil {
		return nil, err
	}
	handle, err := handleOf(s)
	if err != nil {
		s.Close()
		return nil, err
	}
	return &realSession{Session: s, handle: handle}, nil
}

var (
	mu   sync.Mutex
	held *setOn // the set this process has on; nil with none
	// ending are sessions of this process that would not end when they
	// should have. The next change or the teardown ends them: none is
	// left behind (R6-R01i).
	ending []closer
)

// closer is all that is kept of a session that would not end.
type closer interface {
	Close() error
}

// endSession ends a session of this process. One that will not end is
// kept for the next change or the teardown (R6-R01i).
func endSession(s closer) error {
	if err := s.Close(); err != nil {
		ending = append(ending, s)
		return fmt.Errorf("a session of tuntap would not end: %w", err)
	}
	return nil
}

// endWhatIsLeft ends the sessions that a change before could not end.
// What will still not end stays for the next time. The caller has mu.
func endWhatIsLeft() error {
	var (
		errs []error
		stay []closer
	)
	for _, s := range ending {
		if err := s.Close(); err != nil {
			errs = append(errs, fmt.Errorf("a session of tuntap would still not end: %w", err))
			stay = append(stay, s)
		}
	}
	ending = stay
	return errors.Join(errs...)
}

// setOn is a set of rules that this process has on: the session that made
// it and holds it, what it was asked for, and its rules.
type setOn struct {
	s     session
	mode  mode
	opts  Options
	rules []wf.RuleID
}

// Enable is Locker.Enable. What is on when it returns is said. When
// something failed, it is read from the firewall, and when that cannot
// be read either, it is said to be not known (R6-R01). What this process
// has on is not what is on: a set of a server before this one can be.
func (Locker) Enable(o Options) (on bool, err error) {
	mu.Lock()
	defer mu.Unlock()
	rules, err := makeRules(o)
	if err != nil {
		return afterFailure(err)
	}
	want, other := offMode, onMode
	if o.Stay {
		want, other = onMode, offMode
	}
	old := held
	same := old != nil && old.mode == want
	var (
		s     session
		added []*wf.Rule
	)
	if same {
		// A set of this process in the same mode is changed in its own
		// session: its provider and its sublayer are that session's, and
		// another one cannot add to them.
		s = old.s
	} else if s, err = newSession(!want.stay); err != nil {
		return afterFailure(fmt.Errorf("opening the firewall of Windows: %w", err))
	}
	err = change(s, func() error {
		// What is under the provider of the mode, beside the old set.
		left, err := rulesOf(s, want.provider)
		if err != nil {
			return err
		}
		// The provider and the sublayer of the mode are made where they
		// are not: a server before this one may have left them.
		if there, err := hasProvider(s, want.provider); err != nil {
			return err
		} else if !there {
			if err := s.AddProvider(&wf.Provider{ID: want.provider, Name: want.name,
				Persistent: want.stay}); err != nil {
				return fmt.Errorf("making the provider of tuntap: %w", err)
			}
		}
		// A sublayer of another weight (0, from a version before
		// S6-11) is made again. Its rules go first, the permits and then
		// the blocks: the firewall refuses to delete a sublayer that has
		// a rule. They are the rules that the change replaces, so nothing
		// is lost: all of it is in the system only when it is committed.
		sublayer, err := sublayerOf(s, want)
		if err != nil {
			return err
		}
		if sublayer != nil && sublayer.Weight != sublayerDepth {
			err := errors.Join(takeRules(s, ruleIDs(permits(left, true))),
				takeRules(s, ruleIDs(permits(left, false))), s.DeleteSublayer(want.sublayer))
			if err != nil {
				return fmt.Errorf("making the sublayer of tuntap anew: %w", err)
			}
			sublayer, left = nil, nil
		}
		if sublayer == nil {
			if err := s.AddSublayer(&wf.Sublayer{ID: want.sublayer, Name: sublayerName,
				Description: sublayerTell, Weight: sublayerDepth, Provider: want.provider,
				Persistent: want.stay}); err != nil {
				return fmt.Errorf("making the sublayer of tuntap: %w", err)
			}
		}
		// The rules, the block first. They are in the system only with
		// all the rest of the change, when it is committed.
		for _, r := range rules {
			// A twin for the start of Windows is never one that stays:
			// the firewall refuses a rule that is both.
			r.Provider, r.Sublayer = want.provider, want.sublayer
			r.Persistent = want.stay && !r.BootTime
			if err := s.AddRule(r); err != nil {
				return fmt.Errorf("making the rule %q: %w", r.Name, err)
			}
			added = append(added, r)
		}
		// What enforced before goes, in the same change: what a server
		// before this one left, and the old set when it stays (it is
		// under the provider of the other mode). An old set that goes
		// with its session is left alone here: that session ends after
		// this change, and takes the set with it.
		var errs []error
		if old == nil || old.mode.stay {
			errs = append(errs, takeOff(s, other))
		}
		return errors.Join(append(errs, takeRules(s, ruleIDs(left)))...)
	})
	if err == nil {
		held = &setOn{s: s, mode: want, opts: o, rules: ruleIDs(added)}
		// The rules asked for are on. The session of the rules of
		// before ends now: a set that goes with its session goes with
		// it. Will it not end, that is said, with the rules of it still
		// on, and the session is kept (R6-R01i).
		var errs []error
		errs = append(errs, endWhatIsLeft())
		if old != nil && !same {
			errs = append(errs, endSession(old.s))
		}
		if left := errors.Join(errs...); left != nil {
			return true, &Behind{Err: left}
		}
		return true, nil
	}
	var errs []error
	if same && s.ended() {
		// The session of the set of this process is gone (R6-R01e): a
		// dynamic one took its rules. Its handle is released, so that
		// this process uses it no more (R6-R01h), and the set is no
		// longer the set of this process: what is on is what the
		// firewall has, and the next call works from there. Only a
		// session that is gone counts: one whose rules cannot be read
		// is kept, with its rules, and the next change is made in it
		// or the teardown ends it. It is never left behind (R6-R01g).
		errs = append(errs, endSession(s))
		held = nil
	} else if !same {
		// The session of the change that was not made.
		errs = append(errs, endSession(s))
	}
	errs = append(errs, endWhatIsLeft())
	return afterFailure(errors.Join(append([]error{err}, errs...)...))
}

// Disable is Locker.Disable. on says whether a whole lock is still on
// when it returns, read from the firewall when something went wrong.
func (Locker) Disable() (on bool, err error) {
	mu.Lock()
	defer mu.Unlock()
	var errs []error
	if held != nil {
		// A set that goes with its session goes whole when it ends. One
		// that stays has its rules taken off below, and its session
		// ends all the same.
		errs = append(errs, endSession(held.s))
		held = nil
	}
	errs = append(errs, endWhatIsLeft())
	s, err := newSession(false)
	if err != nil {
		errs = append(errs, fmt.Errorf("opening the firewall of Windows: %w", err))
	} else {
		errs = append(errs, change(s, func() error {
			return errors.Join(takeOff(s, onMode), takeOff(s, offMode))
		}), endSession(s))
	}
	if err := errors.Join(errs...); err != nil {
		return afterFailure(err)
	}
	return false, nil
}

// change is doer as one change of the firewall. It is in the system when
// doer returns nil and the change is committed; it is not in the system
// at all when doer fails or the commit is refused. The error says which.
// (A server that dies in between is the firewall's to undo: it drops what
// was not committed when the session ends.)
//
// The session is left open, whatever went wrong: a session that holds the
// rules of this process keeps them. When even the abandoning of the
// change is refused, what the session changed stays with it, unseen by
// the system, until the next change abandons it (R6-R01e).
func change(s session, doer func() error) error {
	if err := s.begin(); err != nil {
		errs := []error{fmt.Errorf("beginning the change of the firewall: %w", err)}
		// A change of before may still be open in this session, from
		// an abandoning that was refused. It is abandoned now (when
		// there is none, that is nothing), and begun again.
		s.abort()
		if err := s.begin(); err != nil {
			return errors.Join(append(errs, fmt.Errorf("beginning the change of the firewall again: %w", err))...)
		}
	}
	err := doer()
	if err == nil {
		if err := s.commit(); err == nil {
			return nil
		}
		err = fmt.Errorf("committing the change of the firewall: %w", err)
	}
	// Not made. What was changed so far is abandoned, as the firewall
	// does with a change that was not committed. What is on afterwards
	// is read by the caller, and not assumed.
	if aerr := s.abort(); aerr != nil {
		return errors.Join(err, fmt.Errorf("abandoning the change of the firewall: %w", aerr))
	}
	return err
}

// afterFailure is what is on after err happened, read from the firewall.
// When that cannot be read either, it is not known: off is said, and the
// error says both (R6-R01d, R6-R01f).
func afterFailure(err error) (bool, error) {
	on, verr := coverage()
	if verr != nil {
		return false, errors.Join(err, fmt.Errorf("whether the network lock is on is not known: %w", verr))
	}
	return on, err
}

// coverage reads from the firewall whether a whole lock of ours is on: a
// block for every family and way, under a provider of ours. The session
// of the reading ends with it. Would it not end, that is said with the
// rest, and it is kept for the next change or the teardown (R6, ninth
// review): no error is dropped.
func coverage() (on bool, err error) {
	state, err := readState()
	return state.On, err
}

// reader is what a reading of the firewall needs of a session: the rules
// of ours, and an end.
type reader interface {
	Rules(provider wf.ProviderID) ([]*wf.Rule, error)
	Close() error
}

var (
	engineOpen0    = fwpuclnt.NewProc("FwpmEngineOpen0")
	authnServiceNT = 10 // RPC_C_AUTHN_WINNT: the user of this process
)

// openReader is a session on the firewall that was opened for a reading
// only, by the call of the firewall itself.
type openReader struct {
	handle windows.Handle
}

func (r *openReader) Rules(provider wf.ProviderID) ([]*wf.Rule, error) {
	return rulesUnder(r.handle, provider)
}

func (r *openReader) Close() error {
	if r.handle == 0 {
		return nil
	}
	err := call(engineClose0, uintptr(r.handle))
	r.handle = 0
	return err
}

// newReader opens a session on the firewall for a reading. It is not the
// session of the library (newSession): that one lists every layer of the
// system before it answers, and the state is read often, by "status" and
// by the server while the tunnel is up (S6-12).
var newReader = func() (reader, error) {
	var handle windows.Handle
	if err := call(engineOpen0, 0, uintptr(authnServiceNT), 0, 0, uintptr(unsafe.Pointer(&handle))); err != nil {
		return nil, err
	}
	return &openReader{handle: handle}, nil
}

// readState is what the firewall has of the lock, read in a session of
// its own. The session ends with the reading. Would it not end, that is
// said with the rest, and it is kept for the next change or the teardown
// (R6, ninth review): no error is dropped.
func readState() (state State, err error) {
	r, err := newReader()
	if err != nil {
		return state, fmt.Errorf("opening the firewall of Windows: %w", err)
	}
	state, err = stateOf(r)
	return state, errors.Join(err, endSession(r))
}

// stateOf reads in a session what the firewall has of the lock.
func stateOf(s reader) (State, error) {
	stays, err := rulesOf(s, onMode.provider)
	if err != nil {
		return State{}, err
	}
	goes, err := rulesOf(s, offMode.provider)
	if err != nil {
		return State{}, err
	}
	// A set that stays is said when it is whole; one of the other mode
	// can be there for a moment with it, while they are changed.
	switch {
	case covers(stays):
		return State{On: true, Stays: true, AsMade: true}, nil
	case covers(goes):
		return State{On: true, AsMade: true}, nil
	}
	return State{}, nil
}

// State is Locker.State.
func (Locker) State() (State, error) {
	return readState()
}

// blockLayers are the layers a set blocks: both families, both ways, at
// every place. A lock is on when each has a block.
var blockLayers = []wf.LayerID{
	wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6,
	wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6,
	wf.LayerOutboundTransportV4, wf.LayerOutboundTransportV6,
	wf.LayerInboundTransportV4, wf.LayerInboundTransportV6,
	wf.LayerIPForwardV4, wf.LayerIPForwardV6,
}

// covers says whether among the rules there is a block for every family,
// way and place. A rule for the start of Windows only is no block: it is
// in force until the filtering engine has started, and no more.
func covers(rules ...[]*wf.Rule) bool {
	there := map[wf.LayerID]bool{}
	for _, rs := range rules {
		for _, r := range rs {
			if r.Action == wf.ActionBlock && !r.BootTime {
				there[r.Layer] = true
			}
		}
	}
	for _, layer := range blockLayers {
		if !there[layer] {
			return false
		}
	}
	return true
}

// hasProvider says whether the firewall has a provider with that identifier.
func hasProvider(s session, id wf.ProviderID) (bool, error) {
	providers, err := s.Providers()
	if err != nil {
		return false, fmt.Errorf("looking for the provider of tuntap: %w", err)
	}
	for _, p := range providers {
		if p.ID == id {
			return true, nil
		}
	}
	return false, nil
}

// sublayerOf is the sublayer of a mode as the firewall has it, and nil
// when it has none.
func sublayerOf(s session, m mode) (*wf.Sublayer, error) {
	sublayers, err := s.Sublayers(m.provider)
	if err != nil {
		return nil, fmt.Errorf("looking for the sublayer of tuntap: %w", err)
	}
	for _, sl := range sublayers {
		if sl.ID == m.sublayer {
			return sl, nil
		}
	}
	return nil, nil
}

// takeOff takes off what there is of a mode: its rules, the block first,
// then its sublayers and its provider. With nothing there it does
// nothing. What is refused is given back: the change is then not made.
func takeOff(s session, m mode) error {
	rules, err := rulesOf(s, m.provider)
	if err != nil {
		return err
	}
	errs := []error{takeRules(s, ruleIDs(permits(rules, false))),
		takeRules(s, ruleIDs(permits(rules, true)))}
	if sublayers, err := s.Sublayers(m.provider); err == nil {
		for _, sublayer := range sublayers {
			if err := s.DeleteSublayer(sublayer.ID); err != nil {
				errs = append(errs, fmt.Errorf("taking the sublayer of tuntap off: %w", err))
			}
		}
	} else {
		errs = append(errs, fmt.Errorf("looking for the sublayer of tuntap: %w", err))
	}
	if providers, err := s.Providers(); err == nil {
		for _, p := range providers {
			if p.ID == m.provider {
				if err := s.DeleteProvider(m.provider); err != nil {
					errs = append(errs, fmt.Errorf("taking the provider of tuntap off: %w", err))
				}
			}
		}
	} else {
		errs = append(errs, fmt.Errorf("looking for the provider of tuntap: %w", err))
	}
	return errors.Join(errs...)
}

// takeRules takes rules off by their identifier. What is refused is given
// back.
func takeRules(s session, ids []wf.RuleID) error {
	var errs []error
	for _, id := range ids {
		if err := s.DeleteRule(id); err != nil {
			errs = append(errs, fmt.Errorf("taking a rule of tuntap off: %w", err))
		}
	}
	return errors.Join(errs...)
}

// ruleIDs is the identifiers of rules.
func ruleIDs(rules []*wf.Rule) []wf.RuleID {
	ids := make([]wf.RuleID, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	return ids
}

// permits is the rules that permit, or all the others: those that block and
// those that silence. No kind of rule is in neither: one that a teardown
// passed over would keep the sublayer, and the whole lock, on.
func permits(rules []*wf.Rule, permit bool) []*wf.Rule {
	var some []*wf.Rule
	for _, r := range rules {
		if (r.Action == wf.ActionPermit) == permit {
			some = append(some, r)
		}
	}
	return some
}

// rulesOf is every rule Windows has under a provider of ours.
func rulesOf(s reader, provider wf.ProviderID) ([]*wf.Rule, error) {
	rules, err := s.Rules(provider)
	if err != nil {
		return nil, fmt.Errorf("reading the rules of the firewall: %w", err)
	}
	return rules, nil
}

// programRule names the rules that let the program send on by the
// network card for the machine: TCP, UDP, the ping and its answer.
const programRule = "of the program to the network"

// The types of ICMP that a ping is: a request on its way out, and a reply
// on its way back.
const (
	echoRequest = 8
	echoReply   = 0
)

// userSID is the account of the user this program runs as. It is asked of
// the token of the process, and is another in the tests when no token
// can be asked.
var userSID = func() (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// executable is the path of this program, and is another in the tests.
var executable = os.Executable

// oursOnly is the condition on the user for the exception for the
// program (S6-10): the connection is the program's as this user runs it,
// and not
// any process of tuntap.exe. A normal user can start one without the
// rights of an administrator and put code into it; the server runs as
// SYSTEM. The firewall has a security descriptor as the value, and it
// matches when the token of the program may match a filter by it (CC):
// here the account of this user, and no one else.
func oursOnly() (*wf.Match, error) {
	sid, err := userSID()
	if err != nil {
		return nil, fmt.Errorf("finding the user of this program: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;CC;;;" + sid + ")")
	if err != nil {
		return nil, fmt.Errorf("making the right of this program for the firewall: %w", err)
	}
	return &wf.Match{Field: wf.FieldALEUserID, Op: wf.MatchTypeEqual, Value: sd}, nil
}

// makeRules is every rule of the lock, in the order in which they are
// made: the block first, then what is permitted, the most before the rest
// (see Enable). Each has an identifier of its own.
//
// A set has its blocks at the three places, and its permits where the
// connection is made and where its packets go by. With the kill switch
// on, the rules that need no tunnel have a twin for the start of Windows
// where the packets go by and where they are forwarded (S6-14): the rules
// that stay are loaded when the filtering engine starts, and a capture of
// a restart showed 19 seconds before that. A twin is in force from the
// first packet until then, and it is never one that stays: the firewall
// refuses a rule that is both. It takes a twin only under a provider and a
// sublayer that stay, which is what the kill switch makes.
func makeRules(o Options) ([]*wf.Rule, error) {
	exe, err := executable()
	if err != nil {
		return nil, fmt.Errorf("finding the path of this program: %w", err)
	}
	if pathTooLong(exe) {
		return nil, errors.New("the path of this program is too long for the firewall of Windows: " + exe)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		return nil, fmt.Errorf("finding how the firewall names %s: %w", exe, err)
	}
	ours, err := oursOnly()
	if err != nil {
		return nil, err
	}
	udp := &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoUDP}
	port := func(field wf.FieldID, number int) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: uint16(number)}
	}
	address := func(field wf.FieldID, a any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: a}
	}
	icmpType := func(number int) *wf.Match { return port(wf.FieldIPLocalPort, number) }
	icmpCode := func(number int) *wf.Match { return port(wf.FieldIPRemotePort, number) }
	icmpv6 := &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual,
		Value: wf.IPProtoICMPV6}
	neighbour := func(number int, remote any) []*wf.Match {
		m := []*wf.Match{icmpv6, icmpType(number), icmpCode(0)}
		if remote != nil {
			m = append(m, address(wf.FieldIPRemoteAddress, remote))
		}
		return m
	}
	loopback := &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet,
		Value: wf.ConditionFlagIsLoopback}

	var rs []*wf.Rule
	// add makes a rule for each family and way there, at a place. A twin
	// for the start of Windows (boot) is made only where the packets go
	// by and where they are forwarded: no connection is made then, as no
	// program runs.
	add := func(at place, boot bool, name string, weight uint64, ipv4, ipv6, inbound, outbound bool,
		action wf.Action, conditions ...*wf.Match) {
		if boot && at == atConnect {
			return
		}
		type way struct {
			there bool
			name  string
		}
		outIn := []way{{outbound, "outbound"}, {inbound, "inbound"}}
		forward := []way{{true, "forward"}}
		for _, family := range []struct {
			there, v4 bool
			name      string
		}{{ipv4, true, "IPv4"}, {ipv6, false, "IPv6"}} {
			ways := outIn
			if at == atForward {
				ways = forward
			}
			// Only a rule that silences names a part of Windows.
			var callout wf.CalloutID
			if action == wf.ActionCalloutTerminating {
				callout = silentDropV6
				if family.v4 {
					callout = silentDropV4
				}
			}
			for _, w := range ways {
				if !family.there || !w.there {
					continue
				}
				id, err := windows.GenerateGUID()
				if err != nil {
					panic(err) // never: Windows makes a number
				}
				// The provider, the sublayer and whether it stays
				// are those of the mode the set is made for (Enable).
				rs = append(rs, &wf.Rule{
					ID:         wf.RuleID(id),
					Name:       fmt.Sprintf("%s %s %s (%s)", verb(action), w.name, name, family.name),
					Layer:      layerAt(family.v4, w.name != "inbound", at),
					Weight:     weight,
					Conditions: conditions,
					Action:     action,
					Callout:    callout,
					BootTime:   boot,
				})
			}
		}
	}

	// The blocks come first, at the three places: they are made before
	// the permits (see Enable). Where a packet is forwarded there is no
	// permit (S6-04): a client forwards nothing, so Windows forwards
	// nothing. WSL, Docker and virtual machines on a client are not
	// supported (BUILD.md).
	// Where the packets go by, and where they are forwarded, the blocks
	// come in twice with the kill switch on: a twin is in force at the
	// start of Windows too.
	add(atConnect, false, "that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)
	add(atTransport, false, "that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)
	add(atForward, false, "that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)
	if o.Stay {
		add(atTransport, true, "that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)
		add(atForward, true, "that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)
	}

	// What is thrown away is thrown away without a word. Not on loopback:
	// a program that asks for a closed port of its own machine is told so
	// at once, and does not wait. And not on the tunnel, where everything
	// goes as it is.
	notLoopback := &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet,
		Value: wf.ConditionFlagIsLoopback}
	quiet := []*wf.Match{notLoopback}
	if o.Tunnel != 0 {
		quiet = append(quiet, &wf.Match{Field: wf.FieldIPLocalInterface,
			Op: wf.MatchTypeNotEqual, Value: o.Tunnel})
	}
	add(atDiscard, false, "that nobody gets", weightRest, true, true, true, false,
		wf.ActionCalloutTerminating, quiet...)
	if o.Stay {
		add(atDiscard, true, "that nobody gets", weightRest, true, true, true, false,
			wf.ActionCalloutTerminating, notLoopback)
	}

	// permit is what goes through: where the connection is made, with
	// more named there, and where its packets go by. With twin, the rule
	// has one for the start of Windows where the packets go by. The
	// tunnel is the only one without: there is none then.
	permit := func(twin bool, name string, weight uint64, ipv4, ipv6, inbound, outbound bool,
		more []*wf.Match, conditions ...*wf.Match) {
		add(atConnect, false, name, weight, ipv4, ipv6, inbound, outbound, wf.ActionPermit,
			append(append([]*wf.Match{}, conditions...), more...)...)
		add(atTransport, false, name, weight, ipv4, ipv6, inbound, outbound, wf.ActionPermit, conditions...)
		if twin && o.Stay {
			add(atTransport, true, name, weight, ipv4, ipv6, inbound, outbound, wf.ActionPermit, conditions...)
		}
	}

	permit(true, "on loopback", weightOurs, true, true, true, true, nil, loopback)
	{
		// The program is what sends on for the machine, as there is no
		// tunnel between machines (M-Fixing): TCP and UDP, in both
		// families, and the ping of IPv4 on its way out and its answer on
		// the way back. To every address: the lists say where a connection
		// of the machine may go, and this is the program's own socket that
		// goes there. On every interface but the tunnel, where everything
		// goes as it is. And it is this user's program (S6-10), named
		// where the connection is made. No twin for the start of Windows
		// (S6-14).
		mine := []*wf.Match{address(wf.FieldALEAppID, appID), ours}
		var notTunnel []*wf.Match
		if o.Tunnel != 0 {
			notTunnel = []*wf.Match{{Field: wf.FieldIPLocalInterface,
				Op: wf.MatchTypeNotEqual, Value: o.Tunnel}}
		}
		protocol := func(p wf.IPProto) []*wf.Match {
			return append(slices.Clone(notTunnel), &wf.Match{Field: wf.FieldIPProtocol,
				Op: wf.MatchTypeEqual, Value: p})
		}
		permit(false, programRule+", TCP", weightOurs, true, true, true, true, mine,
			protocol(wf.IPProtoTCP)...)
		permit(false, programRule+", UDP", weightOurs, true, true, true, true, mine,
			protocol(wf.IPProtoUDP)...)
		permit(false, programRule+", a ping", weightOurs, true, false, false, true, mine,
			append(protocol(wf.IPProtoICMP), icmpType(echoRequest), icmpCode(0))...)
		permit(false, programRule+", the answer of a ping", weightOurs, true, false, true, false, mine,
			append(protocol(wf.IPProtoICMP), icmpType(echoReply), icmpCode(0))...)
	}
	// With no tunnel (0) there is nothing to let through: the tunnel is
	// not up, and the lock is on because it should be (kill switch). A
	// twin needs none: there is no tunnel at the start of Windows.
	if o.Tunnel != 0 {
		permit(false, "on the tunnel", weightOurs, true, true, true, true, nil,
			address(wf.FieldIPLocalInterface, o.Tunnel))
	}

	// A request of DHCP goes to the broadcast and nowhere else, as in
	// Tailscale and WireGuard (S6-03): with no address, a program that
	// takes the port 68 could talk to the port 67 of any host of the
	// internet around the tunnel. A lease is renewed by broadcast then
	// (at T2, RFC 2131), and not at T1 to the server by its address.
	permit(true, "DHCP request", weightKnown, true, false, false, true, nil,
		udp, port(wf.FieldIPLocalPort, 68), port(wf.FieldIPRemotePort, 67),
		address(wf.FieldIPRemoteAddress, broadcast))
	permit(true, "DHCP response", weightKnown, true, false, true, false, nil,
		udp, port(wf.FieldIPLocalPort, 68), port(wf.FieldIPRemotePort, 67))
	// To the servers of DHCPv6 only (S6-03). Two conditions of one field
	// are either of them, for the firewall.
	permit(true, "DHCPv6 request", weightKnown, false, true, false, true, nil,
		udp, address(wf.FieldIPLocalAddress, linkLocal),
		port(wf.FieldIPLocalPort, 546), port(wf.FieldIPRemotePort, 547),
		address(wf.FieldIPRemoteAddress, dhcpServers6),
		address(wf.FieldIPRemoteAddress, dhcpServers6Site))
	permit(true, "DHCPv6 response", weightKnown, false, true, true, false, nil,
		udp, address(wf.FieldIPLocalAddress, linkLocal),
		port(wf.FieldIPLocalPort, 546), port(wf.FieldIPRemotePort, 547),
		address(wf.FieldIPRemoteAddress, linkLocal))
	// The type and the code of ICMP are told as a port of each way where
	// the packets go by too (measured on Windows 10): the type is the
	// local one, in and out.
	permit(true, "neighbour discovery: router solicitation", weightKnown, false, true, false, true, nil,
		neighbour(133, linkLocalRouters)...)
	permit(true, "neighbour discovery: router advertisement", weightKnown, false, true, true, false, nil,
		neighbour(134, linkLocal)...)
	permit(true, "neighbour discovery: neighbour solicitation", weightKnown, false, true, true, true, nil,
		neighbour(135, nil)...)
	permit(true, "neighbour discovery: neighbour advertisement", weightKnown, false, true, true, true, nil,
		neighbour(136, nil)...)
	permit(true, "neighbour discovery: redirect", weightKnown, false, true, true, false, nil,
		neighbour(137, linkLocal)...)
	return rs, nil
}

// verb names what a rule does, for who reads the rules of the firewall.
func verb(action wf.Action) string {
	switch action {
	case wf.ActionPermit:
		return "permit"
	case wf.ActionCalloutTerminating:
		return "silence"
	}
	return "block"
}
