//go:build darwin

package lock

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tempfile"
)

// The network lock on macOS: rules in the packet filter of the system, pf
// (playbook, M6, part 2). They are in an anchor of our own,
// com.skycoin.tuntap, as Apple asks of every program that uses pf
// (/etc/pf.conf): the main ruleset names the anchor, and loads it from a
// file of ours at every boot. Nothing of Apple's rules is changed but the
// lines that name the anchor, which install puts there and uninstall
// takes away. pf is enabled and disabled by its reference count
// (pfctl -E and -X), so that it stays on for whoever else uses it. The lock
// has a reference of its own also when pf is on already: when the other
// program lets pf go, pf stays on for the lock.
//
// Every rule of the anchor is quick, so that it is decided there and not
// by what comes after it in the rules of Apple. What goes through:
//
//   - the loopback, and the adapter: what goes out there is the tunnel
//     itself;
//   - what the program itself sends on by the network card, from sockets
//     bound to it (M-Fixing): TCP and UDP of root, and the pings. pf
//     finds the socket of a connection of TCP or UDP, and with it its
//     user and its group; it finds none for ICMP, so the rule that lets
//     the pings of the program through lets every ping through. It is
//     there only while there is an adapter, and so a server: the owner
//     accepted that, and the rules without an adapter let no ping out
//     (S7-01). A rule cannot name a program, so it names a group that
//     the service alone is in (OnlyGroup): another program of root is
//     stopped, unless it takes that group itself, which only root can. With no such group
//     ("tuntap run" where nothing is installed) every program of root
//     passes. Windows names the program, which is more. A CX process is
//     not let through: it runs under
//     an account of its own (package svc), so what it sends goes by the
//     routes, into the tunnel;
//   - what a network needs to work: DHCP, of root alone, as macOS asks
//     with (S7-02), and the neighbour discovery of IPv6.
//
// pf remembers what a rule let through (its states), and lets what belongs
// to it through without asking the rules again, also after the rules
// changed: a ping or a datagram of before goes on for as long as it is
// sent. So the states are cleared when the lock goes on, when the adapter
// is another one or gone, and when the server is dead (Rest). What pf
// remembers for other programs goes with them: under the lock it is to be
// stopped too.
//
// Everything else is stopped: a connection of TCP is to be refused at
// once, a datagram of UDP gets no way, and the rest is dropped. What
// comes in unsolicited is dropped. A connection that was made while the
// lock was off is cut when the lock goes on: its packets find no state
// (S6-17).
//
// Less than was meant: the rules
// ask pf to answer a blocked connection of TCP with a reset, and pf does
// so only for a packet whose checksum it could check (pf_test_rule in
// XNU). A machine that leaves the checksum of what it sends to its
// network card does not pass that: there the connection is dropped, and
// the program waits for its own time-out instead of getting "connection
// refused" (macOS 27.2, 21 December 2026). Nothing gets through either
// way; a program only learns it later.
//
// A change of the rules loads the whole anchor anew. pfctl reads the
// rules first, without loading them (pfctl -n), so that what it refuses
// changes nothing. What is on is read from pf after every change, and
// from time to time by the server: a whole lock is one with a block for
// every family and way, under an anchor that the main ruleset names.
//
// With the kill switch on, the file of the anchor holds the rules that
// need no adapter: at a boot they are loaded as they are, and the server
// puts them on with the adapter as soon as it starts. Between the boot
// and that moment nothing is stopped: pf is not enabled at a boot on
// macOS, and nothing enables it before the server does (less than
// Windows gives, whose rules are in force from the first packet, S6-14).

// Anchor is the name of our anchor in pf, and of the lines that name it in
// the main ruleset of pf.
const Anchor = "com.skycoin.tuntap"

// pfctlTool is pfctl, by its full path: no folder of a normal account is
// asked for it.
const pfctlTool = "/sbin/pfctl"

// Every rule of the lock has a label, by which it is known among the rules
// of pf. The rules that stay (the kill switch) have their own.
const (
	labelName = "tuntap"
	stayLabel = "tuntap.stay"
)

// pfctlTimeout is how long pfctl may take. It answers at once.
const pfctlTimeout = 30 * time.Second

// Where the lock keeps its files: the main ruleset of pf, and the file of
// the anchor in the state folder, which the main ruleset loads at every
// boot. A test points them at a folder of its own.
var (
	mainRules = "/etc/pf.conf"
	anchorAt  = func() string {
		return filepath.Join(state.DefaultDir(), "pf.conf")
	}
)

// The lines that name the anchor in the main ruleset, as install puts them
// there. They come before every rule of Apple's, so that ours are asked
// first. ANCHOR_FILE is the file of the anchor.
const anchorBlock = `#
# tuntap (` + Anchor + `): the network lock of tuntap, when it is on.
# "tuntap uninstall" takes these lines away.
#
anchor "` + Anchor + `"
load anchor "` + Anchor + `" from "ANCHOR_FILE"

`

// change keeps the changes of the rules one at a time: the server makes
// them in turn, but "kill-switch off" is asked without the server.
var change sync.Mutex

// enabled says whether this process took a reference of pf. pf counts who
// enabled it, and a reference is let go by the token that pfctl gave for
// it, "pfctl -X token" (tokenOf). The token is in a file (tokensAt), so
// that a server that was killed leaves it to the next one, or to "tuntap
// uninstall". noToken says that pfctl named none: that reference cannot be
// let go, and the lock going off says so.
var (
	enabled bool
	noToken bool
)

// tokensAt is the file of the tokens, one to a line, next to the file of
// the anchor. More than one is there only when a change was cut short.
func tokensAt() string { return filepath.Join(filepath.Dir(anchorAt()), "pf.token") }

// ownGroup is the group that the rules ask of what the program sends, as
// OnlyGroup set it; 0 when they ask for root alone.
var ownGroup atomic.Int64

// OnlyGroup makes the rules let through what the group with the number gid
// sends as root, and not every program of root. The service is in a group
// of its own (package svc), and says it here before the lock goes on.
func OnlyGroup(gid int) { ownGroup.Store(int64(gid)) }

// made is the name of the adapter in the rules this process loaded last:
// "" when they name none, and when this process loaded none. madeMu keeps
// it, as the server reads it (State) while a change may write it.
var (
	madeMu sync.Mutex
	made   string
)

// pfctl runs pfctl with args and returns what it printed. A test stands in
// for it.
var pfctl = runPfctl

func runPfctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pfctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, pfctlTool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("pfctl %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Enable puts the rules on (Locker). Tunnel is the interface of the
// adapter, as netcfg.TunnelID gives it; 0 when there is none.
func (Locker) Enable(opts Options) (on bool, err error) {
	change.Lock()
	defer change.Unlock()
	if err := ensureAnchor(); err != nil {
		return false, err
	}
	name := ""
	if opts.Tunnel != 0 {
		iface, err := net.InterfaceByIndex(int(opts.Tunnel))
		if err != nil {
			return false, fmt.Errorf("finding the adapter with the index %d: %w",
				opts.Tunnel, err)
		}
		name = iface.Name
	}
	if err := loadRules(ruleset(name, opts.Stay)); err != nil {
		what, _ := Locker{}.State()
		return what.On, err
	}
	madeMu.Lock()
	another := made != name
	made = name
	madeMu.Unlock()
	// What pf remembers from before these rules is cleared below. Rules
	// changed for the same adapter keep it: it is what the program sends on
	// for the machine now, and a connection would be cut without need.
	forget := another || !enabled
	// The file of the anchor is what a boot loads: with the kill switch
	// on, the rules that need no adapter; with it off, nothing, so that no
	// boot brings a lock nobody asked for. With no file there is no lock
	// installed, and nothing is made.
	boot := ""
	if opts.Stay {
		boot = ruleset("", true)
	}
	if err := writeAnchorFile(boot); err != nil {
		what, _ := Locker{}.State()
		return what.On, err
	}
	if err := enablePF(); err != nil {
		what, _ := Locker{}.State()
		return what.On, err
	}
	what, err := Locker{}.State()
	if err != nil {
		return false, err
	}
	if !what.On {
		if main, err := pfctl("-sr"); err == nil && ruleBefore(main) != "" {
			return false, fmt.Errorf("a rule of pf that comes before those of tuntap lets traffic "+
				"through: %q. Take it out of %s, or end the program that put it there",
				ruleBefore(main), mainRules)
		}
	}
	if forget {
		if err := clearStates(); err != nil {
			// The rules are on; what was let through before may still go.
			return what.On, &Behind{Err: err}
		}
	}
	return what.On, nil
}

// clearStates makes pf forget what it let through, so that every packet is
// asked of the rules that are on now.
func clearStates() error {
	if _, err := pfctl("-F", "states"); err != nil {
		return fmt.Errorf("making pf forget what it let through before: %w", err)
	}
	return nil
}

// Rest leaves the lock as it is to be without a server, when the kill
// switch is on: the rules that a boot loads, which name no adapter and let
// no ping out, and nothing remembered of what the server let through. The
// guard of the service asks for it when the server is gone. The name of the
// adapter must go too: another program may get an adapter of that name. A
// lock that is not on is not put on.
func (Locker) Rest() error {
	change.Lock()
	defer change.Unlock()
	if what, err := (Locker{}).State(); err == nil && !what.On {
		return nil
	}
	rules, err := os.ReadFile(anchorAt())
	if err != nil {
		return fmt.Errorf("reading the rules that stay: %w", err)
	}
	if what := readRules(string(rules)); !what.On || !what.Stays {
		return fmt.Errorf("%s holds no whole lock that stays, so the rules are left as they are", anchorAt())
	}
	if err := loadRules(string(rules)); err != nil {
		return err
	}
	return clearStates()
}

// Disable takes every rule of tuntap off (Locker), also those that a
// server that died left when the kill switch was on. Each goes although
// the other cannot.
func (Locker) Disable() (on bool, err error) {
	change.Lock()
	defer change.Unlock()
	madeMu.Lock()
	made = ""
	madeMu.Unlock()
	var errs []error
	// The rules go first: they are what keeps the machine.
	if _, err := pfctl("-a", Anchor, "-F", "all"); err != nil {
		errs = append(errs, fmt.Errorf("taking the rules of the anchor off: %w", err))
	}
	if err := writeAnchorFile(""); err != nil {
		errs = append(errs, err)
	}
	if err := letPFGo(); err != nil {
		errs = append(errs, err)
	}
	what, err := Locker{}.State()
	if err != nil {
		errs = append(errs, err)
	}
	return what.On, errors.Join(errs...)
}

// State reads what pf has of the lock (Locker).
func (Locker) State() (State, error) {
	info, err := pfctl("-s", "info")
	if err != nil {
		return State{}, fmt.Errorf("asking pf whether it is on: %w", err)
	}
	if !strings.Contains(info, "Status: Enabled") {
		return State{}, nil
	}
	// The anchor must be named by the main ruleset: flushed, it is asked
	// of no packet, whatever its rules say. And no rule before it may let
	// through what it stops (S7-08).
	main, err := mainRuleset()
	if err != nil || !namedIn(main) || ruleBefore(main) != "" {
		return State{}, err
	}
	rules, err := pfctl("-a", Anchor, "-sr")
	if err != nil {
		return State{}, fmt.Errorf("reading the rules of the anchor: %w", err)
	}
	what := readRules(rules)
	// What is on is as made when the rules name the adapter this process
	// loaded last, or name none as those did. A boot, or a "pfctl -f",
	// loads the file of the anchor, which names no adapter.
	madeMu.Lock()
	last := made
	madeMu.Unlock()
	what.AsMade = !what.On || last == "" || strings.Contains(rules, " on "+last+" all")
	return what, nil
}

// readRules says of the rules that pf prints for the anchor whether a
// whole lock is on, and whether it is one that stays.
func readRules(rules string) State {
	var what State
	blocks := map[string]bool{}
	for line := range strings.Lines(rules) {
		if !strings.HasPrefix(line, "block") || strings.Contains(line, " proto ") {
			continue // not a block, or one for a protocol alone
		}
		family := ""
		if strings.Contains(line, " inet ") {
			family = "inet"
		} else if strings.Contains(line, " inet6 ") {
			family = "inet6"
		}
		for _, way := range []string{" in ", " out "} {
			if family != "" && strings.Contains(line, way) {
				blocks[family+way] = true
			}
		}
		if strings.Contains(line, `label "`+stayLabel+`"`) {
			what.Stays = true
		}
	}
	what.On = len(blocks) == 4
	what.Stays = what.Stays && what.On
	return what
}

// ensureAnchor sees to it that pf knows the anchor, and asks it first: its
// lines are in the main ruleset, and the kernel has them. What is there is
// left as it is.
//
// The caller has change.
func ensureAnchor() error {
	if main, err := mainRuleset(); err == nil && namedIn(main) && ruleBefore(main) == "" {
		return nil
	}
	return install(false)
}

// anchorKnown says whether the main ruleset that the kernel has names the
// anchor.
func anchorKnown() (bool, error) {
	main, err := mainRuleset()
	return err == nil && namedIn(main), err
}

// mainRuleset is the main ruleset as the kernel has it.
func mainRuleset() (string, error) {
	main, err := pfctl("-sr")
	if err != nil {
		return "", fmt.Errorf("reading the rules of pf: %w", err)
	}
	return main, nil
}

// namedIn says whether main, as the kernel has it, names the anchor.
func namedIn(main string) bool { return strings.Contains(main, `anchor "`+Anchor+`"`) }

// ruleBefore is the first rule of main, before the anchor, that may let
// through what the lock stops: a "pass" that is quick, and an anchor of
// another program, whose rules are not read. It is "" when there is none.
// One for the loopback opens nothing. An anchor of Apple's is not counted:
// macOS puts one there by itself, for the sharing of the internet, and the
// main ruleset would be loaded again and again, each time ending that.
func ruleBefore(main string) string {
	for line := range strings.Lines(main) {
		line = strings.TrimSpace(line)
		switch words := strings.Fields(line); {
		case strings.HasPrefix(line, `anchor "`+Anchor+`"`):
			return ""
		case strings.HasPrefix(line, "anchor ") && !strings.HasPrefix(line, `anchor "com.apple`),
			strings.HasPrefix(line, "pass ") && slices.Contains(words, "quick") &&
				!strings.Contains(line, " on lo0 "):
			return line
		}
	}
	return ""
}

// Install makes the anchor known to pf (Locker): its file is made, empty,
// and the main ruleset names it. "tuntap install" asks for it.
func (Locker) Install() error {
	change.Lock()
	defer change.Unlock()
	known, err := anchorKnown()
	if err != nil {
		return err
	}
	return install(known)
}

// install is Install. known says that the kernel has the anchor. Then it
// does not read the main ruleset again: that takes away what other programs
// and macOS itself put into it while the machine runs.
func install(known bool) error {
	if err := writeAnchorFileIfNone(); err != nil {
		return err
	}
	text, err := os.ReadFile(mainRules)
	if err != nil {
		return fmt.Errorf("reading %s: %w", mainRules, err)
	}
	if with, changed := withAnchor(string(text)); changed {
		// pf reads it before it is put in place: with a file that pf does
		// not take, no rule at all would be loaded at the next boot.
		if err := checkRules(with, "-f"); err != nil {
			return fmt.Errorf("pf does not take %s with the lines of the anchor in it, "+
				"and it is left as it was: %w", mainRules, err)
		}
		if err := writeFile(mainRules, []byte(with), 0o644); err != nil {
			return fmt.Errorf("naming the anchor in %s: %w", mainRules, err)
		}
	}
	if known {
		return nil
	}
	// The kernel reads the main ruleset, as com.apple.pfctl makes it at a
	// boot.
	if _, err := pfctl("-f", mainRules); err != nil {
		return fmt.Errorf("making pf read %s: %w", mainRules, err)
	}
	return nil
}

// checkRules makes pfctl read rules, and load nothing. before are its
// arguments, up to the name of the file.
func checkRules(rules string, before ...string) error {
	return withFile(rules, func(name string) error {
		_, err := pfctl(append(append([]string{"-n"}, before...), name)...)
		return err
	})
}

// withFile calls use with a file of a moment that holds rules.
func withFile(rules string, use func(name string) error) (err error) {
	file, err := os.CreateTemp(filepath.Dir(anchorAt()), ".pf-*.conf")
	if err != nil {
		return fmt.Errorf("writing the rules for pfctl: %w", err)
	}
	defer func() { err = errors.Join(err, os.Remove(file.Name())) }()
	if _, err := file.WriteString(rules); err != nil {
		return errors.Join(fmt.Errorf("writing the rules for pfctl: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return err
	}
	return use(file.Name())
}

// Uninstall takes the anchor out of pf (Locker): the rules off, the lines
// of the main ruleset away, and the file of the anchor gone. "tuntap
// uninstall" asks for it. Each goes although another cannot.
func (Locker) Uninstall() error {
	change.Lock()
	defer change.Unlock()
	madeMu.Lock()
	made = ""
	madeMu.Unlock()
	var errs []error
	if _, err := pfctl("-a", Anchor, "-F", "all"); err != nil {
		errs = append(errs, fmt.Errorf("taking the rules of the anchor off: %w", err))
	}
	if err := unname(); err != nil {
		errs = append(errs, err)
		// The main ruleset may name the file still, and does not load
		// without it. So the file stays, and holds nothing.
		if err := writeAnchorFile(""); err != nil {
			errs = append(errs, err)
		}
	} else if err := os.Remove(anchorAt()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, fmt.Errorf("taking %s away: %w", anchorAt(), err))
	}
	// After the main ruleset is read again: pf goes off with the last
	// reference.
	if known, err := anchorKnown(); err != nil {
		errs = append(errs, err)
	} else if known {
		if _, err := pfctl("-f", mainRules); err != nil {
			errs = append(errs, fmt.Errorf("making pf read %s: %w", mainRules, err))
		}
	}
	if err := letPFGo(); err != nil {
		errs = append(errs, err)
	}
	if err := (Locker{}).Clean(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// unname takes the lines of the anchor out of the main ruleset.
func unname() error {
	text, err := os.ReadFile(mainRules)
	if err != nil {
		return fmt.Errorf("reading %s: %w", mainRules, err)
	}
	without, changed := withoutAnchor(string(text))
	if !changed {
		return nil
	}
	if err := writeFile(mainRules, []byte(without), 0o644); err != nil {
		return fmt.Errorf("taking the lines of the anchor out of %s: %w", mainRules, err)
	}
	return nil
}

// Clean takes away the files of a moment that a process which was killed
// left: the start of the service and "tuntap uninstall" ask for it.
func (Locker) Clean() error {
	state := filepath.Dir(anchorAt())
	return errors.Join(
		tempfile.Clean(filepath.Dir(mainRules), "."+filepath.Base(mainRules)+"-", ""),
		tempfile.Clean(state, ".pf-", ".conf"),
		tempfile.Clean(state, "."+filepath.Base(anchorAt())+"-", ""),
		tempfile.Clean(state, "."+filepath.Base(tokensAt())+"-", ""))
}

// ruleset is every rule of the lock: with the adapter name when there is
// one, and as rules that stay when stay says so.
func ruleset(name string, stay bool) string {
	label := labelName
	if stay {
		label = stayLabel
	}
	tag := ` label "` + label + `"`
	var b strings.Builder
	b.WriteString("# tuntap: the network lock, in the anchor " + Anchor + ".\n")
	b.WriteString("# The service of tuntap writes this file. Do not edit it.\n")
	b.WriteString("pass quick on lo0 all" + tag + "\n")
	if name != "" {
		b.WriteString("pass quick on " + name + " all" + tag + "\n")
	}
	// What the program itself sends on by the network card, from sockets
	// bound to it (M-Fixing): root makes them, in the group of the service
	// (OnlyGroup). What comes back finds the state they keep.
	own := "user root"
	if gid := ownGroup.Load(); gid != 0 {
		own += fmt.Sprintf(" group %d", gid)
	}
	b.WriteString("pass out quick inet proto tcp from any to any " + own + " flags S/SA keep state" + tag + "\n")
	b.WriteString("pass out quick inet proto udp from any to any " + own + " keep state" + tag + "\n")
	b.WriteString("pass out quick inet6 proto tcp from any to any " + own + " flags S/SA keep state" + tag + "\n")
	b.WriteString("pass out quick inet6 proto udp from any to any " + own + " keep state" + tag + "\n")
	// The pings of the program. pf finds no socket for ICMP, so no user:
	// every ping goes through (see the top of this file). So only while
	// there is an adapter: without one the program sends no ping on, and
	// the rules that stay without a server let none out (S7-01).
	if name != "" {
		b.WriteString("pass out quick inet proto icmp from any to any icmp-type echoreq keep state" + tag + "\n")
		b.WriteString("pass out quick inet6 proto icmp6 from any to any icmp6-type echoreq keep state" + tag + "\n")
	}
	// What a network needs to work: DHCP, of IPv4 and of IPv6; the
	// neighbour discovery of IPv6 (router solicitation and advertisement,
	// neighbour solicitation and advertisement), and the reports of the
	// multicast listeners. A server of DHCP answers to the broadcast, or
	// to the address it is about to give, which this machine does not have
	// yet: so the answer is let in by its ports, whatever address it goes
	// to. macOS sends the request past pf, so there is no state that would
	// let the answer in. A server of DHCPv6 answers from its link-local
	// address to the one of this machine (RFC 8415).
	//
	// Root alone, which macOS asks with: any program may take the port of
	// a client, and could speak with every machine that has the port of a
	// server (S6-03, S7-02). And with no state, which pf keeps by itself
	// when a rule does not say so: another program that takes the port
	// would be let through by what macOS sent or got.
	dhcp := " user root no state" + tag + "\n"
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67" + dhcp)
	b.WriteString("pass in quick inet proto udp from any port 67 to any port 68" + dhcp)
	b.WriteString("pass out quick inet6 proto udp from any port 546 to any port 547" + dhcp)
	b.WriteString("pass in quick inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546" + dhcp)
	// 143 is the newer report of the listeners (RFC 3810).
	b.WriteString("pass quick inet6 proto icmp6 from any to any icmp6-type { 130, 131, 132, 133, 134, 135, 136, 143 }" + tag + "\n")
	// Everything else. A connection of TCP is to be refused at once, and a
	// datagram of UDP to be told there is no way: a program is not to wait.
	// macOS does not always answer (see the top of this file). What comes
	// in is dropped.
	b.WriteString("block return-rst out quick inet proto tcp all" + tag + "\n")
	b.WriteString("block return out quick inet proto udp all" + tag + "\n")
	b.WriteString("block drop out quick inet all" + tag + "\n")
	b.WriteString("block drop in quick inet all" + tag + "\n")
	b.WriteString("block return-rst out quick inet6 proto tcp all" + tag + "\n")
	b.WriteString("block return out quick inet6 proto udp all" + tag + "\n")
	b.WriteString("block drop out quick inet6 all" + tag + "\n")
	b.WriteString("block drop in quick inet6 all" + tag + "\n")
	return b.String()
}

// loadRules makes the rules of the anchor: pfctl reads them first, without
// loading them, and then loads them whole, taking what was there off with
// it.
func loadRules(rules string) error {
	return withFile(rules, func(name string) error {
		// The rules are only read: what pfctl refuses changes nothing.
		if _, err := pfctl("-n", "-a", Anchor, "-f", name); err != nil {
			return fmt.Errorf("pf does not take the rules of the lock: %w", err)
		}
		if _, err := pfctl("-a", Anchor, "-f", name); err != nil {
			return fmt.Errorf("loading the rules of the lock: %w", err)
		}
		return nil
	})
}

// enablePF takes a reference of pf, once in this process, and again when
// somebody turned pf off (pfctl -d) all the same. What a server before this
// one had is let go after that, so that pf is never off in between.
func enablePF() error {
	if enabled {
		info, err := pfctl("-s", "info")
		if err != nil {
			return fmt.Errorf("asking pf whether it is on: %w", err)
		}
		if strings.Contains(info, "Status: Enabled") {
			return nil
		}
	}
	before, err := readTokens()
	if err != nil {
		return err
	}
	out, err := pfctl("-E")
	if err != nil {
		return fmt.Errorf("enabling pf: %w", err)
	}
	token := tokenOf(out)
	enabled, noToken = true, token == ""
	if token != "" {
		if err := writeTokens(append([]string{token}, before...)); err != nil {
			return err
		}
	}
	// One that cannot be let go now stays in the file, for the next time:
	// the lock is on, which is what was asked.
	keep, _ := dropTokens(before)
	if token != "" {
		keep = append([]string{token}, keep...)
	}
	return writeTokens(keep)
}

// readTokens reads the tokens of the references that tuntap has.
func readTokens() ([]string, error) {
	data, err := os.ReadFile(tokensAt())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading the references of pf: %w", err)
	}
	var tokens []string
	for _, line := range strings.Fields(string(data)) {
		if isToken(line) {
			tokens = append(tokens, line)
		}
	}
	return tokens, nil
}

// writeTokens keeps tokens for the next process; with none the file goes.
func writeTokens(tokens []string) error {
	if len(tokens) == 0 {
		if err := os.Remove(tokensAt()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeFile(tokensAt(), []byte(strings.Join(tokens, "\n")+"\n"), 0o600)
}

// dropTokens lets go of the references, and returns those that pf did not
// let go. One that pf does not know is gone: the machine was started again
// since, or somebody turned pf off.
func dropTokens(tokens []string) (keep []string, err error) {
	var errs []error
	for _, token := range tokens {
		out, err := pfctl("-X", token)
		if err != nil && !strings.Contains(out, "token invalid") && !strings.Contains(out, "pf not enabled") {
			keep = append(keep, token)
			errs = append(errs, fmt.Errorf("letting pf go: %w", err))
		}
	}
	return keep, errors.Join(errs...)
}

// isToken says whether s is a token as pfctl prints it: a number.
func isToken(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}

// tokenOf reads the token that "pfctl -E" printed, by which the reference
// is let go again: a line "Token : <number>". It is "" when there is none.
//
// macOS prints:
//
//	pf enabled
//	Token : 1809440486742197081
//
// "pfctl -X" with no token is refused ("option requires an argument"): so
// the lock could not let pf go (the root test of 21 December 2026). The
// number is taken as it is printed, and given back as it is: it is more
// than 32 bits.
func tokenOf(out string) string {
	for line := range strings.Lines(out) {
		_, rest, ok := strings.Cut(line, "Token")
		if !ok {
			continue
		}
		number := strings.TrimSpace(strings.TrimLeft(rest, " :\t"))
		if isToken(number) {
			return number
		}
	}
	return ""
}

// letPFGo lets go of every reference that tuntap has, also of one that a
// server that was killed left. pf stays on when another program has one. A
// reference without a token cannot be let go: that is an error.
func letPFGo() error {
	tokens, err := readTokens()
	if err != nil {
		return err
	}
	keep, err := dropTokens(tokens)
	err = errors.Join(err, writeTokens(keep))
	if noToken {
		return errors.Join(err, errors.New("letting pf go: pfctl gave no token when it enabled pf, "+
			"so the reference of tuntap stays until the machine is started again"))
	}
	if err == nil {
		enabled = false
	}
	return err
}

// writeAnchorFileIfNone makes the file of the anchor, empty, when there is
// none: the main ruleset loads it at every boot, and fails to load at all
// when it is not there.
func writeAnchorFileIfNone() error {
	if _, err := os.Stat(anchorAt()); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeFile(anchorAt(), nil, 0o600)
}

// writeAnchorFile makes the file of the anchor hold rules: what a boot
// loads. Nothing is made when there is no file: no lock is installed.
func writeAnchorFile(rules string) error {
	if _, err := os.Stat(anchorAt()); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	// The file is for root alone: pfctl reads it, and runs as root.
	return writeFile(anchorAt(), []byte(rules), 0o600)
}

// writeFile writes data to name whole at once (a new file takes the place
// of the old one) or not at all, with the rights given.
func writeFile(name string, data []byte, rights fs.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+"-*")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("making %s: the folder %s is not there. Run \"tuntap "+
				"install\" as root", name, filepath.Dir(name))
		}
		return err
	}
	from := tmp.Name()
	if err := tmp.Close(); err != nil {
		return errors.Join(err, os.Remove(from))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(from))
		}
	}()
	if err := os.WriteFile(from, data, rights); err != nil {
		return fmt.Errorf("writing %s: %w", from, err)
	}
	if err := os.Chmod(from, rights); err != nil {
		return err
	}
	if err := os.Rename(from, name); err != nil {
		return fmt.Errorf("putting %s in the place of the old one: %w", name, err)
	}
	return nil
}

// withAnchor is the main ruleset with the lines that name the anchor
// before its first filtering rule, and whether it was changed. pf takes
// its rules in order (options, normalization, translation, filtering): the
// anchor is a filtering rule, and it comes before those of Apple's, so
// that ours are asked first. A ruleset that names the anchor already, and
// loads it, is given back as it is; one that has only one of the two lines
// gets both anew.
func withAnchor(text string) (string, bool) {
	named, loaded := anchorLines(text)
	if named && loaded {
		return text, false
	}
	text, _ = withoutAnchor(text)
	lines := strings.SplitAfter(text, "\n")
	at := len(lines)
	if lines[len(lines)-1] == "" {
		at-- // what comes after the last newline
	}
	for i, line := range lines {
		if filtering(line) {
			at = i
			break
		}
	}
	var b strings.Builder
	for _, line := range lines[:at] {
		b.WriteString(line)
	}
	b.WriteString(strings.ReplaceAll(anchorBlock, "ANCHOR_FILE", anchorAt()))
	for _, line := range lines[at:] {
		b.WriteString(line)
	}
	return b.String(), true
}

// filtering says whether a line of a ruleset is a filtering rule, after
// which no option, normalization or translation may come.
func filtering(line string) bool {
	word, _, _ := strings.Cut(strings.TrimSpace(line), " ")
	switch word {
	case "pass", "block", "match", "anchor":
		return true
	}
	return false
}

// withoutAnchor is the main ruleset without the lines of the anchor and
// the comment above them, and whether it was changed.
func withoutAnchor(text string) (string, bool) {
	if named, loaded := anchorLines(text); !named && !loaded {
		return text, false
	}
	lines := strings.SplitAfter(text, "\n")
	ours := []string{"#\n",
		"# tuntap (" + Anchor + "): the network lock of tuntap, when it is on.\n",
		"# \"tuntap uninstall\" takes these lines away.\n", "#\n"}
	var keep []string
	afterOurs := false
	for i, line := range lines {
		if namesAnchor(line) || loadsAnchor(line) {
			// The comment above, when it is ours, whole.
			if n := len(keep) - len(ours); n >= 0 && slices.Equal(keep[n:], ours) {
				keep = keep[:n]
			}
			afterOurs = true
			continue
		}
		// The blank line that came after our lines goes with them.
		blank := afterOurs && strings.TrimSpace(line) == "" && i < len(lines)-1
		afterOurs = false
		if !blank {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, ""), true
}

// anchorLines says whether the main ruleset names the anchor, and whether
// it loads it from its file.
func anchorLines(text string) (named, loaded bool) {
	for line := range strings.Lines(text) {
		named = named || namesAnchor(line)
		loaded = loaded || loadsAnchor(line)
	}
	return named, loaded
}

// namesAnchor says whether a line of a ruleset is the one that names the
// anchor. A comment may stand behind it.
func namesAnchor(line string) bool {
	line, _, _ = strings.Cut(line, "#")
	words := strings.Fields(line)
	return len(words) == 2 && words[0] == "anchor" && strings.Trim(words[1], `"`) == Anchor
}

// loadsAnchor says whether a line of a ruleset loads the anchor.
func loadsAnchor(line string) bool {
	words := strings.Fields(line)
	return len(words) > 3 && words[0] == "load" && words[1] == "anchor" &&
		strings.Trim(words[2], `"`) == Anchor && words[3] == "from"
}
