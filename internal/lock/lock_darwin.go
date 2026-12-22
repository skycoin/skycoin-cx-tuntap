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
	"strings"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The network lock on macOS: rules in the packet filter of the system, pf
// (playbook, M6, part 2). They are in an anchor of our own,
// com.skycoin.tuntap, as Apple asks of every program that uses pf
// (/etc/pf.conf): the main ruleset names the anchor, and loads it from a
// file of ours at every boot. Nothing of Apple's rules is changed but the
// lines that name the anchor, which install puts there and uninstall
// takes away. pf is enabled and disabled by its reference count
// (pfctl -E and -X), so that it stays on for whoever else uses it.
//
// Every rule of the anchor is quick, so that it is decided there and not
// by what comes after it in the rules of Apple. What goes through:
//
//   - the loopback, and the adapter: what goes out there is the tunnel
//     itself;
//   - what the program itself sends on by the network card, from sockets
//     bound to it (M-Fixing): TCP and UDP of root, and the pings. pf
//     finds the socket of a connection of TCP or UDP, and with it its
//     user; it finds none for ICMP, so the rule that lets the pings of
//     the program through lets every ping through. It names no program:
//     another program of root passes the lock too. That is a finding
//     for the security review (S7), and less than Windows gives, which
//     names the program. A CX process is not let through: it runs under
//     an account of its own (package svc), so what it sends goes by the
//     routes, into the tunnel;
//   - what a network needs to work: DHCP, and the neighbour discovery of
//     IPv6.
//
// Everything else is stopped: a connection of TCP is to be refused at
// once, a datagram of UDP gets no way, and the rest is dropped. What
// comes in unsolicited is dropped. A connection that was made while the
// lock was off is cut when the lock goes on: its packets find no state
// (S6-17).
//
// Less than was meant, and said for the security review (S7): the rules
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

// enabled says whether this process enabled pf: it is the one to let it go
// again. pf that another program enabled is left to it. pfToken is what
// pfctl gave when it did: pf counts who enabled it, and a reference is let
// go by its token, "pfctl -X token" (tokenOf). It is empty when pfctl named
// none: that reference cannot be let go, and the lock going off says so.
var (
	enabled bool
	pfToken string
)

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
	made = name
	madeMu.Unlock()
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
	return what.On, nil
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
	// of no packet, whatever its rules say.
	main, err := pfctl("-sr")
	if err != nil {
		return State{}, fmt.Errorf("reading the rules of pf: %w", err)
	}
	if !strings.Contains(main, `anchor "`+Anchor+`"`) {
		return State{}, nil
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

// ensureAnchor sees to it that pf knows the anchor: its lines are in the
// main ruleset, and the kernel has them. What is there is left as it is.
//
// The caller has change.
func ensureAnchor() error {
	main, err := pfctl("-sr")
	if err == nil && strings.Contains(main, `anchor "`+Anchor+`"`) {
		return nil
	}
	return install()
}

// Install makes the anchor known to pf (Locker): its file is made, empty,
// the main ruleset names it, and the kernel reads the main ruleset again.
// "tuntap install" asks for it.
func (Locker) Install() error {
	change.Lock()
	defer change.Unlock()
	return install()
}

func install() error {
	if err := writeAnchorFileIfNone(); err != nil {
		return err
	}
	text, err := os.ReadFile(mainRules)
	if err != nil {
		return fmt.Errorf("reading %s: %w", mainRules, err)
	}
	with, changed := withAnchor(string(text))
	if changed {
		if err := writeFile(mainRules, []byte(with), 0o644); err != nil {
			return fmt.Errorf("naming the anchor in %s: %w", mainRules, err)
		}
	}
	// The kernel reads the main ruleset, as com.apple.pfctl makes it at a
	// boot. It is read again even when the file is as it was: the anchor
	// may have been flushed from pf.
	if _, err := pfctl("-f", mainRules); err != nil {
		return fmt.Errorf("making pf read %s: %w", mainRules, err)
	}
	return nil
}

// Uninstall takes the anchor out of pf (Locker): the rules off, the lines
// of the main ruleset away, and the file of the anchor gone. "tuntap
// uninstall" asks for it.
func (Locker) Uninstall() error {
	change.Lock()
	defer change.Unlock()
	if _, err := pfctl("-a", Anchor, "-F", "all"); err != nil {
		return fmt.Errorf("taking the rules of the anchor off: %w", err)
	}
	text, err := os.ReadFile(mainRules)
	if err != nil {
		return fmt.Errorf("reading %s: %w", mainRules, err)
	}
	without, changed := withoutAnchor(string(text))
	if changed {
		if err := writeFile(mainRules, []byte(without), 0o644); err != nil {
			return fmt.Errorf("taking the lines of the anchor out of %s: %w",
				mainRules, err)
		}
		if _, err := pfctl("-f", mainRules); err != nil {
			return fmt.Errorf("making pf read %s: %w", mainRules, err)
		}
	}
	if err := os.Remove(anchorAt()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("taking %s away: %w", anchorAt(), err)
	}
	if err := letPFGo(); err != nil {
		return err
	}
	madeMu.Lock()
	made = ""
	madeMu.Unlock()
	return nil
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
	// bound to it (M-Fixing): root makes them. What comes back finds the
	// state they keep.
	b.WriteString("pass out quick inet proto tcp from any to any user root flags S/SA keep state" + tag + "\n")
	b.WriteString("pass out quick inet proto udp from any to any user root keep state" + tag + "\n")
	b.WriteString("pass out quick inet6 proto tcp from any to any user root flags S/SA keep state" + tag + "\n")
	b.WriteString("pass out quick inet6 proto udp from any to any user root keep state" + tag + "\n")
	// The pings of the program. pf finds no socket for ICMP, so no user:
	// every ping goes through (see the top of this file).
	b.WriteString("pass out quick inet proto icmp from any to any icmp-type echoreq keep state" + tag + "\n")
	b.WriteString("pass out quick inet6 proto icmp6 from any to any icmp6-type echoreq keep state" + tag + "\n")
	// What a network needs to work: DHCP, of IPv4 and of IPv6; the
	// neighbour discovery of IPv6 (router solicitation and advertisement,
	// neighbour solicitation and advertisement), and the reports of the
	// multicast listeners. A server of DHCP answers to the broadcast, or
	// to the address it is about to give, which this machine does not have
	// yet: so the answer is let in by its ports, whatever address it goes
	// to. macOS sends the request past pf, so there is no state that would
	// let the answer in. A server of DHCPv6 answers from its link-local
	// address to the one of this machine (RFC 8415).
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67 keep state" + tag + "\n")
	b.WriteString("pass in quick inet proto udp from any port 67 to any port 68" + tag + "\n")
	b.WriteString("pass out quick inet6 proto udp from any port 546 to any port 547 keep state" + tag + "\n")
	b.WriteString("pass in quick inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546" + tag + "\n")
	b.WriteString("pass quick inet6 proto icmp6 from any to any icmp6-type { 130, 131, 132, 133, 134, 135, 136 }" + tag + "\n")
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
func loadRules(rules string) (err error) {
	file, err := os.CreateTemp(filepath.Dir(anchorAt()), ".pf-*.conf")
	if err != nil {
		return fmt.Errorf("writing the rules for pfctl: %w", err)
	}
	from := file.Name()
	defer func() { err = errors.Join(err, os.Remove(from)) }()
	if _, err := file.WriteString(rules); err != nil {
		return errors.Join(err, file.Close(), fmt.Errorf("writing the rules for pfctl: %w", err))
	}
	if err := file.Close(); err != nil {
		return err
	}
	// The rules are only read: what pfctl refuses changes nothing.
	if out, err := pfctl("-n", "-a", Anchor, "-f", from); err != nil {
		return fmt.Errorf("pf does not take the rules of the lock: %w: %s", err, out)
	}
	if _, err := pfctl("-a", Anchor, "-f", from); err != nil {
		return fmt.Errorf("loading the rules of the lock: %w", err)
	}
	return nil
}

// enablePF enables pf when it is off, and keeps that this process did.
func enablePF() error {
	info, err := pfctl("-s", "info")
	if err != nil {
		return fmt.Errorf("asking pf whether it is on: %w", err)
	}
	if strings.Contains(info, "Status: Enabled") {
		return nil // another program has it on; it is left to it
	}
	out, err := pfctl("-E")
	if err != nil {
		return fmt.Errorf("enabling pf: %w", err)
	}
	enabled, pfToken = true, tokenOf(out)
	return nil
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
		if number == "" || strings.IndexFunc(number, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			continue
		}
		return number
	}
	return ""
}

// letPFGo lets go of the reference by which this process enabled pf
// (enablePF). It is nothing when another program enabled pf: that is left
// to it. A reference without a token cannot be let go: that is an error.
func letPFGo() error {
	if !enabled {
		return nil
	}
	if pfToken == "" {
		return errors.New("letting pf go: pfctl gave no token when it enabled pf, so the " +
			"reference of tuntap stays until the machine is started again")
	}
	if _, err := pfctl("-X", pfToken); err != nil {
		return fmt.Errorf("letting pf go: %w", err)
	}
	enabled, pfToken = false, ""
	return nil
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
// that ours are asked first. A ruleset that names the anchor already is
// given back as it is.
func withAnchor(text string) (string, bool) {
	if hasAnchorLine(text) {
		return text, false
	}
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
	if !hasAnchorLine(text) {
		return text, false
	}
	lines := strings.SplitAfter(text, "\n")
	ours := []string{"#\n",
		"# tuntap (" + Anchor + "): the network lock of tuntap, when it is on.\n",
		"# \"tuntap uninstall\" takes these lines away.\n", "#\n"}
	var keep []string
	afterOurs := false
	for i, line := range lines {
		switch trimmed := strings.TrimSpace(line); {
		case trimmed == `anchor "`+Anchor+`"`:
			// The comment above, when it is ours.
			n := 0
			for n < len(ours) && len(keep) > n && keep[len(keep)-1-n] == ours[len(ours)-1-n] {
				n++
			}
			keep = keep[:len(keep)-n]
			afterOurs = true
		case strings.HasPrefix(trimmed, `load anchor "`+Anchor+`" from `):
			afterOurs = true
		default:
			// The blank line that came after our lines goes with them.
			if afterOurs && trimmed == "" && i < len(lines)-1 {
				afterOurs = false
				continue
			}
			afterOurs = false
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, ""), true
}

// hasAnchorLine says whether the main ruleset names the anchor.
func hasAnchorLine(text string) bool {
	for line := range strings.Lines(text) {
		if strings.TrimSpace(line) == `anchor "`+Anchor+`"` {
			return true
		}
	}
	return false
}
