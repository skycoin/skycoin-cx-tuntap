//go:build !android

package lock

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tempfile"
)

// The network lock on Linux: rules of nftables, in a table of our own,
// "inet tuntap" (playbook, M6 part 2 and M9; docs/design/M9-linux.md,
// section 3). Nothing of another table is read or changed, and none can open
// what this one stops: a packet that one table drops is dropped, whatever
// the others say.
//
// The table is loaded with the program nft, as one change: nftables takes
// all of it or nothing, and until then what was there is in force. The
// chains drop what no rule names, of IPv4 and of IPv6: what goes out
// ("going"), what comes in ("coming") and what passes through the machine
// ("across"). What goes through:
//
//   - the loopback, and the adapter: what goes out there is what the lists
//     decide. The adapter is named by its index, which the kernel gives to
//     no other interface after it;
//   - what the program itself sends on by the network card. Its sockets have
//     a mark (netcfg.Mark), which only a program with CAP_NET_ADMIN can
//     set. Such a program can take the whole lock off;
//   - the answers to that. The connection gets the mark too, and what comes
//     in is let through by it. A connection from before the lock has none:
//     it is cut (S6-17), and nothing has to be forgotten for that;
//   - what a network needs to work: DHCP, of the accounts of the system
//     alone, and the neighbour discovery of IPv6. Only the system can use
//     the ports of a client of DHCP on Linux, unless the machine is set
//     otherwise (net.ipv4.ip_unprivileged_port_start). The account of the
//     CX processes is one of the system too, and is not let through.
//
// Everything else is stopped at once, and says so: a connection of TCP is
// refused, and a datagram is not taken.
//
// What passes through the machine is stopped too: a container or a virtual
// machine behind it would go around the adapter.
//
// The chain "back" stops nothing. It puts the mark on the answers to the
// sockets of the program, before the kernel looks for their way back
// (netcfg, answersFollowTheMark).
//
// The rules stay when the server is gone: nothing ties them to a process.
// With the kill switch off, the service takes them away after a server that
// died (package svc). With it on they stay, and a file has them for the next
// start of the machine (bootFile): a unit of systemd loads it before the
// network comes up (S6-14).

// tableName is the name of our table, of the family inet: IPv4 and IPv6.
const tableName = "tuntap"

// The first rule of the lock says by its comment whether the rules stay (the
// kill switch).
const (
	goesNote  = "tuntap"
	staysNote = "tuntap.stays"
)

// CXAccount is the account that the CX processes run as (package svc).
const CXAccount = "tuntap-cx"

// lookUpAccount asks the system for an account. A test stands in for it.
var lookUpAccount = user.Lookup

// ofTheSystem is the condition that who sends is an account of the system, and
// not that of the CX processes. The accounts of the system are below 1000. Which
// of them asks for an address is of the machine: root, or systemd-network.
func ofTheSystem() string {
	const system = "meta skuid < 1000"
	cx, err := lookUpAccount(CXAccount)
	if err != nil {
		return system // there is none, and no CX process either
	}
	if _, err := strconv.ParseUint(cx.Uid, 10, 32); err != nil {
		return system
	}
	return system + " meta skuid != " + cx.Uid
}

// nftTimeout is how long nft may take. It answers at once.
const nftTimeout = 30 * time.Second

// nftPlaces is where nft may be: by its full path, so that no folder of a
// normal account is asked for it.
var nftPlaces = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}

// ErrNoNFT says that the machine has no nftables.
var ErrNoNFT = errors.New("the program nft is not on this machine, and the network lock needs it: " +
	"install the package nftables")

// Tool is nft, by its full path.
func Tool() (string, error) {
	for _, place := range nftPlaces {
		if info, err := os.Stat(place); err == nil && info.Mode().IsRegular() {
			return place, nil
		}
	}
	return "", ErrNoNFT
}

// BootFile is the file of the rules that are to be there at a start of the
// machine. It is there only while the kill switch holds the lock, and so is its
// folder. It is in /etc, as the rules of the system are, and not in the state
// folder: under SELinux nft reads nothing in /var/lib (Fedora 45). A test points it
// at a folder of its own.
var BootFile = func() string { return "/etc/tuntap/lock.nft" }

// nft runs nft with args and gives it rules to read. It returns what it
// printed. A test stands in for it.
var nft = runNFT

func runNFT(rules string, args ...string) (string, error) {
	tool, err := Tool()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	cmd.Stdin = strings.NewReader(rules)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err,
			strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// change keeps the changes of the rules one at a time: the server makes them
// in turn, but "kill-switch off" is asked without the server.
var change sync.Mutex

// made is the table as nftables had it right after this process loaded it:
// "" when this process loaded none. madeMu keeps it, as the server reads it
// (State) while a change may write it.
var (
	madeMu sync.Mutex
	made   string
)

func setMade(table string) {
	madeMu.Lock()
	made = table
	madeMu.Unlock()
}

// Enable puts the rules on (Locker). Tunnel is the index of the adapter, as
// netcfg.TunnelID gives it; 0 when there is none.
func (Locker) Enable(opts Options) (on bool, err error) {
	change.Lock()
	defer change.Unlock()
	if _, err := nft(ruleset(opts.Tunnel, opts.Stay), "-f", "-"); err != nil {
		what, _ := readState() // what is on is said, and the error is of the change
		return what.On, fmt.Errorf("loading the rules of the lock: %w", err)
	}
	table, err := listTable()
	if err != nil {
		return false, err
	}
	setMade(table)
	what := readTable(table)
	if !what.On {
		return false, errors.New("nftables took the rules of the lock, and has no whole lock")
	}
	// The file is what a start of the machine loads: with the kill switch on
	// the rules that need no adapter, and with it off nothing, so that no
	// start brings a lock that nobody asked for.
	if opts.Stay {
		err = writeBootFile(ruleset(0, true))
	} else {
		err = removeBootFile()
	}
	return true, err
}

// Rest leaves the lock as it is to be without a server, when the kill switch
// is on: with the rules that need no adapter. The service asks for it when
// the server is gone. A lock that is not on is not put on.
func (Locker) Rest() error {
	change.Lock()
	defer change.Unlock()
	what, err := readState()
	if err != nil || !what.On {
		return err
	}
	if _, err := nft(ruleset(0, true), "-f", "-"); err != nil {
		return fmt.Errorf("loading the rules that stay: %w", err)
	}
	setMade("")
	return nil
}

// Disable takes every rule of tuntap off (Locker), also those that a server
// that died left when the kill switch was on. Each part goes although the
// other cannot.
func (Locker) Disable() (on bool, err error) {
	change.Lock()
	defer change.Unlock()
	setMade("")
	var errs []error
	// The rules go first: they are what keeps the machine. The table is made
	// before it is taken away, so that one that is not there is no error.
	if _, err := nft(noTable, "-f", "-"); err != nil && !errors.Is(err, ErrNoNFT) {
		errs = append(errs, fmt.Errorf("taking the rules of the lock off: %w", err))
	}
	if err := removeBootFile(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return false, nil
	}
	what, err := readState()
	return what.On, errors.Join(append(errs, err)...)
}

// State reads what nftables has of the lock (Locker).
func (Locker) State() (State, error) { return readState() }

func readState() (State, error) {
	table, err := listTable()
	if err != nil {
		return State{}, err
	}
	what := readTable(table)
	madeMu.Lock()
	last := made
	madeMu.Unlock()
	// What is on is as made when nothing of the table changed since this
	// process loaded it: no rule more, and none less.
	what.AsMade = !what.On || last == "" || table == last
	return what, nil
}

// listTable is our table as nftables has it, and "" when there is none.
func listTable() (string, error) {
	out, err := nft("", "list", "table", "inet", tableName)
	switch {
	case err == nil:
		return out, nil
	case strings.Contains(out, "No such file or directory"), errors.Is(err, ErrNoNFT):
		return "", nil
	}
	return "", fmt.Errorf("reading the rules of the lock: %w", err)
}

// readTable says of our table, as nft prints it, whether a whole lock is on,
// and whether it is one that stays. A whole lock drops at the three places a
// packet can go by.
func readTable(table string) State {
	var what State
	dropped := map[string]bool{}
	for line := range strings.Lines(table) {
		for _, hook := range []string{"output", "input", "forward"} {
			if strings.Contains(line, "type filter hook "+hook+" ") && strings.Contains(line, "policy drop;") {
				dropped[hook] = true
			}
		}
	}
	what.On = len(dropped) == 3
	what.Stays = what.On && strings.Contains(table, `comment "`+staysNote+`"`)
	return what
}

// noTable takes our table away, and is no error when there is none.
const noTable = "table inet " + tableName + "\ndelete table inet " + tableName + "\n"

// ruleset is the whole change: the table that is there goes, and the new one
// comes. adapter is the index of the adapter, and 0 when there is none; stay
// says that the rules are of the kill switch.
func ruleset(adapter uint64, stay bool) string {
	note := goesNote
	if stay {
		note = staysNote
	}
	mark := fmt.Sprintf("%#x", netcfg.Mark)
	mask := fmt.Sprintf("%#x", netcfg.MarkMask)
	others := fmt.Sprintf("%#x", 0xffffffff&^uint32(netcfg.MarkMask))
	system := ofTheSystem()
	out, in := "", ""
	if adapter != 0 {
		out = fmt.Sprintf("\t\toif %d accept\n", adapter)
		in = fmt.Sprintf("\t\tiif %d accept\n", adapter)
	}
	// The kinds of ICMPv6 that a network needs: the reports of the listeners
	// (130 to 132, and 143 of RFC 3810), and the neighbour discovery.
	const discovery = "\t\ticmpv6 type { 130, 131, 132, 133, 134, 135, 136, 143 } accept\n"
	return "# tuntap: the network lock. The service of tuntap writes this. Do not edit it.\n" +
		noTable +
		"table inet " + tableName + " {\n" +
		"\tchain back {\n" +
		"\t\ttype filter hook prerouting priority mangle; policy accept;\n" +
		"\t\tct mark & " + mask + " == " + mark + " meta mark set meta mark & " + others + " | " + mark + "\n" +
		"\t}\n" +
		"\tchain going {\n" +
		"\t\ttype filter hook output priority filter; policy drop;\n" +
		"\t\toif \"lo\" accept comment \"" + note + "\"\n" +
		out +
		"\t\tmeta mark & " + mask + " == " + mark + " meta l4proto { tcp, udp, icmp, ipv6-icmp }" +
		" ct mark set ct mark & " + others + " | " + mark + " accept\n" +
		"\t\tmeta nfproto ipv4 udp sport 68 udp dport 67 " + system + " accept\n" +
		"\t\tmeta nfproto ipv6 udp sport 546 udp dport 547 " + system + " accept\n" +
		discovery +
		"\t\tmeta l4proto tcp reject with tcp reset\n" +
		"\t\tmeta l4proto udp reject with icmpx type admin-prohibited\n" +
		"\t}\n" +
		"\tchain coming {\n" +
		"\t\ttype filter hook input priority filter; policy drop;\n" +
		"\t\tiif \"lo\" accept\n" +
		in +
		"\t\tct state established,related ct mark & " + mask + " == " + mark + " accept\n" +
		// A server of DHCP answers to the broadcast, or to an address that
		// the machine does not have yet; one of DHCPv6 from its link-local
		// address.
		"\t\tmeta nfproto ipv4 udp sport 67 udp dport 68 accept\n" +
		"\t\tip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n" +
		discovery +
		"\t}\n" +
		"\tchain across {\n" +
		"\t\ttype filter hook forward priority filter; policy drop;\n" +
		"\t}\n" +
		"}\n"
}

// bootFilePattern is the name of the file of a moment of writeBootFile.
const bootFilePattern = ".lock-*.nft"

// writeBootFile makes the file for the start of the machine hold rules,
// whole or not at all.
func writeBootFile(rules string) (err error) {
	name := BootFile()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return fmt.Errorf("making the folder of the rules for the start of the machine: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), bootFilePattern) // for root alone
	if err != nil {
		return fmt.Errorf("writing the rules for the start of the machine: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(fmt.Errorf("writing the rules for the start of the machine: %w", err),
				os.Remove(tmp.Name()))
		}
	}()
	if _, err := tmp.WriteString(rules); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}

func removeBootFile() error {
	if err := os.Remove(BootFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("taking the rules for the start of the machine away: %w", err)
	}
	_ = os.Remove(filepath.Dir(BootFile())) // it stays when something else is in it
	return nil
}

// Clean takes away the files of a moment that a process which was killed
// left: the start of the service and "tuntap uninstall" ask for it.
func (Locker) Clean() error {
	before, after, _ := strings.Cut(bootFilePattern, "*")
	return tempfile.Clean(filepath.Dir(BootFile()), before, after)
}
