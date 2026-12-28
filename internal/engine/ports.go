package engine

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
)

// Open ports of CX programs (M-Fixing, part 4, section 5.3).
//
// A CX instance with the control word "ports" may open up to 16 TCP or UDP
// ports at tuntap's address in the network of the adapter (10.10.0.1 on a
// new installation, and the first address of IPv6 when the adapter has that
// family). What a program of this machine sends there is checked against
// the deny list first and then joined to the CX program's own loopback port
// (127.0.0.1:<own port>), without asking the allow list or the decider.
//
// Open ports live on the Engine (not inside forward.Local) so they survive
// an adapter down/up while the CX process keeps running, and they close
// automatically whenever the process that opened them ends, stops or
// restarts (cxmgr.Options.OnEnd).

// maxPortsPerInstance is the most open ports one CX instance may hold at once.
const maxPortsPerInstance = 16

// loopbackV4 is 127.0.0.1, where CX programs listen for process and ports.
var loopbackV4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// portKey identifies one open port at tuntap's address.
type portKey struct {
	proto uint8
	port  uint16
}

// openPort is one open port owned by a running CX process. id is this
// opening of it: no other opening has it, of this port or of another, also
// not the next one of the same port by the same program. What belongs to an
// opening is known by it, and not by the number of the port, which is free
// for anybody the moment the port is closed.
type openPort struct {
	id       uint64
	instance string
	procID   uint64
	ownPort  uint16
}

// refused returns an API error with HTTP 403 so Engine.control formats the
// response line as "refused <why>" instead of "error <why>".
func refused(format string, args ...any) error {
	return &api.Error{Code: http.StatusForbidden, Message: fmt.Sprintf(format, args...)}
}

// ownsListener checks whether 127.0.0.1:<port> for proto ("tcp" or "udp")
// belongs to instance's running process tree (section 5.1).
func (e *Engine) ownsListener(instance string, procID uint64, proto string, port uint16) (bool, error) {
	if e.checkListener != nil {
		return e.checkListener(instance, procID, proto, port)
	}
	return e.cx.OwnsListener(instance, procID, proto, port)
}

// ownsTCPPeer checks whether the established loopback TCP peer socket
// (local 127.0.0.1:<ownPort>, remote 127.0.0.1:<clientPort>) belongs to
// instance's running process tree (section 5.1).
func (e *Engine) ownsTCPPeer(instance string, procID uint64, ownPort, clientPort uint16) (bool, error) {
	if e.checkTCPPeer != nil {
		return e.checkTCPPeer(instance, procID, ownPort, clientPort)
	}
	return e.cx.OwnsTCPPeer(instance, procID, ownPort, clientPort)
}

// parsePortProto parses "tcp" or "udp" for a port command.
func parsePortProto(s string) (uint8, string, bool) {
	switch s {
	case "tcp":
		return forward.ProtoTCP, "tcp", true
	case "udp":
		return forward.ProtoUDP, "udp", true
	}
	return 0, "", false
}

// parsePortNumber parses an ASCII decimal port number in 1..65535.
// Returns (0, true, false) when s is literally "0" so callers can refuse
// port 0 with "refused" instead of a syntax error.
func parsePortNumber(s string) (port uint16, isZero bool, ok bool) {
	if len(s) == 0 || len(s) > 5 {
		return 0, false, false
	}
	var v uint32
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false, false
		}
		v = v*10 + uint32(s[i]-'0')
	}
	if v == 0 {
		return 0, true, false
	}
	if v > 65535 {
		return 0, false, false
	}
	return uint16(v), false, true
}

// portOpen handles "@tuntap port open tcp|udp <port> <own port>".
func (e *Engine) portOpen(instance string, procID uint64, args []string) (string, error) {
	if len(args) != 3 {
		return "", api.Invalid("port open takes tcp or udp, the port and the own port")
	}
	proto, protoName, ok := parsePortProto(args[0])
	if !ok {
		return "", api.Invalid("protocol %q is not tcp or udp", args[0])
	}
	port, zero, ok := parsePortNumber(args[1])
	if zero {
		return "", refused("port 0 is refused")
	}
	if !ok {
		return "", api.Invalid("port %q is not a number from 1 to 65535", args[1])
	}
	ownPort, ownZero, ok := parsePortNumber(args[2])
	if ownZero {
		return "", refused("own port 0 is refused")
	}
	if !ok {
		return "", api.Invalid("own port %q is not a number from 1 to 65535", args[2])
	}

	// Verify own-port ownership before taking portsMu so OS queries do not
	// block lookups in the packet path.
	owned, err := e.ownsListener(instance, procID, protoName, ownPort)
	if err != nil {
		if errors.Is(err, cxmgr.ErrPortCheckUnsupported) {
			return "", refused("%s", err)
		}
		e.log.Printf("cx %s: checking ownership of %s port %d failed: %v", instance, protoName, ownPort, err)
		return "", refused("could not verify ownership of %s port %d on 127.0.0.1", protoName, ownPort)
	}
	if !owned {
		return "", refused("%s port %d on 127.0.0.1 is not owned by this instance", protoName, ownPort)
	}

	key := portKey{proto: proto, port: port}
	e.portsMu.Lock()
	defer e.portsMu.Unlock()
	// Confirm the process has not ended while we checked the OS socket table
	// (lock order: portsMu -> cx.mu; OnEnd runs after cx.mu is released).
	if procID != 0 && !e.cx.IsProcess(instance, procID) {
		return "", refused("the process has ended")
	}
	if e.ports == nil {
		e.ports = map[portKey]openPort{}
	}
	if _, exists := e.ports[key]; exists {
		return "", refused("port %s %d is already open", protoName, port)
	}
	count := 0
	for _, p := range e.ports {
		if p.instance == instance && (procID == 0 || p.procID == procID) {
			count++
		}
	}
	if count >= maxPortsPerInstance {
		return "", refused("this instance already has %d ports open, and at most %d are allowed",
			count, maxPortsPerInstance)
	}
	e.nextOpening++
	e.ports[key] = openPort{id: e.nextOpening, instance: instance, procID: procID, ownPort: ownPort}
	e.log.Printf("cx %s: opened port %s %d -> 127.0.0.1:%d", instance, protoName, port, ownPort)
	return "", nil
}

// portClose handles "@tuntap port close tcp|udp <port>".
func (e *Engine) portClose(instance string, procID uint64, args []string) (string, error) {
	if len(args) != 2 {
		return "", api.Invalid("port close takes tcp or udp and the port")
	}
	proto, protoName, ok := parsePortProto(args[0])
	if !ok {
		return "", api.Invalid("protocol %q is not tcp or udp", args[0])
	}
	port, _, ok := parsePortNumber(args[1])
	if !ok {
		return "", api.Invalid("port %q is not a number from 1 to 65535", args[1])
	}
	key := portKey{proto: proto, port: port}
	e.portsMu.Lock()
	entry, found := e.ports[key]
	if !found || entry.instance != instance || (procID != 0 && entry.procID != procID) {
		e.portsMu.Unlock()
		return "", api.NotFound("this instance has no open port %s %d", protoName, port)
	}
	delete(e.ports, key)
	e.portsMu.Unlock()
	e.owners.forgetPort(ownerKey{instance: entry.instance, procID: entry.procID,
		proto: protoName, port: entry.ownPort})
	if proto == forward.ProtoUDP {
		e.forgetUDPPort(entry.id)
	}
	e.log.Printf("cx %s: closed port %s %d", instance, protoName, port)
	return "", nil
}

// portList handles "@tuntap port list", returning only the calling instance's
// open ports in deterministic order.
func (e *Engine) portList(instance string, procID uint64) string {
	type row struct {
		key  portKey
		port openPort
	}
	e.portsMu.Lock()
	var rows []row
	for k, p := range e.ports {
		if p.instance == instance && (procID == 0 || p.procID == procID) {
			rows = append(rows, row{k, p})
		}
	}
	e.portsMu.Unlock()
	slices.SortFunc(rows, func(a, b row) int {
		if a.key.proto != b.key.proto {
			return int(a.key.proto) - int(b.key.proto)
		}
		return int(a.key.port) - int(b.key.port)
	})
	items := make([]string, len(rows))
	for i, r := range rows {
		items[i] = fmt.Sprintf("%s:%d->%d", filter.ProtocolName(r.key.proto), r.key.port, r.port.ownPort)
	}
	return counted(items)
}

// processEnded takes away what the process procID of the instance had: its
// open ports with their flows, the flows of UDP that an answer "process" gave
// to it, and what is remembered of its ports on the loopback. The manager
// asks for it (cxmgr.Options.OnEnd) before Stop or Restart returns, and
// whenever a process ends by itself. The manager knows the process no more by
// then: whoever asks whose port it is from here on is told that it is nobody's.
func (e *Engine) processEnded(instance string, procID uint64) {
	e.closeInstancePorts(instance, procID)
	e.owners.forgetProcess(instance, procID)
	e.endFlowsOf(procID)
}

// closeInstancePorts closes every port opened by instance's process procID.
func (e *Engine) closeInstancePorts(instance string, procID uint64) {
	e.portsMu.Lock()
	closed := 0
	var closedUDP []uint64
	for k, p := range e.ports {
		if p.instance == instance && (procID == 0 || p.procID == procID) {
			delete(e.ports, k)
			closed++
			if k.proto == forward.ProtoUDP {
				closedUDP = append(closedUDP, p.id)
			}
		}
	}
	e.portsMu.Unlock()
	if closed > 0 {
		e.log.Printf("cx %s: closed %d open port(s) as the process ended", instance, closed)
	}
	// The flows of UDP that came to those ports end with the process:
	// the port may change owner, and the replies of a flow that goes on
	// would be delivered to what is not the program's any more
	// (R-Fixing-17).
	for _, opening := range closedUDP {
		e.forgetUDPPort(opening)
	}
}

// stillOpen says whether the port is still open by this opening of it.
func (e *Engine) stillOpen(key portKey, opening uint64) bool {
	e.portsMu.Lock()
	defer e.portsMu.Unlock()
	now, found := e.ports[key]
	return found && now.id == opening
}

// forgetUDPPort ends the flows of UDP that came to a port by this opening
// of it, which is in the table of the ports no more. Another instance may
// have the port already, with flows of its own: they are of another opening
// and go on. A flow that the stack takes at the same moment, and does not
// know of yet, finds that its opening is gone when it asks who owns the
// port (VerifyListener of openPort).
func (e *Engine) forgetUDPPort(opening uint64) {
	e.mu.Lock()
	stack := e.stack
	e.mu.Unlock()
	if stack == nil {
		return
	}
	if f, ok := stack.(interface {
		ForgetUDPPort(opening uint64)
	}); ok {
		f.ForgetUDPPort(opening)
	}
}

// openPort answers a connection arriving at tuntap's address (section 5.3).
// The deny list is asked first; a matching open port is joined directly to
// 127.0.0.1:<ownPort> without asking the allow list or the decider. A closed
// port is refused at once without adding an entry to conns.
func (e *Engine) openPort(q forward.Question) forward.Answer {
	if q.Proto != forward.ProtoTCP && q.Proto != forward.ProtoUDP {
		return forward.Answer{Action: forward.ActionBlock}
	}
	key := portKey{proto: q.Proto, port: q.DstPort}
	e.portsMu.Lock()
	entry, found := e.ports[key]
	e.portsMu.Unlock()
	if !found {
		return e.closedPort(q)
	}
	flt := e.filter()
	if flt != nil {
		if denied, _ := flt.Verdicts(q.Dst, q.Proto, q.DstPort); denied {
			ans := forward.Answer{Allow: false, Action: forward.ActionBlock, By: byDeny}
			e.took(q, ans)
			return ans
		}
	}
	protoName := filter.ProtocolName(q.Proto)
	owned, err := e.ownsListener(entry.instance, entry.procID, protoName, entry.ownPort)
	if err != nil || !owned {
		if err != nil {
			e.limitedAskLog("ports", "could not verify open port "+protoName+" "+
				strconv.Itoa(int(q.DstPort))+": "+err.Error())
		}
		return e.closedPort(q)
	}
	instName, pid, ownPort := entry.instance, entry.procID, entry.ownPort
	own := ownerKey{instance: instName, procID: pid, proto: protoName, port: ownPort}
	ans := forward.Answer{
		Allow:          true,
		Action:         forward.ActionProcess,
		By:             instName,
		Target:         netip.AddrPortFrom(loopbackV4, ownPort),
		Opening:        entry.id,
		VerifyListener: func() bool { return e.stillOpen(key, entry.id) && e.ownsNow(own) },
		VerifyDatagram: func() bool { return e.stillOpen(key, entry.id) && e.stillOwns(own) },
		VerifyTCPPeer: func(localPort uint16) bool {
			ok, err := e.ownsTCPPeer(instName, pid, ownPort, localPort)
			return err == nil && ok
		},
	}
	if !e.answerStands(q) {
		ans = forward.Answer{Allow: false, Action: forward.ActionBlock, By: byDeny}
	}
	e.took(q, ans)
	if ans.Allow {
		if fltNow := e.filter(); fltNow != nil {
			if denied, _ := fltNow.Verdicts(q.Dst, q.Proto, q.DstPort); denied {
				ans = forward.Answer{Allow: false, Action: forward.ActionBlock, By: byDeny}
				e.took(q, ans)
			}
		}
	}
	return ans
}

// closedPort refuses what comes to a port that nobody has open. It has no entry
// in the table, unless it came to the port before, when it was open: datagrams
// of one source are one connection, and its entry would go on saying "allow"
// (R-Fixing-34).
func (e *Engine) closedPort(q forward.Question) forward.Answer {
	if flt := e.filter(); flt != nil {
		flt.Refused(connKeyOf(q))
	}
	return forward.Answer{Action: forward.ActionBlock}
}

// parseForwardArgs parses "<address> <port>" of a forward answer.
// Returns kind="refused" for port 0 and kind="error" for malformed syntax.
func parseForwardArgs(args []string) (addr netip.Addr, port uint16, kind, why string) {
	if len(args) != 2 {
		return netip.Addr{}, 0, "error", "forward takes an address and a port"
	}
	a, err := netip.ParseAddr(args[0])
	if err != nil {
		return netip.Addr{}, 0, "error", strconv.Quote(args[0]) + " is not an IP address"
	}
	if a.Zone() != "" {
		return netip.Addr{}, 0, "refused", "an address with a zone is refused"
	}
	if a.Is4In6() {
		return netip.Addr{}, 0, "error", "IPv4-in-IPv6 address " + a.String() + " is not accepted; write " + a.Unmap().String()
	}
	p, zero, ok := parsePortNumber(args[1])
	if zero {
		return netip.Addr{}, 0, "refused", "port 0 is refused"
	}
	if !ok {
		return netip.Addr{}, 0, "error", "port " + strconv.Quote(args[1]) + " is not a number from 1 to 65535"
	}
	return a, p, "", ""
}

// parseProcessArgs parses "<own port>" of a process answer.
func parseProcessArgs(args []string) (port uint16, kind, why string) {
	if len(args) != 1 {
		return 0, "error", "process takes one own port"
	}
	p, zero, ok := parsePortNumber(args[0])
	if zero {
		return 0, "refused", "port 0 is refused"
	}
	if !ok {
		return 0, "error", "port " + strconv.Quote(args[0]) + " is not a number from 1 to 65535"
	}
	return p, "", ""
}

// sanitizeReason strips control characters for log/error strings.
func sanitizeReason(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
}
