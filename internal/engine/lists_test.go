package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun/tuntest"
)

// The tests of M3: the filter around the adapter, the lists, and the
// connection table (docs/design/M3-allow-deny-lists.md).

// The addresses of the tests: this machine is at 10.10.0.2, and two
// addresses of the network of the adapter are at 10.10.0.1 and 10.10.0.3,
// under the names that the tests of the tunnel between machines had.
const (
	hubAddress   = "10.10.0.1"
	otherAddress = "10.10.0.3"
)

// aRule is a rule as the state folder keeps it.
func aRule(text string) state.Rule {
	r, err := filter.ParseRule(text)
	if err != nil {
		panic(err)
	}
	return state.Rule(r)
}

// ping is an echo request from src to dst.
func ping(dst, src string) []byte {
	return tuntest.Ping(netip.MustParseAddr(dst), netip.MustParseAddr(src))
}

// filterOf is the filter that was started behind the adapter: what stands
// behind it takes it from the engine.
func filterOf(t *testing.T, te *testEngine) *filter.Device {
	t.Helper()
	stack := te.lastStack()
	if stack == nil || stack.dev == nil {
		t.Fatal("nothing was started behind the adapter")
	}
	flt, ok := stack.dev.(*filter.Device)
	if !ok {
		t.Fatalf("what stands behind the adapter was started with a %T, and not with the filter", stack.dev)
	}
	return flt
}

// readThrough reads once from the filter, as what stands behind the
// adapter does: into a buffer with the room in front that it leaves. It
// gives the packet that passed, or nil when none did.
func readThrough(t *testing.T, flt *filter.Device) []byte {
	t.Helper()
	bufs, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	n, err := flt.Read(bufs, sizes, 16)
	if err != nil || n > 1 {
		t.Fatalf("Read gave %d, %v", n, err)
	}
	if n == 0 {
		return nil
	}
	return bytes.Clone(bufs[0][16 : 16+sizes[0]])
}

// writeThrough writes one packet to the filter, as what stands behind the
// adapter does: in a buffer with the room in front that it leaves.
func writeThrough(t *testing.T, flt *filter.Device, packet []byte) {
	t.Helper()
	buf := make([]byte, 16+len(packet))
	copy(buf[16:], packet)
	if n, err := flt.Write([][]byte{buf}, 16); err != nil || n > 1 {
		t.Fatalf("Write gave %d, %v", n, err)
	}
}

// onePacket says whether got is the one packet want.
func onePacket(got [][]byte, want []byte) bool {
	return len(got) == 1 && bytes.Equal(got[0], want)
}

// connLines is what "conns" says, one entry per line.
func connLines(conns []api.Conn) []string {
	out := make([]string, 0, len(conns))
	for _, c := range conns {
		line := fmt.Sprintf("%s %s %s %s -> %s", c.Verdict, c.Direction,
			c.Protocol, c.Src, c.Dst)
		if c.SrcPort != 0 || c.DstPort != 0 {
			line += fmt.Sprintf(" %d -> %d", c.SrcPort, c.DstPort)
		}
		if c.Fragment {
			line += " fragment"
		}
		out = append(out, fmt.Sprintf("%s %d pkts", line, c.Packets))
	}
	return out
}

// checksum4 is the checksum of the header of IPv4 (RFC 1071).
func checksum4(header []byte) uint16 {
	var total uint32
	for i := 0; i+1 < len(header); i += 2 {
		total += uint32(header[i])<<8 | uint32(header[i+1])
	}
	for total>>16 != 0 {
		total = total&0xffff + total>>16
	}
	return ^uint16(total)
}

// udpTo is a datagram of UDP from src to dst, in IPv4. The checksum of UDP
// may be left 0 in IPv4.
func udpTo(dst, src netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	from, to := src.As4(), dst.As4()
	copy(b[12:16], from[:])
	copy(b[16:20], to[:])
	binary.BigEndian.PutUint16(b[10:12], checksum4(b[:20]))
	u := b[20:]
	binary.BigEndian.PutUint16(u[0:2], srcPort)
	binary.BigEndian.PutUint16(u[2:4], dstPort)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(b[28:], payload)
	return b
}

// udp6To is a datagram of UDP from src to dst, in IPv6. The checksum of
// UDP is over a header that is not sent (RFC 8200, section 8.1).
func udp6To(dst, src netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, 48+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(8+len(payload)))
	b[6], b[7] = 17, 64
	copy(b[8:], of16(src))
	copy(b[24:], of16(dst))
	u := b[40:]
	binary.BigEndian.PutUint16(u[0:2], srcPort)
	binary.BigEndian.PutUint16(u[2:4], dstPort)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(b[48:], payload)
	var pseudo [40]byte
	copy(pseudo[0:16], of16(src))
	copy(pseudo[16:32], of16(dst))
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(u)))
	pseudo[39] = 17
	binary.BigEndian.PutUint16(u[6:], ^uint16(sum16(u, sum16(pseudo[:], 0))))
	return b
}

// udpPart is where a datagram that was written to the adapter says it
// comes from and goes to, and what it carries.
type udpPart struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	payload          []byte
}

func readUDP(t *testing.T, raw []byte) udpPart {
	t.Helper()
	if len(raw) < 28 || raw[0]>>4 != 4 || raw[9] != 17 {
		t.Fatalf("not a datagram of UDP in IPv4: % x", raw)
	}
	return udpPart{
		src:     netip.AddrFrom4([4]byte(raw[12:16])),
		dst:     netip.AddrFrom4([4]byte(raw[16:20])),
		srcPort: binary.BigEndian.Uint16(raw[20:22]),
		dstPort: binary.BigEndian.Uint16(raw[22:24]),
		payload: raw[28:],
	}
}

func readUDP6(t *testing.T, raw []byte) udpPart {
	t.Helper()
	if len(raw) < 48 || raw[0]>>4 != 6 || raw[6] != 17 {
		t.Fatalf("not a datagram of UDP in IPv6: % x", raw)
	}
	return udpPart{
		src:     netip.AddrFrom16([16]byte(raw[8:24])),
		dst:     netip.AddrFrom16([16]byte(raw[24:40])),
		srcPort: binary.BigEndian.Uint16(raw[40:42]),
		dstPort: binary.BigEndian.Uint16(raw[42:44]),
		payload: raw[48:],
	}
}

// udpAnswer is a datagram, and where it goes or came from.
type udpAnswer struct {
	data []byte
	addr *net.UDPAddr
}

// udpWays are the two ways between the stack and the internet of a test:
// what any flow of UDP sends on, the test takes from sent, and what the
// test puts in answers comes back to the flow that was made last, as the
// internet would send it. Each flow has a socket of its own, so that the
// answers of one go to it, and not to another flow that is still open.
type udpWays struct {
	mu      sync.Mutex
	current *udpSocket     // the socket of the flow that was made last
	sent    chan udpAnswer // what any flow sent on, and where it goes
}

// udpSocket is the socket of one flow of UDP, over the ways of the test.
type udpSocket struct {
	ways    *udpWays
	answers chan udpAnswer // what comes back to this flow
	mu      sync.Mutex
	done    chan struct{}
	shut    bool
}

func (w *udpWays) socket() net.PacketConn {
	s := &udpSocket{ways: w, answers: make(chan udpAnswer, 4),
		done: make(chan struct{})}
	w.mu.Lock()
	w.current = s
	w.mu.Unlock()
	return s
}

// answerTo is the socket whose flow the answers go to: the one that was
// made last.
func (w *udpWays) answerTo() *udpSocket {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.current
}

func (s *udpSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	got := addr.(*net.UDPAddr)
	data := bytes.Clone(p)
	select {
	case s.ways.sent <- udpAnswer{data, &net.UDPAddr{
		IP: append([]byte(nil), got.IP...), Port: got.Port}}:
		return len(p), nil
	case <-time.After(5 * time.Second):
		return 0, errors.New("the test did not take what the stack sent on")
	}
}

func (s *udpSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case a := <-s.answers:
		return copy(p, a.data), a.addr, nil
	case <-s.done:
		return 0, nil, net.ErrClosed
	}
}

// Close ends the read of this flow. The ways go on: another flow gets a
// socket of its own over them.
func (s *udpSocket) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shut {
		return nil
	}
	s.shut = true
	close(s.done)
	return nil
}

func (s *udpSocket) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (s *udpSocket) SetDeadline(time.Time) error      { return nil }
func (s *udpSocket) SetReadDeadline(time.Time) error  { return nil }
func (s *udpSocket) SetWriteDeadline(time.Time) error { return nil }

// askedOn waits for the stack to send a datagram on, and gives it with
// where it goes.
func askedOn(t *testing.T, w *udpWays) udpAnswer {
	t.Helper()
	select {
	case a := <-w.sent:
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("the stack sent nothing on")
		return udpAnswer{}
	}
}

// answered is what the internet answers to a datagram that went to addr:
// it comes back from addr, with payload, to the flow that was made last.
func answered(w *udpWays, addr *net.UDPAddr, payload []byte) {
	sock := w.answerTo()
	if sock == nil {
		panic("answered before a flow of UDP was made")
	}
	sock.answers <- udpAnswer{bytes.Clone(payload), addr}
}

// nothingCrosses waits, and fails when the stack sent a datagram on, or a
// packet came out of the adapter.
func nothingCrosses(t *testing.T, w *udpWays, adapter *tuntest.ChannelTUN) {
	t.Helper()
	select {
	case a := <-w.sent:
		t.Fatalf("the stack sent %q on to %s", a.data, a.addr)
	case got := <-adapter.Inbound:
		t.Fatalf("a packet came out of the adapter: % x", got)
	case <-time.After(300 * time.Millisecond):
	}
}

// comesBack waits for a packet to come out of the adapter, and reads it as
// a datagram of UDP, of the family that six says.
func comesBack(t *testing.T, adapter *tuntest.ChannelTUN, six bool) udpPart {
	t.Helper()
	select {
	case got := <-adapter.Inbound:
		if six {
			return readUDP6(t, got)
		}
		return readUDP(t, got)
	case <-time.After(5 * time.Second):
		t.Fatal("no datagram came out of the adapter")
	}
	return udpPart{}
}

// udpSockets gives the stack the sockets of the test: every flow of UDP
// gets a socket over the ways that come back, and a ping finds no socket,
// as on a machine of a test. The machine of a test is in no network of
// IPv6, and has no routes of IPv6 (near6 asks for nothing of the machine
// of the test).
func udpSockets(te *testEngine) *udpWays {
	w := &udpWays{sent: make(chan udpAnswer, 16)}
	te.mu.Lock()
	te.sockets = func(o *forward.Options) {
		o.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) {
			return w.socket(), nil
		}
		o.ListenEcho = noICMP
		o.Way6 = func() error { return nil }
		o.Own = func() ([]netip.Addr, error) { return nil, nil }
		o.Broadcasts = func() ([]netip.Addr, error) { return nil, nil }
		o.Networks = func() ([]netip.Prefix, error) { return nil, nil }
		o.Routes = func() ([]netip.Prefix, error) { return nil, nil }
	}
	te.mu.Unlock()
	return w
}

// TestUpGivesTheStackTheFilterAndNeverTheAdapter: what stands behind the
// adapter is started with the filter around the adapter, with the lists of
// the config (playbook, section 5.1: "No path from the adapter to the
// stack skips the filter").
func TestUpGivesTheStackTheFilterAndNeverTheAdapter(t *testing.T) {
	cfg := downConfig()
	cfg.Filter.Allow = []state.Rule{aRule(hubAddress)}
	te := newTestEngine(t, cfg)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev, stack := te.lastDev(), te.lastStack()
	flt := filterOf(t, te)
	if _, isAdapter := stack.dev.(*fakeDev); isAdapter {
		t.Fatal("what stands behind the adapter was started with the adapter itself")
	}
	// The network configuration got the adapter itself, as before: it
	// needs the adapter to find it on Windows.
	if applied, _ := te.net.calls(); applied != 1 {
		t.Errorf("the network was set %d times, want once", applied)
	}

	// What leaves: one packet to the allowed address, one to another.
	dev.packets = make(chan []byte, 4)
	toFriend, toOther := ping(hubAddress, "10.10.0.2"), ping(otherAddress, "10.10.0.2")
	dev.packets <- toOther
	if got := readThrough(t, flt); got != nil {
		t.Errorf("a packet to an address that is not allowed left: %x", got)
	}
	dev.packets <- toFriend
	if got := readThrough(t, flt); !bytes.Equal(got, toFriend) {
		t.Errorf("a packet to the allowed address did not leave as it was: %x", got)
	}
	// What arrives: one packet from the allowed address, one from another.
	fromOther, fromFriend := ping("10.10.0.2", otherAddress), ping("10.10.0.2", hubAddress)
	writeThrough(t, flt, fromOther)
	if got := dev.wrote(); len(got) != 0 {
		t.Errorf("a packet from an address that is not allowed arrived: %x", got)
	}
	writeThrough(t, flt, fromFriend)
	if got := dev.wrote(); !onePacket(got, fromFriend) {
		t.Errorf("a packet from the allowed address did not arrive as it was: %x", got)
	}

	// "conns" shows what passed and what did not, the newest first.
	want := []string{
		"allow in icmp 10.10.0.1 -> 10.10.0.2 1 pkts",
		"deny in icmp 10.10.0.3 -> 10.10.0.2 1 pkts",
		"allow out icmp 10.10.0.2 -> 10.10.0.1 1 pkts",
		"deny out icmp 10.10.0.2 -> 10.10.0.3 1 pkts",
	}
	if got := connLines(te.e.Conns()); !slices.Equal(got, want) {
		t.Errorf("the connections are\n got %v\nwant %v", got, want)
	}

	// The table goes with the adapter.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Conns(); got == nil || len(got) != 0 {
		t.Errorf("after down the connections are %+v, want an empty list", got)
	}
}

// TestARuleIsAddedAndRemovedThroughTheEngine: a rule that is added goes to
// the filter at once and to config.json, so that it is there after a
// restart. A rule that is removed goes from both. The whole path of a
// packet says so.
func TestARuleIsAddedAndRemovedThroughTheEngine(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	toFriend := ping(hubAddress, "10.10.0.2")

	// Nothing is allowed: nothing leaves.
	dev.packets <- toFriend
	if got := readThrough(t, flt); got != nil {
		t.Fatalf("a packet left although nothing is allowed: %x", got)
	}

	// Added: it goes to the filter, to the status and to config.json.
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatalf("allow add gave %v", err)
	}
	dev.packets <- toFriend
	if got := readThrough(t, flt); !bytes.Equal(got, toFriend) {
		t.Fatalf("a packet did not leave after its address was allowed: %x", got)
	}
	want := api.FilterStatus{Default: "deny", Allow: []string{hubAddress + "/32"},
		Deny: []string{}}
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, want.Allow) ||
		!slices.Equal(got.Deny, want.Deny) || got.Default != want.Default {
		t.Errorf("the status says %+v, want %+v", got, want)
	}
	if got := te.e.Rules(api.ListAllow); !slices.Equal(got, want.Allow) {
		t.Errorf("the allow list is %v, want %v", got, want.Allow)
	}
	if got := te.e.Rules(api.ListDeny); len(got) != 0 {
		t.Errorf("the deny list is %v, want nothing", got)
	}
	if got := te.store.cfg.Filter; got.Default != state.DefaultDeny ||
		!slices.Equal(got.Allow, []state.Rule{aRule(hubAddress)}) || len(got.Deny) != 0 {
		t.Errorf("config.json keeps %+v", got)
	}

	// Denied inside the allowed: deny wins, from the next packet on.
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatalf("deny add gave %v", err)
	}
	dev.packets <- toFriend
	if got := readThrough(t, flt); got != nil {
		t.Fatalf("a packet left after its address was denied: %x", got)
	}
	// The lists are in one order: that of the filter.
	if err := te.e.AddRule(ctx, api.ListDeny, "10.99.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; !slices.Equal(got.Deny,
		[]string{"10.10.0.0/24", "10.99.0.0/16"}) ||
		!slices.Equal(got.Allow, []string{"10.0.0.0/8", "10.10.0.1/32"}) {
		t.Errorf("the status says %+v, want both lists in the order of the filter", got)
	}

	// Removed, with the address as it was given: it goes from the filter
	// and from config.json.
	if err := te.e.RemoveRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatalf("deny remove gave %v", err)
	}
	dev.packets <- toFriend
	if got := readThrough(t, flt); !bytes.Equal(got, toFriend) {
		t.Fatalf("a packet did not leave after the deny rule was taken away: %x", got)
	}
	if err := te.e.RemoveRule(ctx, api.ListAllow, "10.10.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := te.e.RemoveRule(ctx, api.ListAllow, "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	dev.packets <- toFriend
	if got := readThrough(t, flt); got != nil {
		t.Fatalf("a packet left after nothing is allowed again: %x", got)
	}
	if got := te.store.cfg.Filter; len(got.Allow) != 0 ||
		!slices.Equal(got.Deny, []state.Rule{aRule("10.99.0.0/16")}) {
		t.Errorf("config.json keeps %+v", got)
	}
}

// TestWhatARuleRequestRefuses: what cannot be used (400), what is there
// already (409) and what is not there (404). Nothing of it comes to the
// filter or to config.json.
func TestWhatARuleRequestRefuses(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	before := te.store.cfg.Filter

	for _, tc := range []struct {
		name string
		list api.List
		rule string
		code int
		want string
	}{
		{"a rule that is neither an address nor a network", api.ListAllow, "10.10.0.300",
			http.StatusBadRequest, "neither an address nor a network"},
		{"an address with a port after a colon, which is no rule", api.ListDeny, "10.10.0.1:5201",
			http.StatusBadRequest, "neither an address nor a network"},
		{"a port without a protocol", api.ListDeny, "10.0.0.0/8 443",
			http.StatusBadRequest, `is a protocol, "tcp", "udp" or "icmp"`},
		{"a port with icmp", api.ListDeny, "10.0.0.0/8 icmp 8",
			http.StatusBadRequest, "icmp has no port"},
		{"a row whose first port is after its last", api.ListDeny, "0.0.0.0/0 udp 6999-6881",
			http.StatusBadRequest, "after its last one"},
		{"a rule with bits after the network", api.ListDeny, "10.10.0.9/24",
			http.StatusBadRequest, "has bits after the network"},
		{"a rule in the IPv6 form of an IPv4 address", api.ListAllow, "::ffff:10.10.0.1",
			http.StatusBadRequest, "write it as 10.10.0.1"},
		{"a text that is far too long", api.ListAllow, strings.Repeat("1", 5000),
			http.StatusBadRequest, "longer than any rule"},
		{"a list that is not", api.List("block"), "10.10.0.1",
			http.StatusBadRequest, `there is no list "block"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := te.e.AddRule(ctx, tc.list, tc.rule)
			if apiCode(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("add gave %v (code %d), want code %d and %q in it",
					err, apiCode(err), tc.code, tc.want)
			}
			err = te.e.RemoveRule(ctx, tc.list, tc.rule)
			if apiCode(err) != tc.code {
				t.Fatalf("remove gave %v (code %d), want code %d",
					err, apiCode(err), tc.code)
			}
		})
	}
	// A rule the list has already: 409 for "add", and it stays.
	err := te.e.AddRule(ctx, api.ListAllow, hubAddress)
	if apiCode(err) != http.StatusConflict ||
		!strings.Contains(err.Error(), "the allow list has the rule 10.10.0.1/32 already") {
		t.Errorf("add of a rule that is there gave %v (code %d), want 409", err, apiCode(err))
	}
	err = te.e.RemoveRule(ctx, api.ListAllow, otherAddress)
	if apiCode(err) != http.StatusNotFound ||
		!strings.Contains(err.Error(), "the allow list has no rule 10.10.0.3/32") {
		t.Errorf("remove of a rule that is not there gave %v (code %d), want 404", err, apiCode(err))
	}
	// Nothing of what was refused came to the filter or to the file.
	if got := te.store.cfg.Filter; got.Default != before.Default ||
		!slices.Equal(got.Allow, before.Allow) || !slices.Equal(got.Deny, before.Deny) {
		t.Errorf("config.json keeps %+v, want %+v", got, before)
	}
	toFriend := ping(hubAddress, "10.10.0.2")
	dev.packets <- toFriend
	if got := readThrough(t, flt); !bytes.Equal(got, toFriend) {
		t.Errorf("the filter was changed by what was refused: %x", got)
	}
}

// TestARuleChangedWhileTheAdapterIsDownChangesOnlyConfigJSON: there is no
// filter to give it to. The next "up" gives the filter what the file says.
func TestARuleChangedWhileTheAdapterIsDownChangesOnlyConfigJSON(t *testing.T) {
	te := newTestEngine(t, downConfig())
	runEngine(t, te)
	waitFor(t, "the config", func() bool { return te.e.Status().MTU != 0 })
	ctx := context.Background()

	if got := te.e.Conns(); got == nil || len(got) != 0 {
		t.Errorf("while the adapter is down the connections are %+v, want an empty list", got)
	}
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatalf("deny add while the adapter is down gave %v", err)
	}
	if len(te.asks) != 0 {
		t.Errorf("%d stacks were made although the adapter is down", len(te.asks))
	}
	want := api.FilterStatus{Default: "deny", Allow: []string{},
		Deny: []string{"10.10.0.0/24"}}
	if st := te.e.Status(); st.State != api.StateDown ||
		!slices.Equal(st.Filter.Deny, want.Deny) || !slices.Equal(st.Filter.Allow, want.Allow) {
		t.Errorf("the status is %+v, want down and the lists %+v", st, want)
	}

	// "up" gives the filter what the file says.
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	te.lastDev().packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	te.lastDev().packets <- ping(hubAddress, "10.10.0.2")
	if got := readThrough(t, flt); got != nil {
		t.Errorf("a packet to the denied range left: %x", got)
	}
}

// TestARuleIsNotSavedWhenConfigJSONCannotBeSaved: the file and the filter
// keep the same lists. When config.json cannot be saved, the filter gets
// its old lists back.
func TestARuleIsNotSavedWhenConfigJSONCannotBeSaved(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	toFriend := ping(hubAddress, "10.10.0.2")

	te.store.setErr = errors.New("the disk is full")
	err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24")
	if err == nil || !strings.Contains(err.Error(), "saving the lists") ||
		!strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("deny add gave %v", err)
	}
	// The filter has the lists of the file back: the address is still
	// allowed.
	dev.packets <- toFriend
	if got := readThrough(t, flt); !bytes.Equal(got, toFriend) {
		t.Errorf("after the save failed the filter kept the lists that were not saved: %x", got)
	}
	if st := te.e.Status(); st.State != api.StateUp {
		t.Errorf("the status is %+v, want up: a change that is not saved leaves the adapter as it is", st)
	}
	if st := te.e.Status(); !slices.Equal(st.Filter.Deny, []string{}) ||
		!slices.Equal(st.Filter.Allow, []string{"10.10.0.1/32"}) {
		t.Errorf("the status says %+v, want the lists of the file", st.Filter)
	}
}

// TestAHandEditOfTheFileWaitsForUpThoughARuleIsChanged: an administrator
// edits config.json by hand while the adapter is up. The edit applies at
// the next "up", as the guide says, and no change through the CLI applies
// it. A rule that is added goes to the lists the filter has and to the
// lists of the file, each as it is. After a save that failed, the filter
// has the lists it had, and not those of the file (S3-01).
func TestAHandEditOfTheFileWaitsForUpThoughARuleIsChanged(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 8)
	flt := filterOf(t, te)
	toOther, toRange := ping(otherAddress, "10.10.0.2"), ping("10.20.0.5", "10.10.0.2")

	// By hand, since the adapter came up: the default "allow", and a rule
	// for another range. None of it is applied: the filter was made with
	// the default "deny" and no rule.
	edited := downConfig()
	edited.Up = true
	edited.Filter.Default = state.DefaultAllow
	edited.Filter.Allow = []state.Rule{aRule("10.20.0.0/16")}
	te.store.cfg = edited

	// A rule is denied. The filter keeps the default it was made with: a
	// packet to an address in neither list does not pass.
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.8"); err != nil {
		t.Fatalf("deny add gave %v", err)
	}
	dev.packets <- toOther
	if got := readThrough(t, flt); got != nil {
		t.Errorf("a change through the CLI applied a hand edit of the file: "+
			"a packet to %s left, %x", otherAddress, got)
	}
	if st := te.e.Status().Filter; st.Default != "deny" ||
		!slices.Equal(st.Allow, []string{}) ||
		!slices.Equal(st.Deny, []string{"10.10.0.8/32"}) {
		t.Errorf("the status says %+v, want the default deny, no allow rule "+
			"and the one deny rule", st)
	}
	// The file keeps the hand edit, and has the rule.
	if got := te.store.cfg.Filter; got.Default != state.DefaultAllow ||
		!slices.Equal(got.Allow, []state.Rule{aRule("10.20.0.0/16")}) ||
		!slices.Equal(got.Deny, []state.Rule{aRule("10.10.0.8")}) {
		t.Errorf("config.json keeps %+v, want the hand edit and the deny rule", got)
	}

	// The rule of the file that is not applied is not "there already": it
	// goes to the filter, and the file stays as it is.
	if err := te.e.AddRule(ctx, api.ListAllow, "10.20.0.0/16"); err != nil {
		t.Fatalf("allow add of a rule that the file has and the filter has not gave %v", err)
	}
	dev.packets <- toRange
	if got := readThrough(t, flt); !bytes.Equal(got, toRange) {
		t.Errorf("a packet to the range that was allowed did not leave: %x", got)
	}
	if got := te.store.cfg.Filter.Allow; !slices.Equal(got, []state.Rule{aRule("10.20.0.0/16")}) {
		t.Errorf("config.json has the allow list %v, want the rule once", got)
	}

	// The save fails: the filter has the lists it had back, and not those
	// of the file, which say "allow".
	te.store.setErr = errors.New("the disk is full")
	err := te.e.AddRule(ctx, api.ListDeny, otherAddress)
	if err == nil || !strings.Contains(err.Error(), "saving the lists") ||
		!strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("deny add with a file that cannot be saved gave %v", err)
	}
	dev.packets <- toOther
	if got := readThrough(t, flt); got != nil {
		t.Errorf("after a save that failed the filter has the lists of the "+
			"file: a packet to %s left, %x", otherAddress, got)
	}
	if st := te.e.Status().Filter; st.Default != "deny" ||
		!slices.Equal(st.Deny, []string{"10.10.0.8/32"}) {
		t.Errorf("after a save that failed the status says %+v, want the lists "+
			"the filter has", st)
	}
	te.store.setErr = nil

	// "down" and "up" apply what the file says.
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev, flt = te.lastDev(), filterOf(t, te)
	dev.packets = make(chan []byte, 8)
	dev.packets <- toOther
	if got := readThrough(t, flt); !bytes.Equal(got, toOther) {
		t.Errorf("after down and up the hand edit is not applied: a packet to "+
			"%s did not leave, %x", otherAddress, got)
	}
	// The rule whose save failed is in neither, as the file has it not.
	if st := te.e.Status().Filter; st.Default != "allow" ||
		!slices.Equal(st.Allow, []string{"10.20.0.0/16"}) ||
		!slices.Equal(st.Deny, []string{"10.10.0.8/32"}) {
		t.Errorf("after down and up the status says %+v, want the lists of the file", st)
	}
}

// TestWhatDecidesThatARuleIsThereIsTheFilter: while the adapter is up, the
// lists of the filter say whether a rule is there already or is not there.
// Not the file, which may have been edited by hand since the adapter came
// up (S3-01).
func TestWhatDecidesThatARuleIsThereIsTheFilter(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	// By hand: the rule is out of the file, and another one is in.
	edited := te.store.cfg
	edited.Filter.Allow = []state.Rule{aRule(otherAddress)}
	te.store.cfg = edited

	err := te.e.AddRule(ctx, api.ListAllow, hubAddress)
	if apiCode(err) != http.StatusConflict {
		t.Errorf("add of a rule that the filter has and the file has not gave "+
			"%v (code %d), want 409", err, apiCode(err))
	}
	err = te.e.RemoveRule(ctx, api.ListAllow, otherAddress)
	if apiCode(err) != http.StatusNotFound {
		t.Errorf("remove of a rule that the file has and the filter has not "+
			"gave %v (code %d), want 404", err, apiCode(err))
	}

	// The rule the filter has goes, although the file has it not. The file
	// is as it was.
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	if err := te.e.RemoveRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatalf("remove of a rule that the filter has gave %v", err)
	}
	toFriend := ping(hubAddress, "10.10.0.2")
	dev.packets <- toFriend
	if got := readThrough(t, flt); got != nil {
		t.Errorf("the rule is applied still: a packet to the allowed address left, %x", got)
	}
	if st := te.e.Status().Filter; len(st.Allow) != 0 {
		t.Errorf("the status says %+v, want no allow rule", st)
	}
	if got := te.store.cfg.Filter.Allow; !slices.Equal(got, []state.Rule{aRule(otherAddress)}) {
		t.Errorf("config.json has the allow list %v, want only the rule that was "+
			"put there by hand", got)
	}
}

// TestUpRemovesTheAdapterWhenTheFilterCannotBeMade: the lists are checked
// when config.json is read, so this needs a config that was not checked.
// Then nothing passes, rather than everything: the adapter is not made,
// and what was made is gone again.
func TestUpRemovesTheAdapterWhenTheFilterCannotBeMade(t *testing.T) {
	te := newTestEngine(t, downConfig())
	cfg := downConfig()
	cfg.Filter.Deny = []state.Rule{{Net: netip.MustParsePrefix("10.10.0.9/24")}}
	te.store.mu.Lock()
	te.store.cfg = cfg
	te.store.mu.Unlock()
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "making the filter") ||
		!strings.Contains(err.Error(), "bits after the network") {
		t.Fatalf("up gave %v", err)
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Error("the adapter is still there although the filter could not be made")
	}
	if stack := te.lastStack(); stack != nil {
		t.Error("something was started behind the adapter although the filter could not be made")
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Adapter != "" ||
		!strings.Contains(st.Error, "making the filter") {
		t.Errorf("the status is %+v", st)
	}
}

// TestTheStatusSaysTheListsTheAdapterWasMadeWith: an administrator edits
// config.json while the adapter is up. "status" says what is applied, and
// "down" and "up" apply the change.
func TestTheStatusSaysTheListsTheAdapterWasMadeWith(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(te.log.String(), "up already with the lists") {
		t.Errorf("the log says that the lists changed although they did not:\n%s", te.log.String())
	}
	changed := downConfig()
	changed.Filter.Allow = []state.Rule{aRule(hubAddress)}
	te.store.mu.Lock()
	te.store.cfg = changed
	te.store.mu.Unlock()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; len(got.Allow) != 0 {
		t.Errorf("the status says %+v; it must say the lists the adapter was made with", got)
	}
	if !strings.Contains(te.log.String(), `"down" and "up" apply them`) {
		t.Errorf("the log does not say how the change is applied:\n%s", te.log.String())
	}
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, []string{"10.10.0.1/32"}) {
		t.Errorf("after down and up the status says %+v", got)
	}
}

// TestConnsSayWhatWasSeen: the fields of one entry, as the API sends them.
func TestConnsSayWhatWasSeen(t *testing.T) {
	cfg := downConfig()
	cfg.Filter.Default = state.DefaultAllow // everything is allowed but what the deny list has
	cfg.Filter.Deny = []state.Rule{aRule(otherAddress)}
	te := newTestEngine(t, cfg)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	flt := filterOf(t, te)
	writeThrough(t, flt, ping("10.10.0.2", otherAddress)) // denied: from another address

	conns := te.e.Conns()
	if len(conns) != 1 {
		t.Fatalf("the connections are %+v, want one", conns)
	}
	c := conns[0]
	if c.Verdict != api.VerdictDeny || c.Direction != api.DirectionIn ||
		c.Protocol != "icmp" || c.ICMP != "echo request" ||
		c.Src != otherAddress || c.Dst != "10.10.0.2" || c.SrcPort != 0 ||
		c.Fragment || c.Packets != 1 || c.Bytes != 32 {
		t.Errorf("the connection is %+v", c)
	}
	for _, when := range []string{c.FirstSeen, c.LastSeen} {
		if _, err := time.Parse(time.RFC3339, when); err != nil {
			t.Errorf("%q is not RFC 3339: %v", when, err)
		}
	}
	// A TCP segment: with its ports. The newest comes first.
	writeThrough(t, flt, tcpFromAllowed())
	conns = te.e.Conns()
	if want := []string{
		"allow in tcp 10.10.0.1 -> 10.10.0.2 5201 -> 51000 1 pkts",
		"deny in icmp 10.10.0.3 -> 10.10.0.2 1 pkts",
	}; !slices.Equal(connLines(conns), want) {
		t.Errorf("the connections are %v, want %v", connLines(conns), want)
	}
	// A second packet of the first connection is counted where it belongs.
	writeThrough(t, flt, ping("10.10.0.2", otherAddress))
	conns = te.e.Conns()
	if want := []string{
		"deny in icmp 10.10.0.3 -> 10.10.0.2 2 pkts",
		"allow in tcp 10.10.0.1 -> 10.10.0.2 5201 -> 51000 1 pkts",
	}; !slices.Equal(connLines(conns), want) {
		t.Errorf("the connections are %v, want %v", connLines(conns), want)
	}
}

// tcpFromAllowed is a TCP segment from the allowed address, port 5201, to
// this machine.
func tcpFromAllowed() []byte {
	packet := make([]byte, 52) // IPv4 header, TCP header, 12 bytes
	packet[0] = 4<<4 | 5
	packet[2], packet[3] = 0, 52
	packet[8], packet[9] = 64, 6
	copy(packet[12:], netip.MustParseAddr(hubAddress).AsSlice())
	copy(packet[16:], netip.MustParseAddr("10.10.0.2").AsSlice())
	packet[20], packet[21], packet[22], packet[23] = 5201>>8, 5201&0xff, 51000>>8, 51000&0xff
	packet[32] = 5 << 4
	return packet
}

// sum16 is the sum of the 16-bit words of buf, as the internet checksum
// (RFC 1071) folds them: with initial as what was summed before.
func sum16(buf []byte, initial uint32) uint32 {
	v := initial
	for i := 0; i+1 < len(buf); i += 2 {
		v += uint32(binary.BigEndian.Uint16(buf[i:]))
	}
	if len(buf)%2 == 1 {
		v += uint32(buf[len(buf)-1]) << 8
	}
	for v>>16 != 0 {
		v = (v >> 16) + (v & 0xffff)
	}
	return v
}

// of16 is an address of IPv6 as its 16 bytes.
func of16(a netip.Addr) []byte {
	v := a.As16()
	return v[:]
}

// TestTwoAddressesOfBothFamiliesPassTheListsInBothDirections (R6-02): the
// machine has an address of IPv4 and one of IPv6. A datagram of UDP passes
// in either family, each way: out to the address that was asked, and back
// from it, when the lists allow it.
func TestTwoAddressesOfBothFamiliesPassTheListsInBothDirections(t *testing.T) {
	const friend4 = "203.0.113.5"
	const friend6 = "2001:db8::5"
	cfg := downConfig()
	cfg.SecondAddress = netip.MustParseAddr("fd00::2")
	// A route of a family needs an address of that family (R6-02): the
	// machine has a network of each family, next to the one of the
	// adapter.
	cfg.Routes = append(slices.Clone(cfg.Routes), netip.MustParsePrefix("fd00::/64"))
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the config of the test is not valid: %v", err)
	}
	te := newRealEngine(t, cfg)
	sock := udpSockets(te)
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{friend4, friend6} {
		if err := te.e.AddRule(ctx, api.ListAllow, rule); err != nil {
			t.Fatal(err)
		}
	}

	// The adapter got both addresses, and the status says both.
	adapter4, adapter6 := te.net.applied[0].ByFamily()
	st := te.e.Status()
	if adapter4.Addr().String() != st.Address || adapter6.Addr().String() != st.Address6 {
		t.Errorf("the adapter got %s and %s, and the status says %s and %s; want the same two",
			adapter4, adapter6, st.Address, st.Address6)
	}

	// Of IPv4, each way.
	te.adapter().Outbound <- udpTo(netip.MustParseAddr(friend4), me, 40000, 53, []byte("question"))
	q := askedOn(t, sock)
	if string(q.data) != "question" || q.addr.String() != friend4+":53" {
		t.Fatalf("the stack sent %q to %s", q.data, q.addr)
	}
	ip4 := netip.MustParseAddr(friend4).As4()
	answered(sock, &net.UDPAddr{IP: ip4[:], Port: 53}, []byte("answer"))
	if got := comesBack(t, te.adapter(), false); got.src.String() != friend4 ||
		got.srcPort != 53 || got.dst != me || got.dstPort != 40000 ||
		string(got.payload) != "answer" {
		t.Fatalf("the machine got %+v; want the answer of %s:53", got, friend4)
	}

	// Of IPv6, each way.
	te.adapter().Outbound <- udp6To(netip.MustParseAddr(friend6),
		cfg.SecondAddress, 40001, 53, []byte("question 6"))
	q = askedOn(t, sock)
	if string(q.data) != "question 6" || q.addr.String() != "["+friend6+"]:53" {
		t.Fatalf("the stack sent %q to %s", q.data, q.addr)
	}
	ip6 := netip.MustParseAddr(friend6).As16()
	answered(sock, &net.UDPAddr{IP: ip6[:], Port: 53}, []byte("answer 6"))
	if got := comesBack(t, te.adapter(), true); got.src.String() != friend6 ||
		got.srcPort != 53 || got.dst != cfg.SecondAddress || got.dstPort != 40001 ||
		string(got.payload) != "answer 6" {
		t.Fatalf("the machine got %+v; want the answer of [%s]:53", got, friend6)
	}
}

// TestADeniedAddressIsNotReachedInEitherDirectionAndAnAllowedOneIs: a
// datagram passes while its address is allowed, each way, and does not
// once it is denied, in either direction (playbook, M3, "done when"). The
// lists are changed while the adapter runs, and a change works at once.
func TestADeniedAddressIsNotReachedInEitherDirectionAndAnAllowedOneIs(t *testing.T) {
	te := newRealEngine(t, downConfig())
	sock := udpSockets(te)
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()

	// A new installation: nothing is allowed, so nothing passes.
	adapter.Outbound <- udpTo(web, me, 40000, 53, []byte("question"))
	nothingCrosses(t, sock, adapter)

	// An allowed address can be reached: one rule, and the datagram
	// passes from the next one on, each way.
	if err := te.e.AddRule(ctx, api.ListAllow, web.String()); err != nil {
		t.Fatal(err)
	}
	adapter.Outbound <- udpTo(web, me, 40001, 53, []byte("question"))
	q := askedOn(t, sock)
	if string(q.data) != "question" || q.addr.String() != web.String()+":53" {
		t.Fatalf("the stack sent %q to %s", q.data, q.addr)
	}
	answered(sock, &net.UDPAddr{IP: web.AsSlice(), Port: 53}, []byte("answer"))
	if got := comesBack(t, te.adapter(), false); string(got.payload) != "answer" ||
		got.src != web || got.srcPort != 53 || got.dst != me || got.dstPort != 40001 {
		t.Fatalf("the machine got %+v; want the answer of %s:53", got, web)
	}

	// "conns" shows the connection that was made, with what was decided
	// of it and by whom (M-Fixing, part 3, section 4.6). The attempt that
	// was denied when it left was no connection: nothing was decided of
	// it, and it is in no table. What was decided here was said by the
	// allow list.
	var connections int
	for _, line := range connLines(te.e.Conns()) {
		if strings.HasPrefix(line, "allow out udp 10.10.0.2 -> 203.0.113.5 40001 -> 53") {
			connections++
		}
	}
	if connections != 1 {
		t.Errorf("the connections are %v; want the one connection that the "+
			"allow list accepted", connLines(te.e.Conns()))
	}

	// A denied address cannot be reached, in either direction: a denied
	// range around the allowed address, and deny wins.
	if err := te.e.AddRule(ctx, api.ListDeny, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	adapter.Outbound <- udpTo(web, me, 40002, 53, []byte("question"))
	nothingCrosses(t, sock, adapter)
	// An answer to the flow that was made before the denial does not come
	// in either: the lists judge what arrives as they judge what leaves.
	answered(sock, &net.UDPAddr{IP: web.AsSlice(), Port: 53}, []byte("answer 2"))
	nothingCrosses(t, sock, te.adapter())

	// The rule goes: it passes again, at once.
	if err := te.e.RemoveRule(ctx, api.ListDeny, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	adapter.Outbound <- udpTo(web, me, 40003, 53, []byte("question"))
	askedOn(t, sock)
	answered(sock, &net.UDPAddr{IP: web.AsSlice(), Port: 53}, []byte("answer 3"))
	if got := comesBack(t, te.adapter(), false); string(got.payload) != "answer 3" {
		t.Fatalf("the machine got %+v; want the answer that was allowed again", got)
	}
}

// TestTheListsAreThereAfterARestart: a rule is saved in config.json, and
// the filter of the next "up" is made with it (playbook, M3: "still there
// after a restart"). The adapter is taken down and up, as after a boot.
func TestTheListsAreThereAfterARestart(t *testing.T) {
	te := newRealEngine(t, downConfig())
	sock := udpSockets(te)
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, web.String()); err != nil {
		t.Fatal(err)
	}
	passes := func(port uint16, payload []byte) {
		t.Helper()
		te.adapter().Outbound <- udpTo(web, me, port, 53, payload)
		q := askedOn(t, sock)
		if string(q.data) != string(payload) {
			t.Fatalf("the stack sent %q, want %q", q.data, payload)
		}
		answered(sock, &net.UDPAddr{IP: web.AsSlice(), Port: 53}, payload)
		if got := comesBack(t, te.adapter(), false); string(got.payload) != string(payload) {
			t.Fatalf("the machine got %+v", got)
		}
	}
	passes(40000, []byte("question"))

	// The address is denied, and the adapter goes down and up: the lists
	// are as they were saved.
	if err := te.e.AddRule(ctx, api.ListDeny, web.String()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, []string{"203.0.113.5/32"}) ||
		!slices.Equal(got.Deny, []string{"203.0.113.5/32"}) {
		t.Errorf("after the restart the status says %+v, want both lists as they were saved", got)
	}
	te.adapter().Outbound <- udpTo(web, me, 40001, 53, []byte("question"))
	nothingCrosses(t, sock, te.adapter())

	// The rule goes, and the datagram passes again.
	if err := te.e.RemoveRule(ctx, api.ListDeny, web.String()); err != nil {
		t.Fatal(err)
	}
	passes(40002, []byte("question"))
}
