package wg

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// The tests of this file run the real WireGuard device, over real UDP
// sockets on this machine: two transports in one process talk to each
// other as two machines do. The adapters are the channel adapters of
// wireguard-go, so this runs on every system.

// The addresses of the two machines of the tests.
const (
	hubAddress    = "10.9.0.1"
	clientAddress = "10.9.0.2"
	hubNetwork    = "10.9.0.0/24"
)

// node is one end of a tunnel: a transport with its key and its adapter.
type node struct {
	private key.Private
	adapter *tuntest.ChannelTUN
	tr      *Transport
	log     *bytes.Buffer
}

func newNode(t *testing.T, port uint16) *node {
	t.Helper()
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return newNodeWithKey(t, private, port)
}

// newNodeWithKey is a node with this private key: a machine that comes
// back keeps its key.
func newNodeWithKey(t *testing.T, private key.Private, port uint16) *node {
	t.Helper()
	n := &node{private: private, adapter: tuntest.NewChannelTUN(),
		log: &bytes.Buffer{}}
	var err error
	n.tr, err = New(Options{PrivateKey: private, Port: port,
		Logf: func(format string, args ...any) {
			fmt.Fprintf(n.log, format+"\n", args...)
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.tr.Start(n.adapter.TUN()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the log of the node:\n%s", n.log.String())
		}
		if err := n.tr.Close(); err != nil {
			t.Errorf("closing the transport: %v", err)
		}
	})
	return n
}

// publicKey is the public key of the node, as the config keeps it.
func (n *node) publicKey() key.Key { return n.private.Public() }

// endpoint is where the node is reached on this machine.
func (n *node) endpoint() string {
	return fmt.Sprintf("127.0.0.1:%d", n.tr.Status().Port)
}

// aPeerFor is a peer with the public key of other, at its address in the
// tunnel. allowed are its allowed IPs; none means its address only.
func aPeerFor(other key.Key, address, endpoint string,
	keepalive time.Duration, allowed ...netip.Prefix) transport.Peer {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		panic(err)
	}
	if len(allowed) == 0 {
		allowed = []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}
	}
	return transport.Peer{PublicKey: other.String(), Address: addr,
		Endpoint: endpoint, AllowedIPs: allowed, Keepalive: keepalive}
}

// peerStatus is what the node knows of the peer with the public key.
func (n *node) peerStatus(publicKey key.Key) transport.PeerStatus {
	for _, p := range n.tr.Status().Peers {
		if p.PublicKey == publicKey.String() {
			return p
		}
	}
	return transport.PeerStatus{}
}

// handshakenWith waits until the node shook hands with the peer, and
// returns what it knows of it.
func handshakenWith(t *testing.T, n *node, peer key.Key,
) transport.PeerStatus {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		p := n.peerStatus(peer)
		if !p.LastHandshake.IsZero() {
			return p
		}
		if time.Now().After(deadline) {
			t.Fatalf("no handshake with the peer %s in 10 seconds; the status is %+v",
				peer, n.tr.Status().Peers)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// send gives the adapter of the node a packet, as the system of a machine
// gives one to the tunnel.
func send(t *testing.T, n *node, packet []byte) {
	t.Helper()
	select {
	case n.adapter.Outbound <- packet:
	case <-time.After(5 * time.Second):
		t.Fatal("the adapter took no packet")
	}
}

// receive reads the packet that came out of the tunnel into the adapter of
// the node, as the system of a machine gets one.
func receive(t *testing.T, n *node) []byte {
	t.Helper()
	select {
	case packet := <-n.adapter.Inbound:
		return packet
	case <-time.After(10 * time.Second):
		t.Fatal("no packet came out of the tunnel")
		return nil
	}
}

// ping is an IPv4 packet from src to dst.
func ping(dst, src string) []byte {
	return tuntest.Ping(netip.MustParseAddr(dst), netip.MustParseAddr(src))
}

// connected returns a hub and a client that shook hands. The hub has the
// client as its peer, with no endpoint: it learns where the client is. The
// client has the hub as its peer, which it reaches on this machine, and it
// keeps the connection alive, as a client does behind a translation.
func connected(t *testing.T) (hub, client *node) {
	t.Helper()
	hub, client = newNode(t, 0), newNode(t, 0)
	if hub.tr.Status().Port == 0 {
		t.Fatal("the hub listens on no port")
	}
	mustSet(t, hub.tr, aPeerFor(client.publicKey(), clientAddress, "", 0))
	mustSet(t, client.tr, aPeerFor(hub.publicKey(), hubAddress, hub.endpoint(),
		25*time.Second, netip.MustParsePrefix(hubNetwork)))

	// The client says hello: a handshake begins with a packet.
	send(t, client, ping(hubAddress, clientAddress))
	receive(t, hub)
	handshakenWith(t, hub, client.publicKey())
	return hub, client
}

// TestTheHubHearsAClientThatWentAndCameBack: the client goes away while
// the hub has a packet for it, as when the service of the client restarts.
// The hub sends to the port where the client was, and nothing listens
// there now: the system of the client says "port unreachable". On Windows
// that comes to the socket of the hub as a reset of the connection. The
// hub must hear the client when it comes back: the same machine, so the
// same key, and another port.
func TestTheHubHearsAClientThatWentAndCameBack(t *testing.T) {
	hub, client := connected(t)
	if err := client.tr.Close(); err != nil {
		t.Fatalf("taking the client away: %v", err)
	}
	// What the hub had for the client, and more of the same.
	for i := 0; i < 5; i++ {
		send(t, hub, ping(clientAddress, hubAddress))
		time.Sleep(20 * time.Millisecond)
	}
	// The system says "port unreachable" once for each.
	time.Sleep(300 * time.Millisecond)

	back := newNodeWithKey(t, client.private, 0)
	mustSet(t, back.tr, aPeerFor(hub.publicKey(), hubAddress, hub.endpoint(),
		25*time.Second, netip.MustParsePrefix(hubNetwork)))
	hello := ping(hubAddress, clientAddress)
	send(t, back, hello)
	if got := receive(t, hub); !bytes.Equal(got, hello) {
		t.Fatalf("the hub got another packet than the client that came back sent:\n%x\n%x", got, hello)
	}
	answer := ping(clientAddress, hubAddress)
	send(t, hub, answer)
	if got := receive(t, back); !bytes.Equal(got, answer) {
		t.Fatalf("the client that came back got another packet than the hub sent:\n%x\n%x", got, answer)
	}
}

func TestTwoTransportsPassPacketsOverUDP(t *testing.T) {
	hub, client := connected(t)

	// From the client to the hub.
	out := ping(hubAddress, clientAddress)
	send(t, client, out)
	if got := receive(t, hub); !bytes.Equal(got, out) {
		t.Fatalf("the hub got another packet than the client sent:\n%x\n%x", got, out)
	}

	// And back. The hub did not know where the client is: it sends to the
	// endpoint it learned.
	back := ping(clientAddress, hubAddress)
	send(t, hub, back)
	if got := receive(t, client); !bytes.Equal(got, back) {
		t.Fatalf("the client got another packet than the hub sent:\n%x\n%x", got, back)
	}

	// What each knows of the other.
	hp := handshakenWith(t, hub, client.publicKey())
	cp := handshakenWith(t, client, hub.publicKey())
	if hp.TxBytes == 0 || hp.RxBytes == 0 || cp.TxBytes == 0 || cp.RxBytes == 0 {
		t.Errorf("nothing was counted: the hub has %+v, the client %+v", hp, cp)
	}
	if hp.Endpoint != client.endpoint() {
		t.Errorf("the hub reaches the client at %q, want %q", hp.Endpoint,
			client.endpoint())
	}
	if cp.Endpoint != hub.endpoint() {
		t.Errorf("the client reaches the hub at %q, want %q", cp.Endpoint,
			hub.endpoint())
	}
}

// TestAWrongKeyGetsNoHandshake: a machine with another key than the hub has
// for it is nobody to the hub. Nothing comes back, and the status says so:
// no handshake, and nothing received.
func TestAWrongKeyGetsNoHandshake(t *testing.T) {
	hub := newNode(t, 0)
	// The key the hub has for its client, and another one.
	right, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	mustSet(t, hub.tr, aPeerFor(right.Public(), clientAddress, "", 0))

	// A client with a wrong key for the hub. The hub has another key for
	// it, so the two never agree.
	wrong := newNode(t, 0)
	mustSet(t, wrong.tr, aPeerFor(hub.publicKey(), hubAddress, hub.endpoint(),
		0, netip.MustParsePrefix(hubNetwork)))

	send(t, wrong, ping(hubAddress, clientAddress))
	time.Sleep(1500 * time.Millisecond) // a handshake takes far less
	p := wrong.peerStatus(hub.publicKey())
	if !p.LastHandshake.IsZero() || p.RxBytes != 0 {
		t.Errorf("the client with the wrong key shook hands with the hub: %+v", p)
	}
	select {
	case packet := <-hub.adapter.Inbound:
		t.Fatalf("the hub got a packet from a peer with a wrong key:\n%x", packet)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestAChangedListKeepsTheSessionOfThePeersThatStayed: a hub that gets one
// more peer does not make its other clients shake hands again.
func TestAChangedListKeepsTheSessionOfThePeersThatStayed(t *testing.T) {
	hub, client := connected(t)
	before := handshakenWith(t, hub, client.publicKey())
	another, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}

	// One more peer.
	mustSet(t, hub.tr, aPeerFor(client.publicKey(), clientAddress, "", 0),
		aPeerFor(another.Public(), "10.9.0.3", "", 0))
	out := ping(hubAddress, clientAddress)
	send(t, client, out)
	if got := receive(t, hub); !bytes.Equal(got, out) {
		t.Fatalf("the hub got another packet than the client sent:\n%x", got)
	}
	after := hub.peerStatus(client.publicKey())
	if !after.LastHandshake.Equal(before.LastHandshake) {
		t.Errorf("the client shook hands again at %v, although it did not "+
			"change (before: %v)", after.LastHandshake, before.LastHandshake)
	}

	// A peer that goes and comes back has no session and no endpoint: the
	// hub cannot reach the client until the client shakes hands again. The
	// client still has its session, and sends with it. WireGuard has the
	// client shake hands again when it hears nothing back for 15 seconds.
	// So the tunnel comes back by itself, but not at once.
	mustSet(t, hub.tr, aPeerFor(another.Public(), "10.9.0.3", "", 0))
	mustSet(t, hub.tr, aPeerFor(client.publicKey(), clientAddress, "", 0))
	for i := 0; ; i++ {
		send(t, client, out)
		select {
		case got := <-hub.adapter.Inbound:
			if !bytes.Equal(got, out) {
				t.Fatalf("after the peer came back the hub got:\n%x", got)
			}
			if i < 2 {
				t.Errorf("the packet came through at the %dth try: the peer kept "+
					"its session although it went and came back", i+1)
			}
			return
		case <-time.After(2 * time.Second):
		}
		if i == 15 {
			t.Fatal("the client did not shake hands again in 30 seconds")
		}
	}
}

// TestANameInTheEndpointIsResolved: WireGuard takes an address and a port.
// The transport looks a name up.
func TestANameInTheEndpointIsResolved(t *testing.T) {
	hub, client := newNode(t, 0), newNode(t, 0)
	oldLookup := lookupHost
	lookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "hub.test" {
			return nil, fmt.Errorf("no such host %s", host)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	t.Cleanup(func() { lookupHost = oldLookup })

	mustSet(t, hub.tr, aPeerFor(client.publicKey(), clientAddress, "", 0))
	mustSet(t, client.tr, aPeerFor(hub.publicKey(), hubAddress, hub.endpoint(),
		0, netip.MustParsePrefix(hubNetwork)))
	// The client reaches the hub by name, not by address.
	p := aPeerFor(hub.publicKey(), hubAddress,
		fmt.Sprintf("hub.test:%d", hub.tr.Status().Port), 0,
		netip.MustParsePrefix(hubNetwork))
	mustSet(t, client.tr, p)

	out := ping(hubAddress, clientAddress)
	send(t, client, out)
	if got := receive(t, hub); !bytes.Equal(got, out) {
		t.Fatalf("the hub got another packet than the client sent:\n%x", got)
	}
	if p := handshakenWith(t, client, hub.publicKey()); p.Endpoint != hub.endpoint() {
		t.Errorf("the client reaches the hub at %q, want the address of hub.test: %q",
			p.Endpoint, hub.endpoint())
	}
}

// TestNoPrivateKeyIsInALog: neither WireGuard nor the transport writes a
// private key into the log, through a whole handshake.
func TestNoPrivateKeyIsInALog(t *testing.T) {
	hub, client := connected(t)
	out := ping(hubAddress, clientAddress)
	send(t, client, out)
	receive(t, hub)
	for _, n := range []*node{hub, client} {
		k := n.private.Bytes()
		said := n.log.String()
		for _, form := range []string{k.String(), strings.ToUpper(k.String()),
			k.Base64()} {
			if strings.Contains(said, form) {
				t.Errorf("the log of a node has the private key:\n%s", said)
			}
		}
	}
}

// TestStartFailsWhenThePortIsTaken: the error names the port. Another
// program holds the port with a plain UDP socket here, as most do. On
// Windows that is not enough to make a bind fail (see netcfg.UDPPortFree),
// so the transport asks for the port there before WireGuard binds it.
func TestStartFailsWhenThePortIsTaken(t *testing.T) {
	taken, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Skipf("this system gives no UDP socket to test with: %v", err)
	}
	defer taken.Close()
	port := taken.LocalAddr().(*net.UDPAddr).Port
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := New(Options{PrivateKey: private, Port: uint16(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close() // whatever Start ends with: no goroutine may stay
	err = tr.Start(tuntest.NewChannelTUN().TUN())
	if err == nil || !strings.Contains(err.Error(),
		fmt.Sprintf("UDP port %d", port)) {
		t.Fatalf("Start gave %v; it must say that the UDP port %d is taken",
			err, port)
	}
}

// wireguardKinds is, for each kind of stack, how many goroutines run code
// of wireguard-go with it. A stack is given by its functions, from the one
// that waits up to the one that runs last, and by no address. So one
// goroutine that stays can be told from another.
//
// The profile of the goroutines (runtime/pprof, debug=1) has one block for
// each kind of stack: how many goroutines have it, and then a line for each
// function, with its address, its offset and its file.
func wireguardKinds() map[string]int {
	kinds := map[string]int{}
	var all bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&all, 1); err != nil {
		return kinds
	}
	for _, block := range strings.Split(all.String(), "\n\n") {
		lines := strings.Split(block, "\n")
		count, _, _ := strings.Cut(strings.TrimSpace(lines[0]), " @")
		n, err := strconv.Atoi(count)
		if err != nil {
			continue // the first line of the profile says its total
		}
		var frames []string
		for _, line := range lines[1:] {
			// "#", the address, the function with its offset, the file.
			fields := strings.Split(strings.TrimSpace(line), "\t")
			if len(fields) < 3 {
				continue
			}
			name, _, _ := strings.Cut(fields[2], "+")
			frames = append(frames, name)
		}
		if slices.ContainsFunc(frames, isWireGuard) {
			kinds[strings.Join(frames, "\n    ")] += n
		}
	}
	return kinds
}

// isWireGuard says whether a function is of wireguard-go.
func isWireGuard(name string) bool {
	return strings.Contains(name, "golang.zx2c4.com/wireguard")
}

// said is what the goroutines of WireGuard do, as a text.
func said(kinds map[string]int) string {
	var lines []string
	for kind, n := range kinds {
		lines = append(lines, fmt.Sprintf("%d goroutines:\n    %s", n, kind))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// TestCloseLeavesNoGoroutineOfWireGuard (rule C3): when Close returns, no
// goroutine of WireGuard may be left. WireGuard lets the workers of a device
// and the closers of its queues end by themselves after Device.Close, so the
// test gives them a moment.
//
// This is the last test of the real device in the package. So it says too
// when an earlier test left a goroutine behind: there may be none before it
// makes its own.
func TestCloseLeavesNoGoroutineOfWireGuard(t *testing.T) {
	if left := wireguardGone(5 * time.Second); len(left) > 0 {
		t.Fatalf("goroutines of WireGuard run before this test made a device, "+
			"so an earlier test left them behind. What they do:\n%s", said(left))
	}
	hub, client := connected(t)
	if len(wireguardKinds()) == 0 {
		t.Fatal("no goroutine of WireGuard was counted; the test proves nothing")
	}
	for _, n := range []*node{hub, client} {
		if err := n.tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if left := wireguardGone(5 * time.Second); len(left) > 0 {
		t.Fatalf("goroutines of WireGuard run after Close. What they do:\n%s",
			said(left))
	}
}

// wireguardGone waits, for at most as long as wait says, until no goroutine
// of WireGuard runs. It gives what still runs then.
func wireguardGone(wait time.Duration) map[string]int {
	deadline := time.Now().Add(wait)
	for {
		left := wireguardKinds()
		if len(left) == 0 || time.Now().After(deadline) {
			return left
		}
		time.Sleep(5 * time.Millisecond)
	}
}
