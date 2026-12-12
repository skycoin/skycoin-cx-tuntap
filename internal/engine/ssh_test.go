package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
)

// The transport on SSH (docs/design/SSH-transport.md): config.json names
// the transport, and the engine makes that one. What follows from it is
// the port of a hub, which is a TCP port, in the firewall rule, in the
// network lock and in the status.

// overSSH makes the config one with the transport on SSH.
func overSSH(c state.Config) state.Config {
	c.Transport = state.TransportSSH
	return c
}

// makers counts which transport the engine asked for. Both are the fake.
type makers struct{ wireguard, ssh int }

func countMakers(te *testEngine) *makers {
	m := &makers{}
	te.e.opts.Transport = func(private key.Private, port uint16) (transport.Transport, error) {
		m.wireguard++
		return te.transport(private, port)
	}
	te.e.opts.SSH = func(private key.Private, port uint16) (transport.Transport, error) {
		m.ssh++
		return te.transport(private, port)
	}
	return m
}

// TestTheTransportIsTheOneOfTheConfig: "transport": "ssh" makes the
// transport on SSH, and a config that names WireGuard, or none, makes the
// one of WireGuard. The status names it, up or down.
func TestTheTransportIsTheOneOfTheConfig(t *testing.T) {
	none := clientConfig(false)
	none.Transport = ""
	for _, c := range []struct {
		name string
		cfg  state.Config
		want makers
		says string
	}{
		{"wireguard", clientConfig(false), makers{wireguard: 1}, "wireguard"},
		{"none named", none, makers{wireguard: 1}, "wireguard"},
		{"ssh", overSSH(clientConfig(false)), makers{ssh: 1}, "ssh"},
	} {
		te := newTestEngine(t, c.cfg)
		made := countMakers(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if *made != c.want {
			t.Errorf("%s: the engine made %+v; want %+v", c.name, *made, c.want)
		}
		st := te.e.Status()
		if st.Transport != c.says || st.State != api.StateUp {
			t.Errorf("%s: up, the status says the transport %q and %q; want %q, up", c.name, st.Transport, st.State, c.says)
		}
		// A client on SSH listens nowhere: it has no port of either kind.
		if c.says == "ssh" && (st.UDPPort != 0 || st.TCPPort != 0) {
			t.Errorf("%s: a client says the UDP port %d and the TCP port %d; want none", c.name, st.UDPPort, st.TCPPort)
		}
		data, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"transport":"`+c.says+`"`) {
			t.Errorf("%s: the JSON of the status does not name the transport: %s", c.name, data)
		}
		if err := te.e.Down(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if st := te.e.Status(); st.Transport != c.says || st.State != api.StateDown {
			t.Errorf("%s: down, the status says the transport %q and %q; want %q, down", c.name, st.Transport, st.State, c.says)
		}
	}
	// A config that could not be read has no transport, as it has no role.
	if got := transportName(state.Config{}); got != "" {
		t.Errorf("a config that was not read has the transport %q; want none", got)
	}
}

// TestAHubOnSSHListensOnATCPPortAndItsFirewallRuleIsForIt: the port of
// config.json is the TCP port the transport listens on. The rule of the
// hub is made for TCP, and none for UDP: nothing listens there. The
// status says the TCP port, and no UDP port.
func TestAHubOnSSHListensOnATCPPortAndItsFirewallRuleIsForIt(t *testing.T) {
	te := newTestEngine(t, overSSH(hubConfig(true,
		state.Peer{PublicKey: aKey(1), Address: netip.MustParseAddr("10.10.0.2")})))
	made := countMakers(te)
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if *made != (makers{ssh: 1}) {
		t.Fatalf("the engine made %+v; want the transport on SSH, once", *made)
	}
	if tr := te.lastTransport(); tr.port != hubPort {
		t.Errorf("the transport was made with the port %d, want %d", tr.port, hubPort)
	}
	st := te.e.Status()
	if st.Role != "hub" || st.Transport != "ssh" || st.TCPPort != hubPort || st.UDPPort != 0 {
		t.Errorf("the status says role %q, transport %q, TCP port %d, UDP port %d; want hub, ssh, %d, 0",
			st.Role, st.Transport, st.TCPPort, st.UDPPort, hubPort)
	}
	firewall.mu.Lock()
	tcp, udp := slices.Clone(firewall.tcpPorts), slices.Clone(firewall.ports)
	firewall.mu.Unlock()
	if !slices.Equal(tcp, []uint16{hubPort}) || len(udp) != 0 {
		t.Errorf("the firewall was asked for the TCP ports %v and the UDP ports %v; want [%d] and none", tcp, udp, hubPort)
	}

	// A rule that cannot be made is a warning that names the protocol.
	refusing := newTestEngine(t, overSSH(hubConfig(true)))
	countMakers(refusing)
	refusing.e.opts.Firewall = &fakeFirewall{err: fmt.Errorf("access is denied")}
	if err := refusing.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := refusing.e.Status(); st.State != api.StateUp || !strings.Contains(st.Warning, "TCP port 51820") {
		t.Errorf("the status says %q with the warning %q; want up, and that the rule for the TCP port 51820 could not be made",
			st.State, st.Warning)
	}
}

// TestAHubOnWireGuardHasNoTCPPort: what was there before the transport on
// SSH stays as it was. The JSON of the status has no "tcp_port".
func TestAHubOnWireGuardHasNoTCPPort(t *testing.T) {
	te := newTestEngine(t, hubConfig(true))
	made := countMakers(te)
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := te.e.Status()
	if *made != (makers{wireguard: 1}) || st.UDPPort != hubPort || st.TCPPort != 0 || st.Transport != "wireguard" {
		t.Errorf("made %+v, and the status says UDP port %d, TCP port %d, transport %q", *made, st.UDPPort, st.TCPPort, st.Transport)
	}
	firewall.mu.Lock()
	tcp := slices.Clone(firewall.tcpPorts)
	firewall.mu.Unlock()
	if len(tcp) != 0 || !slices.Equal(firewall.asked(), []uint16{hubPort}) {
		t.Errorf("the firewall was asked for the TCP ports %v and the UDP ports %v; want none and [%d]", tcp, firewall.asked(), hubPort)
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tcp_port") {
		t.Errorf("the JSON of the status of a hub on WireGuard has a TCP port: %s", data)
	}
}

// TestTheLockLetsTheProgramToItsHubAsTheTransportGoes: in a full tunnel
// the program itself is let out to the hub, and to nothing else. With the
// transport on SSH that connection is one of TCP, and the lock is told so;
// with WireGuard it is UDP, as before.
func TestTheLockLetsTheProgramToItsHubAsTheTransportGoes(t *testing.T) {
	for _, ssh := range []bool{false, true} {
		cfg := fullTunnel(true)
		if ssh {
			cfg = overSSH(cfg)
		}
		te := newTestEngine(t, cfg)
		countMakers(te)
		l := &fakeLock{}
		wire(te, l, newFinder())
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatalf("SSH %v: %v", ssh, err)
		}
		l.mu.Lock()
		enabled := slices.Clone(l.enabled)
		l.mu.Unlock()
		if len(enabled) == 0 {
			t.Fatalf("SSH %v: the lock was not put on", ssh)
		}
		for _, o := range enabled {
			if o.TCP != ssh || !o.Hub.IsValid() || !o.Stay {
				t.Errorf("SSH %v: the lock was put on with %+v; want TCP %v, the hub, and staying", ssh, o, ssh)
			}
		}
		if st := te.e.Status(); !st.Lock || !st.FullTunnel {
			t.Errorf("SSH %v: the status says lock %v, full tunnel %v", ssh, st.Lock, st.FullTunnel)
		}
	}
}

// freeTCPPort is a port that nothing listens on at this moment.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("this system gives no TCP socket to test with: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

// TestTwoEnginesTalkOverSSH: as TestTwoEnginesTalkOverWireGuard, with the
// real transport on SSH: a hub that listens on a TCP port, and a client
// that dials it there. Each knows the other by its public key and by
// nothing else. A packet that the system of one gives to its tunnel comes
// out of the tunnel of the other, in both directions, and each status says
// that they are connected and counts what went over.
func TestTwoEnginesTalkOverSSH(t *testing.T) {
	port := freeTCPPort(t)
	hubCfg := overSSH(hubConfig(false))
	hubCfg.Port = port
	hubCfg.Filter.Default = state.DefaultAllow
	// newWireEngine gives the channel adapters. The transport is the real
	// one of package ssh: the engine makes it by itself for this config.
	hub := newWireEngine(t, hubCfg)
	ctx := context.Background()
	if err := hub.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	clientCfg := overSSH(clientConfig(false))
	clientCfg.Filter.Default = state.DefaultAllow
	clientCfg.Peers[0].PublicKey = hub.e.Status().PublicKey
	clientCfg.Peers[0].Endpoint = fmt.Sprintf("127.0.0.1:%d", port)
	client := newWireEngine(t, clientCfg)
	// The hub knows the client before it dials: a machine that is no peer
	// is not let in, and dials again only after a while.
	err := hub.e.AddPeer(ctx, api.PeerConfig{
		PublicKey: client.store.publicKey().String(), Address: "10.10.0.2"})
	if err != nil {
		t.Fatalf("adding the client as a peer of the hub: %v", err)
	}
	if err := client.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	connected := func(st api.Status) bool {
		return len(st.Peers) == 1 && st.Peers[0].LastHandshake != "" && st.Peers[0].Online
	}
	waitFor(t, "the connection of the two", func() bool {
		return connected(client.e.Status()) && connected(hub.e.Status())
	})

	out := tuntest.Ping(netip.MustParseAddr(hubAddress), netip.MustParseAddr("10.10.0.2"))
	client.tunnel().Outbound <- out
	select {
	case got := <-hub.tunnel().Inbound:
		if !bytes.Equal(got, out) {
			t.Fatalf("the hub got another packet than the client sent:\n%x\n%x", got, out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no packet came out of the tunnel at the hub")
	}
	back := tuntest.Ping(netip.MustParseAddr("10.10.0.2"), netip.MustParseAddr(hubAddress))
	hub.tunnel().Outbound <- back
	select {
	case got := <-client.tunnel().Inbound:
		if !bytes.Equal(got, back) {
			t.Fatalf("the client got another packet than the hub sent:\n%x\n%x", got, back)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no packet came out of the tunnel at the client")
	}

	counted := func(p api.PeerStatus) bool { return p.TxBytes > 0 && p.RxBytes > 0 }
	waitFor(t, "the counters", func() bool {
		return counted(client.e.Status().Peers[0]) && counted(hub.e.Status().Peers[0])
	})
	cs, hs := client.e.Status(), hub.e.Status()
	if got := cs.Peers[0]; got.PublicKey != hs.PublicKey ||
		got.Address != hubAddress || got.Endpoint != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Errorf("the client says of its hub %+v", got)
	}
	if got := hs.Peers[0]; got.PublicKey != cs.PublicKey ||
		got.Address != "10.10.0.2" || got.Endpoint == "" {
		t.Errorf("the hub says of its client %+v; it must say where the client is", got)
	}
	if hs.TCPPort != port || hs.UDPPort != 0 || hs.Transport != "ssh" {
		t.Errorf("the hub says the TCP port %d, the UDP port %d and the transport %q; want %d, 0, ssh",
			hs.TCPPort, hs.UDPPort, hs.Transport, port)
	}
	if cs.TCPPort != 0 || cs.UDPPort != 0 || cs.Transport != "ssh" {
		t.Errorf("the client says the TCP port %d, the UDP port %d and the transport %q; want none, none, ssh",
			cs.TCPPort, cs.UDPPort, cs.Transport)
	}
	// Nothing listens on the UDP port of that number: the hub on SSH has
	// no WireGuard.
	if c, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Errorf("the UDP port %d is taken while the hub is on SSH: %v", port, err)
	} else {
		c.Close()
	}
	// "down" at the hub: the client says that its hub is gone only after
	// a while, and the TCP port is free at once.
	if err := hub.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Errorf("the TCP port %d is still taken after \"down\": %v", port, err)
	} else {
		l.Close()
	}
	// The private key of either machine is in no status and no log
	// (rule C5), and neither are the keys that are made of the pair.
	for _, te := range []*testEngine{hub, client} {
		data, err := json.Marshal(te.e.Status())
		if err != nil {
			t.Fatal(err)
		}
		assertNoPrivateKey(t, te.store.privateKey(), string(data), te.log.String())
	}
}

// TestAPeerWhoseConnectionEndedIsNotOnline (SSH-10 of the security review
// of 2026-12-12): a transport that knows that the connection of a peer
// has ended says so, and "status" says offline at once, however short ago
// the last handshake was. Before, a peer was online for three minutes
// after its last handshake, whatever the transport knew: the client said
// "Online: yes" while a ping through the tunnel was lost.
func TestAPeerWhoseConnectionEndedIsNotOnline(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	p := state.Peer{PublicKey: hubKey, Address: netip.MustParseAddr("10.10.0.1")}
	heard := transport.PeerStatus{PublicKey: hubKey, LastHandshake: now.Add(-46 * time.Second)}
	if st := peerStatus(p, heard, now); !st.Online || st.LastHandshake == "" {
		t.Fatalf("a peer that was heard 46 s ago: online %v, last handshake %q", st.Online, st.LastHandshake)
	}
	ended := heard
	ended.Ended = true
	st := peerStatus(p, ended, now)
	if st.Online {
		t.Error("a peer whose connection ended is online")
	}
	if st.LastHandshake == "" {
		t.Error("when the peer was last heard is not said any more")
	}

	// And through the engine: the status of a client whose transport says
	// that the connection to its hub ended.
	te := newTestEngine(t, overSSH(clientConfig(false)))
	countMakers(te)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	if tr == nil {
		t.Fatal("the engine made no transport")
	}
	set := func(ended bool) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		if tr.handshake == nil {
			tr.handshake = map[string]transport.PeerStatus{}
		}
		tr.handshake[hubKey] = transport.PeerStatus{LastHandshake: time.Now().Add(-5 * time.Second),
			Ended: ended}
	}
	set(false)
	if peers := te.e.Status().Peers; len(peers) != 1 || !peers[0].Online {
		t.Fatalf("the hub is not online with a connection: %+v", peers)
	}
	set(true)
	if peers := te.e.Status().Peers; len(peers) != 1 || peers[0].Online {
		t.Errorf("the hub is online after its connection ended: %+v", peers)
	}
}
