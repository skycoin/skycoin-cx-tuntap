package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// The tests of this file run the real transport, over real TCP
// connections on this machine: two or three transports in one process
// talk to each other as machines do, with the SSH of the library. The
// adapters are the channel adapters of wireguard-go, so this runs on
// every system.

// The addresses of the machines of the tests.
const (
	hubAddress   = "10.9.0.1"
	firstClient  = "10.9.0.2"
	secondClient = "10.9.0.3"
	network      = "10.9.0.0/24"
)

// anyPort is the port of a node that listens on a free port of the
// machine.
const anyPort = 1

// TestMain makes the transport listen on the loopback address alone, so
// that no test opens a port to the network, and makes the waits short.
func TestMain(m *testing.M) {
	listenTCP = func(port uint16) (net.Listener, error) {
		if port == anyPort {
			port = 0
		}
		config := net.ListenConfig{Control: ownPort} // as the transport listens
		return config.Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	}
	handshakeWithin = 5 * time.Second
	dialFirst, dialMost = 20*time.Millisecond, 200*time.Millisecond
	os.Exit(m.Run())
}

// logBook is the log of a node. Many goroutines write it.
type logBook struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *logBook) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.text, format+"\n", args...)
}

func (l *logBook) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// node is one end of a tunnel: a transport with its key and its adapter.
type node struct {
	private key.Private
	adapter *tuntest.ChannelTUN
	tr      *Transport
	log     *logBook
}

// newNode is a machine with a new key. port is anyPort for one that
// listens, a port for one that listens there, and 0 for one that only
// dials.
func newNode(t *testing.T, port uint16) *node {
	t.Helper()
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return newNodeWithKey(t, private, port)
}

func newNodeWithKey(t *testing.T, private key.Private, port uint16) *node {
	t.Helper()
	n := &node{private: private, adapter: tuntest.NewChannelTUN(), log: &logBook{}}
	var err error
	n.tr, err = New(Options{PrivateKey: private, Port: port, Logf: n.log.printf})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.tr.Start(n.adapter.TUN()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the log of the node %s:\n%s", n.public().String()[:8], n.log)
		}
		if err := n.tr.Close(); err != nil {
			t.Errorf("closing the transport: %v", err)
		}
	})
	return n
}

func (n *node) public() key.Key { return n.private.Public() }

// endpoint is where the node listens.
func (n *node) endpoint() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(n.tr.Status().Port)))
}

// set gives the node its peers.
func (n *node) set(t *testing.T, peers ...transport.Peer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := n.tr.SetPeers(ctx, peers); err != nil {
		t.Fatalf("SetPeers: %v", err)
	}
}

// asHub is the node as its clients have it: reached at its endpoint, for
// the whole network.
func (n *node) asHub() transport.Peer {
	return transport.Peer{PublicKey: n.public().String(), Address: netip.MustParseAddr(hubAddress),
		Endpoint: n.endpoint(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix(network)}}
}

// asClient is the node as its hub has it: with one address, and no
// endpoint.
func (n *node) asClient(address string) transport.Peer {
	addr := netip.MustParseAddr(address)
	return transport.Peer{PublicKey: n.public().String(), Address: addr,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}}
}

// link is the connection that the node has to the machine with this key,
// or nil.
func (n *node) link(of key.Key) *link {
	n.tr.mu.Lock()
	p := n.tr.peers[of]
	n.tr.mu.Unlock()
	if p == nil {
		return nil
	}
	return p.current()
}

// eventually waits until ok says true, and fails the test when it does
// not in ten seconds.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("after 10 s: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// connect waits until the two nodes have a connection to each other.
func connect(t *testing.T, a, b *node) {
	t.Helper()
	eventually(t, "the two machines are not connected", func() bool {
		return a.link(b.public()) != nil && b.link(a.public()) != nil
	})
}

// sends puts a packet into the adapter of the node, as a program of that
// machine would send it.
func (n *node) sends(t *testing.T, packet []byte) {
	t.Helper()
	select {
	case n.adapter.Outbound <- packet:
	case <-time.After(5 * time.Second):
		t.Fatal("the transport did not read the adapter in 5 s")
	}
}

// gets is the next packet that the transport wrote to the adapter of the
// node.
func (n *node) gets(t *testing.T) []byte {
	t.Helper()
	select {
	case packet := <-n.adapter.Inbound:
		return packet
	case <-time.After(5 * time.Second):
		t.Fatal("no packet came to the adapter in 5 s")
		return nil
	}
}

// getsNothing says that no packet comes to the adapter of the node in a
// quarter of a second.
func (n *node) getsNothing(t *testing.T, why string) {
	t.Helper()
	select {
	case packet := <-n.adapter.Inbound:
		t.Fatalf("a packet of %d bytes came to the adapter: %s", len(packet), why)
	case <-time.After(250 * time.Millisecond):
	}
}

func ping(to, from string) []byte {
	return tuntest.Ping(netip.MustParseAddr(to), netip.MustParseAddr(from))
}

// pair is a hub and a client that are connected.
func pair(t *testing.T) (hub, client *node) {
	t.Helper()
	hub, client = newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))
	client.set(t, hub.asHub())
	connect(t, hub, client)
	return hub, client
}

func TestAClientAndAHubCarryPacketsBothWays(t *testing.T) {
	hub, client := pair(t)
	out := ping(hubAddress, firstClient)
	client.sends(t, out)
	if got := hub.gets(t); !bytes.Equal(got, out) {
		t.Errorf("the hub got another packet than the client sent:\n%x\n%x", got, out)
	}
	back := ping(firstClient, hubAddress)
	hub.sends(t, back)
	if got := client.gets(t); !bytes.Equal(got, back) {
		t.Errorf("the client got another packet than the hub sent:\n%x\n%x", got, back)
	}
	// Many, in order: the channel keeps where a packet ends.
	for i := 0; i < 200; i++ {
		packet := ping(hubAddress, firstClient)
		packet[len(packet)-1] = byte(i)
		client.sends(t, packet)
		if got := hub.gets(t); !bytes.Equal(got, packet) {
			t.Fatalf("packet %d came as another:\n%x\n%x", i, got, packet)
		}
	}
}

func TestStatusSaysThePortThePeersAndWhatWent(t *testing.T) {
	hub, client := pair(t)
	client.sends(t, ping(hubAddress, firstClient))
	sent := len(hub.gets(t)) + 2 // with its length before it
	eventually(t, "the status does not count the packet", func() bool {
		return client.tr.Status().Peers[0].TxBytes == uint64(sent) &&
			hub.tr.Status().Peers[0].RxBytes == uint64(sent)
	})
	hs, cs := hub.tr.Status(), client.tr.Status()
	if hs.Port == 0 || cs.Port != 0 {
		t.Errorf("the hub says the port %d and the client %d; want the port of the hub, and none", hs.Port, cs.Port)
	}
	if len(hs.Peers) != 1 || hs.Peers[0].PublicKey != client.public().String() {
		t.Fatalf("the hub says the peers %+v; want the client", hs.Peers)
	}
	if got := cs.Peers[0]; got.PublicKey != hub.public().String() || got.Endpoint != hub.endpoint() {
		t.Errorf("the client says the peer %+v; want the hub at %s", got, hub.endpoint())
	}
	// The hub learned where the client is from its connection.
	if at, err := netip.ParseAddrPort(hs.Peers[0].Endpoint); err != nil || !at.Addr().IsLoopback() {
		t.Errorf("the hub says the client is at %q; want an address of this machine", hs.Peers[0].Endpoint)
	}
	for _, st := range []transport.Status{hs, cs} {
		if since := time.Since(st.Peers[0].LastHandshake); since < 0 || since > time.Minute {
			t.Errorf("the last handshake was %v ago; want a moment", since)
		}
		if st.Err != nil {
			t.Errorf("the status has the error %v", st.Err)
		}
	}
}

// TestAHubGivesEachClientItsOwnPackets: a packet of the hub's adapter
// goes to the client whose address it is for, and a client cannot send
// in the name of another.
func TestAHubGivesEachClientItsOwnPackets(t *testing.T) {
	hub, one, two := newNode(t, anyPort), newNode(t, 0), newNode(t, 0)
	hub.set(t, one.asClient(firstClient), two.asClient(secondClient))
	one.set(t, hub.asHub())
	two.set(t, hub.asHub())
	connect(t, hub, one)
	connect(t, hub, two)

	toTwo := ping(secondClient, hubAddress)
	hub.sends(t, toTwo)
	if got := two.gets(t); !bytes.Equal(got, toTwo) {
		t.Errorf("the second client got another packet than its own")
	}
	one.getsNothing(t, "it was for the second client")

	toOne := ping(firstClient, hubAddress)
	hub.sends(t, toOne)
	if got := one.gets(t); !bytes.Equal(got, toOne) {
		t.Errorf("the first client got another packet than its own")
	}

	// The first client says a packet comes from the second: the hub
	// does not take it. Its own packet, after it, is taken.
	one.sends(t, ping(hubAddress, secondClient))
	own := ping(hubAddress, firstClient)
	one.sends(t, own)
	if got := hub.gets(t); !bytes.Equal(got, own) {
		t.Errorf("the hub took a packet that a client sent in the name of another:\n%x", got)
	}
	hub.getsNothing(t, "only the client's own packet is taken")

	// A packet for an address of no peer goes nowhere.
	hub.sends(t, ping("10.9.0.77", hubAddress))
	one.getsNothing(t, "it is for no peer")
	two.getsNothing(t, "it is for no peer")
}

// TestAMachineThatIsNoPeerIsNotConnected: a machine with a key that the
// hub does not have knows the public key of the hub, and gets nothing.
func TestAMachineThatIsNoPeerIsNotConnected(t *testing.T) {
	hub, client := pair(t)
	stranger := newNode(t, 0)
	stranger.set(t, hub.asHub())
	eventually(t, "the hub does not say that it refused the stranger", func() bool {
		return strings.Contains(hub.log.String(), "no peers of this machine")
	})
	if stranger.link(hub.public()) != nil {
		t.Fatal("a machine that is no peer of the hub has a connection to it")
	}
	// The hub says its line when it closes the connection, and the
	// stranger a moment later, when it has seen that.
	eventually(t, "the stranger does not say that the hub is not reached", func() bool {
		return strings.Contains(stranger.log.String(), "is not reached")
	})
	stranger.sends(t, ping(hubAddress, firstClient))
	hub.getsNothing(t, "the stranger sent it")
	// The client of the hub is not touched by it.
	packet := ping(hubAddress, firstClient)
	client.sends(t, packet)
	if got := hub.gets(t); !bytes.Equal(got, packet) {
		t.Error("the client's packet did not come while a stranger dialed")
	}
}

// TestAClientTakesOnlyTheHostKeyOfItsPair: a client that is given the
// address of a machine with another key than the one it has for its hub
// does not connect to it, also when that machine would take the client.
func TestAClientTakesOnlyTheHostKeyOfItsPair(t *testing.T) {
	other, client := newNode(t, anyPort), newNode(t, 0)
	real, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other.set(t, client.asClient(firstClient))
	hub := other.asHub()
	hub.PublicKey = real.Public().String() // the hub the client has is another machine
	client.set(t, hub)
	eventually(t, "the client does not say that the machine is not its hub", func() bool {
		return strings.Contains(client.log.String(), "is not reached")
	})
	if client.link(real.Public()) != nil || other.link(client.public()) != nil {
		t.Fatal("the client is connected to a machine that does not have the key of its hub")
	}
	client.sends(t, ping(hubAddress, firstClient))
	other.getsNothing(t, "the client must not send to a machine that is not its hub")
}

// nobody is an SSH key of no pair.
func nobody(t *testing.T) gossh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// sshConfig is how a program with the library of SSH dials the hub: with
// a key of nobody and no hint, or, when as is given, with the keys of the
// pair of that node and the hub, and a hint and a host key of a new
// connection.
func sshConfig(t *testing.T, hub *node, as *node) *gossh.ClientConfig {
	t.Helper()
	conf := &gossh.ClientConfig{User: user, HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout: 5 * time.Second}
	if as == nil {
		conf.Auth = []gossh.AuthMethod{gossh.PublicKeys(nobody(t))}
		return conf
	}
	keys, err := derive(as.private.Bytes(), hub.public(), hub.public(), as.public())
	if err != nil {
		t.Fatal(err)
	}
	made, err := keys.newOffer()
	if err != nil {
		t.Fatal(err)
	}
	conf.Config = algorithms()
	conf.Auth = []gossh.AuthMethod{gossh.PublicKeys(keys.user)}
	conf.HostKeyCallback = gossh.FixedHostKey(made.host)
	conf.ClientVersion = version + " " + made.hint
	return conf
}

func sshClient(t *testing.T, hub *node, as *node) (*gossh.Client, error) {
	t.Helper()
	return gossh.Dial("tcp", hub.endpoint(), sshConfig(t, hub, as))
}

// TestAnSSHClientGetsNoShell: the port of a hub is an SSH server, and
// machines of the internet will try it. A client without the hint of a
// peer is closed after its first line: the hub sends it not one byte. A
// client with the hint of a peer and a key of nobody gets a key exchange
// and is refused. And a client that has the keys of a pair gets the
// channel of the packets and nothing else: no session, no command, no
// forwarding.
func TestAnSSHClientGetsNoShell(t *testing.T) {
	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))

	if c, err := sshClient(t, hub, nil); err == nil {
		c.Close()
		t.Fatal("a client with a key of nobody was let in")
	} else if strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("a client without a hint came to the keys: %v", err)
	}
	for _, line := range []string{"SSH-2.0-OpenSSH_10.0\r\n",
		version + " " + strings.Repeat("ab", key.Size+hintTag) + "\r\n"} {
		raw, err := net.DialTimeout("tcp", hub.endpoint(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(raw, line); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(raw); err != nil || len(got) != 0 {
			t.Errorf("after the line %q the hub sent %d bytes (%v); want none, and the end", line, len(got), err)
		}
		raw.Close()
	}

	// The hint of a peer, as a machine on the way saw it, and no key.
	recorded := sshConfig(t, hub, client)
	recorded.Auth = []gossh.AuthMethod{gossh.PublicKeys(nobody(t))}
	if c, err := gossh.Dial("tcp", hub.endpoint(), recorded); err == nil {
		c.Close()
		t.Fatal("a client with the hint of a peer and a key of nobody was let in")
	} else if !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("a client with a key of nobody got %v; want that it cannot authenticate", err)
	}

	c, err := sshClient(t, hub, client)
	if err != nil {
		t.Fatalf("a client with the keys of the pair was not let in: %v", err)
	}
	defer c.Close()
	// The first channel must be the one of the packets: with another, the
	// hub ends the connection.
	if _, err := c.NewSession(); err == nil {
		t.Fatal("the hub gave a session")
	}
	if err := c.Wait(); err == nil {
		t.Error("the connection of a client that asked for a session did not end")
	}

	// With the channel of the packets open, everything else is refused.
	c, err = sshClient(t, hub, client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ch, reqs, err := c.OpenChannel(packets, nil)
	if err != nil {
		t.Fatalf("the channel of the packets was not opened: %v", err)
	}
	go gossh.DiscardRequests(reqs)
	if _, err := c.NewSession(); err == nil {
		t.Error("the hub gave a session next to the channel of the packets")
	}
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("the hub forwarded a connection")
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("the hub listened for a client")
	}
	if ok, err := ch.SendRequest("exec", true, gossh.Marshal(struct{ Command string }{"id"})); err != nil || ok {
		t.Errorf("the hub answered a command with %v, %v; want that it refuses", ok, err)
	}
	if ok, _, err := c.SendRequest(thereAsk, true, nil); err != nil || !ok {
		t.Errorf("the hub answered whether it is there with %v, %v; want yes", ok, err)
	}
}

// TestTheClientDialsAgainAfterTheHubCameBack: the hub goes and comes back
// on its port, with its key. The client connects again by itself.
func TestTheClientDialsAgainAfterTheHubCameBack(t *testing.T) {
	hub, client := pair(t)
	port := hub.tr.Status().Port
	if err := hub.tr.Close(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the client still has the connection to a hub that is gone", func() bool {
		return client.link(hub.public()) == nil
	})
	back := newNodeWithKey(t, hub.private, port)
	back.set(t, client.asClient(firstClient))
	connect(t, back, client)
	packet := ping(hubAddress, firstClient)
	client.sends(t, packet)
	if got := back.gets(t); !bytes.Equal(got, packet) {
		t.Error("the hub that came back got another packet than the client sent")
	}
	if log := client.log.String(); !strings.Contains(log, "It is dialed again") {
		t.Errorf("the client does not say that it dials again:\n%s", log)
	}
}

// TestAPeerThatDidNotChangeKeepsItsConnection: a hub that gets one more
// client does not make the others connect again, and a client that is
// taken away is cut off.
func TestAPeerThatDidNotChangeKeepsItsConnection(t *testing.T) {
	hub, one := pair(t)
	first := hub.link(one.public())
	two := newNode(t, 0)
	hub.set(t, one.asClient(firstClient), two.asClient(secondClient))
	two.set(t, hub.asHub())
	connect(t, hub, two)
	if hub.link(one.public()) != first {
		t.Error("the first client has another connection after a second was added")
	}
	// The first is taken away: its connection ends, and it gets no other.
	hub.set(t, two.asClient(secondClient))
	eventually(t, "the client that was taken away is still connected", func() bool {
		return one.link(hub.public()) == nil
	})
	if got := hub.tr.Status().Peers; len(got) != 1 || got[0].PublicKey != two.public().String() {
		t.Errorf("the hub says the peers %+v; want the second client alone", got)
	}
	one.sends(t, ping(hubAddress, firstClient))
	hub.getsNothing(t, "its sender is no peer any more")
	// And a packet for its address goes to nobody.
	hub.sends(t, ping(firstClient, hubAddress))
	two.getsNothing(t, "it is for the client that was taken away")
}

// TestTheLastHandshakeFollowsThePeer: each machine asks the other whether
// it is there, and the last handshake of the status is the last answer.
// So a peer that is connected stays "online" for the program, which
// counts three minutes from the last handshake.
func TestTheLastHandshakeFollowsThePeer(t *testing.T) {
	old := askEvery
	askEvery = 30 * time.Millisecond
	t.Cleanup(func() { askEvery = old })
	hub, client := pair(t)
	for _, n := range []*node{hub, client} {
		first := n.tr.Status().Peers[0].LastHandshake
		eventually(t, "the last handshake does not move while the peer is there", func() bool {
			return n.tr.Status().Peers[0].LastHandshake.After(first)
		})
	}
}

// TestAPeerThatDoesNotAnswerIsCutOff: a connection whose other end says
// nothing any more is closed, and not kept for as long as TCP keeps it.
func TestAPeerThatDoesNotAnswerIsCutOff(t *testing.T) {
	oldAsk, oldAnswer := askEvery, answerWithin
	askEvery, answerWithin = 30*time.Millisecond, 150*time.Millisecond
	t.Cleanup(func() { askEvery, answerWithin = oldAsk, oldAnswer })

	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))
	// A program with the keys of the client. It opens the channel, and
	// then reads nothing that the hub asks: so it answers nothing.
	c, err := net.Dial("tcp", hub.endpoint())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, _, _, err := gossh.NewClientConn(c, hub.endpoint(), sshConfig(t, hub, client))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, _, err := conn.OpenChannel(packets, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the hub does not say that the peer did not answer", func() bool {
		return strings.Contains(hub.log.String(), "did not answer")
	})
	eventually(t, "the hub keeps a connection that does not answer", func() bool {
		return hub.link(client.public()) == nil
	})
	if err := conn.Wait(); err == nil {
		t.Error("the connection of the silent program did not end")
	}
}

// TestAPeerThatTakesNothingHoldsNobody: packets for a peer whose
// connection does not take them wait in a queue, and one more is dropped.
// The adapter is read on, for the other peers.
func TestAPeerThatTakesNothingHoldsNobody(t *testing.T) {
	hub, one, two := newNode(t, anyPort), newNode(t, 0), newNode(t, 0)
	hub.set(t, one.asClient(firstClient), two.asClient(secondClient))
	two.set(t, hub.asHub())
	connect(t, hub, two)
	// The first client is a connection that nothing reads: a link with a
	// queue that nobody empties.
	stuck := &link{out: make(chan []byte, queue), closed: make(chan struct{})}
	hub.tr.mu.Lock()
	p := hub.tr.peers[one.public()]
	hub.tr.mu.Unlock()
	p.mu.Lock()
	p.link = stuck
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.link = nil
		p.mu.Unlock()
	}()
	for i := 0; i < 3*queue; i++ {
		hub.sends(t, ping(firstClient, hubAddress))
	}
	if len(stuck.out) != queue {
		t.Errorf("%d packets wait for the peer that takes nothing; want %d, and the rest dropped", len(stuck.out), queue)
	}
	packet := ping(secondClient, hubAddress)
	hub.sends(t, packet)
	if got := two.gets(t); !bytes.Equal(got, packet) {
		t.Error("the other client did not get its packet")
	}
}

func TestStartRefusesWhatItCannotUse(t *testing.T) {
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// A port that another program has.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := uint16(taken.Addr().(*net.TCPAddr).Port)
	tr, err := New(Options{PrivateKey: private, Port: port, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	dev := &fakeTun{mtu: 1420}
	err = tr.Start(dev)
	var perr *transport.PortError
	if !errors.As(err, &perr) || perr.Port != port || !perr.TCP {
		t.Fatalf("Start on a port that is taken gave %v; want a PortError of the TCP port %d", err, port)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("the TCP port %d", port)) {
		t.Errorf("the error does not name the TCP port: %v", err)
	}
	if dev.closes() != 1 {
		t.Errorf("the adapter was closed %d times after a Start that failed; want once", dev.closes())
	}
	if err := tr.Close(); err != nil {
		t.Errorf("Close after a Start that failed: %v", err)
	}

	// An adapter whose packets do not fit.
	tr, err = New(Options{PrivateKey: private, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	dev = &fakeTun{mtu: maxPacket + 1}
	if err := tr.Start(dev); err == nil || !strings.Contains(err.Error(), "MTU") {
		t.Errorf("Start with an MTU of %d gave %v; want that it is too large", maxPacket+1, err)
	}
	if dev.closes() != 1 {
		t.Errorf("the adapter was closed %d times; want once", dev.closes())
	}

	// No key, and a transport that is closed.
	if _, err := New(Options{}); err == nil {
		t.Error("New without a private key gave a transport")
	}
	tr, err = New(Options{PrivateKey: private, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	dev = &fakeTun{mtu: 1420}
	if err := tr.Start(dev); err == nil || dev.closes() != 1 {
		t.Errorf("Start of a transport that is closed gave %v, and the adapter was closed %d times", err, dev.closes())
	}
	if err := tr.SetPeers(context.Background(), nil); err == nil {
		t.Error("SetPeers of a transport that is not started gave no error")
	}
}

func TestSetPeersRefusesWhatIsNoPeer(t *testing.T) {
	hub := newNode(t, anyPort)
	other, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	peer := func(change func(*transport.Peer)) []transport.Peer {
		p := transport.Peer{PublicKey: other.Public().String(), Address: netip.MustParseAddr(firstClient),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix(firstClient + "/32")}}
		change(&p)
		return []transport.Peer{p}
	}
	ctx := context.Background()
	for what, peers := range map[string][]transport.Peer{
		"a key that is none":           peer(func(p *transport.Peer) { p.PublicKey = "zz" }),
		"the key of this machine":      peer(func(p *transport.Peer) { p.PublicKey = hub.public().String() }),
		"a key that everybody has":     peer(func(p *transport.Peer) { p.PublicKey = strings.Repeat("00", 32) }),
		"a network that is none":       peer(func(p *transport.Peer) { p.AllowedIPs = []netip.Prefix{{}} }),
		"an endpoint without a port":   peer(func(p *transport.Peer) { p.Endpoint = "127.0.0.1" }),
		"a keepalive below nothing":    peer(func(p *transport.Peer) { p.Keepalive = -time.Second }),
		"the same key twice":           append(peer(func(*transport.Peer) {}), peer(func(*transport.Peer) {})...),
		"an endpoint with the port 0":  peer(func(p *transport.Peer) { p.Endpoint = "127.0.0.1:0" }),
		"an endpoint that is no place": peer(func(p *transport.Peer) { p.Endpoint = ":" }),
	} {
		if err := hub.tr.SetPeers(ctx, peers); err == nil {
			t.Errorf("SetPeers took %s", what)
		}
	}
	if got := hub.tr.Status().Peers; len(got) != 0 {
		t.Errorf("after what was refused the hub has the peers %+v; want none", got)
	}
	// An endpoint that names a host is looked up, and a lookup that
	// fails is said. No test asks a name service: one stands in for it.
	old := findEndpoint
	findEndpoint = func(ctx context.Context, endpoint string) (netip.AddrPort, []netip.Addr, error) {
		return netip.AddrPort{}, nil, fmt.Errorf("looking up %q: no such host", endpoint)
	}
	t.Cleanup(func() { findEndpoint = old })
	err = hub.tr.SetPeers(ctx, peer(func(p *transport.Peer) { p.Endpoint = "hub.example:51820" }))
	if err == nil || !strings.Contains(err.Error(), "no such host") {
		t.Errorf("SetPeers with a name that cannot be looked up gave %v", err)
	}
}

// TestCloseEndsEverything: after Close the channel of Done is closed, the
// adapter is closed once, the port is free, and no goroutine of the
// transport or of its connections is left.
func TestCloseEndsEverything(t *testing.T) {
	hub, client := pair(t)
	port := hub.tr.Status().Port
	client.sends(t, ping(hubAddress, firstClient))
	hub.gets(t)
	for _, n := range []*node{client, hub} {
		select {
		case <-n.tr.Done():
			t.Fatal("Done is closed before Close")
		default:
		}
		if err := n.tr.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		select {
		case <-n.tr.Done():
		default:
			t.Fatal("Done is not closed after Close")
		}
		if err := n.tr.Close(); err != nil {
			t.Errorf("Close a second time: %v", err)
		}
		if st := n.tr.Status(); len(st.Peers) != 0 || st.Port != 0 {
			t.Errorf("a transport that is closed says %+v", st)
		}
		// The adapter is closed: a read of it fails.
		if _, err := n.adapter.TUN().Read([][]byte{make([]byte, 64)}, []int{0}, 0); !errors.Is(err, os.ErrClosed) {
			t.Errorf("a read of the adapter after Close gave %v; want that it is closed", err)
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Errorf("the port of the hub is not free after Close: %v", err)
	} else {
		ln.Close()
	}
	// The goroutines of the library end with their connections, a moment
	// after Close.
	deadline := time.Now().Add(10 * time.Second)
	for left := ours(); left != ""; left = ours() {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines of the transport are left after Close:\n%s", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ours is the stacks of the goroutines that run code of this package or
// of the library of SSH, without the one of the test.
func ours() string {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var left []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "testing.tRunner") || strings.Contains(g, "testing.(*M)") {
			continue
		}
		if strings.Contains(g, "internal/transport/ssh.") || strings.Contains(g, "x/crypto/ssh.") {
			left = append(left, g)
		}
	}
	return strings.Join(left, "\n\n")
}

// TestTheTransportStopsWhenTheAdapterIsGone: an adapter that cannot be
// read any more ends the transport by itself, and Done says so: the owner
// must learn of it.
func TestTheTransportStopsWhenTheAdapterIsGone(t *testing.T) {
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	log := &logBook{}
	tr, err := New(Options{PrivateKey: private, Port: anyPort, Logf: log.printf})
	if err != nil {
		t.Fatal(err)
	}
	dev := &fakeTun{mtu: 1420, fail: make(chan error, 1)}
	if err := tr.Start(dev); err != nil {
		t.Fatal(err)
	}
	dev.fail <- errors.New("the adapter is gone")
	select {
	case <-tr.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the transport did not stop after its adapter was gone")
	}
	if st := tr.Status(); st.Err == nil || !strings.Contains(st.Err.Error(), "the adapter is gone") {
		t.Errorf("the status says the error %v; want why the transport stopped", st.Err)
	}
	if dev.closes() != 1 {
		t.Errorf("the adapter was closed %d times; want once", dev.closes())
	}
	if err := tr.Close(); err != nil {
		t.Errorf("Close after the transport stopped by itself: %v", err)
	}
	if dev.closes() != 1 {
		t.Errorf("Close closed the adapter again: %d times", dev.closes())
	}
}

// fakeTun is an adapter that gives no packet, and fails its read when it
// is told to, or closed.
type fakeTun struct {
	mtu  int
	fail chan error

	mu     sync.Mutex
	closed int
	gone   chan struct{}
}

func (f *fakeTun) ended() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone == nil {
		f.gone = make(chan struct{})
	}
	return f.gone
}

func (f *fakeTun) closes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *fakeTun) File() *os.File { return nil }

func (f *fakeTun) Read([][]byte, []int, int) (int, error) {
	select {
	case err := <-f.fail:
		return 0, err
	case <-f.ended():
		return 0, os.ErrClosed
	}
}

func (f *fakeTun) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (f *fakeTun) MTU() (int, error)                       { return f.mtu, nil }
func (f *fakeTun) Name() (string, error)                   { return "fake", nil }
func (f *fakeTun) Events() <-chan tun.Event                { return nil }
func (f *fakeTun) BatchSize() int                          { return 1 }

func (f *fakeTun) Close() error {
	gone := f.ended()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed++; f.closed == 1 {
		close(gone)
	}
	return nil
}
