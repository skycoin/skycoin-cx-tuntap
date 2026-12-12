package ssh

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// The tests that the security review of 2026-12-12 names for its findings
// of the transport (docs/reviews/S-SSH.md), next to the one of SSH-01.

// impostor is a machine at the endpoint of a hub that has the keys of a
// pair (keys), and takes one connection of the client of that pair. host
// makes the host key that it shows for the fresh key of the connection.
// It returns the first packet that the client sent it, or why the client
// did not come that far.
func impostor(ln net.Listener, keys pairKeys, host func(fresh key.Key) (gossh.Signer, error)) ([]byte, error) {
	c, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := readLine(c)
	if err != nil {
		return nil, err
	}
	fresh, tag, ok := readHint(line)
	if !ok || !hintIsOf(keys.hint, fresh, tag) {
		return nil, errors.New("the client sent no hint of the pair")
	}
	shown, err := host(fresh)
	if err != nil {
		return nil, err
	}
	conf := &gossh.ServerConfig{Config: algorithms(), ServerVersion: version,
		PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) {
			return nil, nil // whatever the client shows is taken
		}}
	conf.AddHostKey(shown)
	conn, chans, reqs, err := gossh.NewServerConn(newGate(c, line), conf)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	go gossh.DiscardRequests(reqs)
	open, ok := <-chans
	if !ok {
		return nil, errors.New("the client opened no channel")
	}
	ch, more, err := open.Accept()
	if err != nil {
		return nil, err
	}
	go gossh.DiscardRequests(more)
	var head [2]byte
	if _, err := io.ReadFull(ch, head[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, binary.BigEndian.Uint16(head[:]))
	_, err = io.ReadFull(ch, packet)
	return packet, err
}

// TestAStolenClientKeyIsNotTheHub (SSH-02): who has the private key of a
// client, and gets its connection, is not taken for the hub of that
// client. With the host key of before, which was made of the secret of the
// pair alone, he was: "the client took the thief for its hub, and a packet
// of the client came to the thief". The same machine with the private key
// of the hub is the hub: that is the one thing the thief does not have.
func TestAStolenClientKeyIsNotTheHub(t *testing.T) {
	hub := newKey(t)
	for _, c := range []struct {
		who   string
		isHub bool
	}{{"the thief, with the private key of the client", false},
		{"the hub, with its own private key", true}} {
		client := newNode(t, 0)
		// Every key of the pair, as the private key of the client makes
		// them: the thief has them all.
		keys, err := derive(client.private.Bytes(), hub.Public(), hub.Public(), client.public())
		if err != nil {
			t.Fatal(err)
		}
		with := client.private.Bytes()
		if c.isHub {
			with = hub.Bytes()
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		type came struct {
			packet []byte
			err    error
		}
		took := make(chan came, 1)
		go func() {
			packet, err := impostor(ln, keys, func(fresh key.Key) (gossh.Signer, error) {
				return keys.hostFor(with, fresh)
			})
			took <- came{packet, err}
		}()
		client.set(t, transport.Peer{PublicKey: hub.Public().String(), Address: netip.MustParseAddr(hubAddress),
			Endpoint: ln.Addr().String(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix(network)}})
		sent := ping(hubAddress, firstClient)
		if c.isHub {
			eventually(t, "the client is not connected to its hub", func() bool {
				return client.link(hub.Public()) != nil
			})
			client.sends(t, sent)
		}
		var got came
		select {
		case got = <-took:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the connection of the client came to no end", c.who)
		}
		if c.isHub {
			if got.err != nil || string(got.packet) != string(sent) {
				t.Errorf("%s: the packet of the client did not come (%v)", c.who, got.err)
			}
			continue
		}
		if got.err == nil {
			t.Fatalf("%s: the client took him for its hub, and a packet of %d bytes of the client came to him",
				c.who, len(got.packet))
		}
		eventually(t, "the log of the client does not say that the host key is not the hub's", func() bool {
			return strings.Contains(client.log.String(), "showed a host key that is not the peer's")
		})
		if client.link(hub.Public()) != nil {
			t.Errorf("%s: the client has a connection to him", c.who)
		}
	}
}

// TestAHintThatIsSentAgainGetsFewKeyExchangesAndOneLine (SSH-03): a hint
// that a machine on the way recorded is sent again, 100 times. It gets a
// key exchange at most failedMost times in a minute, and is closed after
// its line then. The log of the hub has one line of it, and not 100. The
// peer itself still connects from another network.
func TestAHintThatIsSentAgainGetsFewKeyExchangesAndOneLine(t *testing.T) {
	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))
	recorded := sshConfig(t, hub, client)
	recorded.Auth = []gossh.AuthMethod{gossh.PublicKeys(nobody(t))}
	exchanges := 0
	for range 100 {
		c, err := gossh.Dial("tcp", hub.endpoint(), recorded)
		if err == nil {
			c.Close()
			t.Fatal("a recorded hint and a key of nobody were let in")
		}
		// With a key exchange the client comes to the keys, and is
		// refused there. Without one the connection just ends.
		if strings.Contains(err.Error(), "unable to authenticate") {
			exchanges++
		}
	}
	if exchanges != failedMost {
		t.Errorf("a recorded hint got %d key exchanges in 100 tries, want %d", exchanges, failedMost)
	}
	eventually(t, "the hub does not say that a handshake failed", func() bool {
		return strings.Contains(hub.log.String(), "failed")
	})
	time.Sleep(100 * time.Millisecond)
	if lines := strings.Count(hub.log.String(), "failed"); lines != 1 {
		t.Errorf("the log of the hub has %d lines of the 100 tries, want one:\n%s", lines, hub.log)
	}
	if got := hub.log.String(); !strings.Contains(got, "it showed no key of the pair") {
		t.Errorf("the line does not say why:\n%s", got)
	}
	// The count is of one peer from one network: the same peer from
	// another network is not held by it, and nor is another peer.
	from := netip.MustParsePrefix("203.0.113.7/32")
	p := hub.tr.peers[client.public()]
	// mayTry says whether one more connection gets a key exchange, and
	// leaves the count as it was.
	mayTry := func(from netip.Prefix) bool {
		rec := hub.tr.tryOne(p, from)
		if rec != nil {
			hub.tr.triedOne(rec, true)
		}
		return rec != nil
	}
	if mayTry(netip.MustParsePrefix("127.0.0.1/32")) {
		t.Error("after the tries, one more from the same network gets a key exchange")
	}
	if !mayTry(from) {
		t.Error("the peer is held from a network that nothing failed from")
	}
	// A minute later the count begins anew.
	hub.tr.mu.Lock()
	for _, rec := range hub.tr.tries {
		rec.since = rec.since.Add(-time.Minute)
	}
	hub.tr.mu.Unlock()
	if !mayTry(netip.MustParsePrefix("127.0.0.1/32")) {
		t.Error("a minute later the peer is still held")
	}
	client.set(t, hub.asHub())
	connect(t, hub, client)
}

// kexInit is an offer of algorithms whose names are long: size bytes of
// them.
func kexInit(size int) []byte {
	str := func(s string) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...)
	}
	offer := append([]byte{20}, make([]byte, 16)...)
	offer = append(offer, str(strings.Repeat("no-such-algorithm,", size/18)+"x")...)
	for _, list := range []string{"ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		offer = append(offer, str(list)...)
	}
	return binary.BigEndian.AppendUint32(append(offer, 0), 0)
}

// disconnect is a message of disconnect with a text of size bytes.
func disconnect(size int) []byte {
	msg := binary.BigEndian.AppendUint32([]byte{1}, 11)
	msg = binary.BigEndian.AppendUint32(msg, uint32(size))
	msg = append(msg, strings.Repeat("A", size)...)
	return binary.BigEndian.AppendUint32(msg, 0)
}

// unsealed is a message as a packet that is not encrypted.
func unsealed(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	p := make([]byte, 5+len(payload)+padding)
	binary.BigEndian.PutUint32(p, uint32(1+len(payload)+padding))
	p[4] = byte(padding)
	copy(p[5:], payload)
	return p
}

// TestAStrangerMakesTheLogSayOneShortLine (SSH-05): a machine with the
// hint of a peer sends an offer of algorithms with 242,000 bytes of
// names, or a message of disconnect with a text of 240,000 bytes. They
// came into the log of a hub as lines of 286,313 and 240,235 bytes. Now
// each is one line of at most 300 bytes: the gate ends a packet that is
// longer than any of a handshake, and of a packet that it lets pass the
// log has a text of this program, and nothing of what was sent.
func TestAStrangerMakesTheLogSayOneShortLine(t *testing.T) {
	for _, c := range []struct {
		what   string
		packet []byte
		says   string
	}{
		{"an offer of 242,000 bytes", unsealed(kexInit(242000)), errTooLong.Error()},
		{"a disconnect of 240,000 bytes", unsealed(disconnect(240000)), errTooLong.Error()},
		{"an offer of 12,000 bytes", unsealed(kexInit(12000)), "it offered no algorithm that this machine takes"},
		{"a disconnect of 12,000 bytes", unsealed(disconnect(12000)), "with the reason 11 of SSH"},
	} {
		hub, client := newNode(t, anyPort), newKey(t)
		addr := netip.MustParseAddr(firstClient)
		hub.set(t, transport.Peer{PublicKey: client.Public().String(), Address: addr,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, 32)}})
		keys, err := derive(client.Bytes(), hub.public(), hub.public(), client.Public())
		if err != nil {
			t.Fatal(err)
		}
		made, err := keys.newOffer()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := net.DialTimeout("tcp", hub.endpoint(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		go io.Copy(io.Discard, raw)
		if _, err := io.WriteString(raw, version+" "+made.hint+"\r\n"); err != nil {
			t.Fatal(err)
		}
		raw.Write(c.packet) // the hub may end the connection before all of it is written
		eventually(t, c.what+": the hub does not say that the handshake failed", func() bool {
			return strings.Contains(hub.log.String(), "failed")
		})
		raw.Close()
		time.Sleep(50 * time.Millisecond)
		for _, line := range strings.Split(strings.TrimSpace(hub.log.String()), "\n") {
			if len(line) > 300 {
				t.Errorf("%s: a line of the log is %d bytes long: %.120s...", c.what, len(line), line)
			}
		}
		if got := hub.log.String(); !strings.Contains(got, c.says) || strings.Count(got, "failed") != 1 {
			t.Errorf("%s: the log says\n%s\nwant one line of the failure, with %q", c.what, got, c.says)
		}
		if got := hub.log.String(); strings.Contains(got, "no-such-algorithm") || strings.Contains(got, "AAAA") {
			t.Errorf("%s: the log has what the machine sent:\n%.300s", c.what, got)
		}
	}
}

// TestTheLogSaysAShortTextOfThisProgram: what the log says of an error of
// a handshake is of this program, for each kind, and never longer than a
// short line, whatever the other machine put into the error.
func TestTheLogSaysAShortTextOfThisProgram(t *testing.T) {
	long := strings.Repeat("no-such-algorithm,", 14000)
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "it was closed"},
		{io.EOF, "the connection ended"},
		{fmt.Errorf("ssh: handshake failed: %w", io.ErrUnexpectedEOF), "the connection ended"},
		{fmt.Errorf("reading its version line: %w", os.ErrDeadlineExceeded),
			"it did not come to the end of the handshake in time"},
		{&gossh.ServerAuthError{Errors: []error{errNoPeer}}, "it showed no key of the pair"},
		{fmt.Errorf("ssh: handshake failed: %w",
			&gossh.AlgorithmNegotiationError{What: "key exchange", RequestedAlgorithms: strings.Split(long, ",")}),
			"it offered no algorithm that this machine takes"},
		{fmt.Errorf("ssh: handshake failed: %w", errors.New("ssh: disconnect, reason 11: \""+long+"\"")),
			"it ended the connection, with the reason 11 of SSH"},
		{errStranger, errStranger.Error()}, {errOften, errOften.Error()}, {errTooMany, errTooMany.Error()},
		{errWrongHost, errWrongHost.Error()},
	} {
		if got := why(c.err); got != c.want {
			t.Errorf("of %.60v the log says %q, want %q", c.err, got, c.want)
		}
	}
	// An error of no kind: its beginning, with nothing in it that is not
	// plain to read.
	for _, text := range []string{long, "a line\nssh: the peer 00000000 is connected, from 203.0.113.7:1",
		"\x1b[2J\x00\u202e" + long, strings.Repeat("\x00", 5000), strings.Repeat("\u202e", 5000)} {
		got := why(errors.New(text))
		if len(got) > whyMost+len(" (and more)") {
			t.Errorf("of an error of %d bytes the log says %d bytes", len(text), len(got))
		}
		for _, r := range got {
			if r < 0x20 || r == 0x7f || r == '\u202e' {
				t.Errorf("the log gets the character %U as it came: %q", r, got)
				break
			}
		}
	}
}

// fromAddr is a connection that comes from an address, and is nothing
// else.
type fromAddr struct {
	net.Conn
	addr string
}

func (c *fromAddr) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.addr))
}
func (c *fromAddr) Close() error { return nil }

// TestThePlacesAreCountedByNetwork (SSH-06): the places of the handshakes
// are counted by network: an address of IPv4, and a /64 of IPv6. Eight
// addresses of one /64 held all 32 places before, four each; now they hold
// the four of their network.
func TestThePlacesAreCountedByNetwork(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7:50000":                  "203.0.113.7/32",
		"[::ffff:203.0.113.7]:50000":         "203.0.113.7/32",
		"[2001:db8:1:2:3:4:5:6]:50000":       "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::1]:1":           "2001:db8:1:2::/64",
		"[fe80::1%25eth0]:50000":             "fe80::/64",
		"[2001:db8:1:3::1]:50000":            "2001:db8:1:3::/64",
		"not an address":                     "invalid Prefix",
		"[2001:db8:1:2:3:4:5:6%25en0]:50000": "2001:db8:1:2::/64",
	} {
		var from net.Addr = stringAddr(addr)
		if got := networkOf(from).String(); got != want {
			t.Errorf("the network of %s is %s, want %s", addr, got, want)
		}
	}

	hub := newNode(t, anyPort)
	admitted := func(addr string) bool {
		c := &fromAddr{addr: addr}
		return hub.tr.admit(c, networkOf(c.RemoteAddr()))
	}
	// Eight addresses of one /64, four connections each.
	got := 0
	for host := 1; host <= 8; host++ {
		for port := 1; port <= 4; port++ {
			if admitted(fmt.Sprintf("[2001:db8:1:2::%x]:%d", host, 50000+port)) {
				got++
			}
		}
	}
	if got != pendingOfOne {
		t.Errorf("eight addresses of one /64 hold %d places, want %d", got, pendingOfOne)
	}
	// Another /64, and addresses of IPv4, have places of their own.
	if !admitted("[2001:db8:1:3::1]:50000") {
		t.Error("another /64 has no place while one /64 holds its four")
	}
	for host := 1; host <= 3; host++ {
		if !admitted(fmt.Sprintf("203.0.113.%d:50000", host)) {
			t.Errorf("the address 203.0.113.%d of IPv4 has no place", host)
		}
	}
	// And in all there are pendingMost.
	for n := 0; n < 2*pendingMost; n++ {
		admitted(fmt.Sprintf("198.51.100.%d:50000", n))
	}
	hub.tr.mu.Lock()
	inAll := 0
	for _, n := range hub.tr.waiting {
		inAll += n
	}
	hub.tr.mu.Unlock()
	if inAll != pendingMost {
		t.Errorf("%d connections have a place at once, want %d", inAll, pendingMost)
	}
}

// stringAddr is an address as a connection gives it.
type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return strings.ReplaceAll(string(a), "%25", "%") }

// TestStatusSaysAtOnceThatAConnectionEnded (SSH-10): the transport knows
// at once that the connection of a peer has ended, and says it. Before,
// "status" said for up to three minutes that the peer was online.
func TestStatusSaysAtOnceThatAConnectionEnded(t *testing.T) {
	hub, client := pair(t)
	of := func(n *node) transport.PeerStatus {
		st := n.tr.Status()
		if len(st.Peers) != 1 {
			t.Fatalf("the status has %d peers", len(st.Peers))
		}
		return st.Peers[0]
	}
	if of(hub).Ended || of(client).Ended || of(hub).LastHandshake.IsZero() {
		t.Fatalf("a peer that is connected is said to be gone: %+v", of(hub))
	}
	// The hub ends the connection, as when the line is cut.
	hub.link(client.public()).close()
	eventually(t, "the hub does not say that the connection of its client ended", func() bool {
		return of(hub).Ended
	})
	if of(hub).LastHandshake.IsZero() {
		t.Error("the hub forgot when it last heard its client")
	}
	// The client dials again by itself, and both say that it is there.
	eventually(t, "the two are not connected again", func() bool {
		return !of(hub).Ended && !of(client).Ended
	})
	// A peer that was never connected is not there either.
	waits := newNode(t, anyPort)
	waits.set(t, client.asClient(firstClient))
	if st := of(waits); !st.Ended || !st.LastHandshake.IsZero() {
		t.Errorf("a peer that never connected: %+v", st)
	}
}

// TestTheGateHandsOnFewPacketsAfterTheKeys: the gate of a machine that
// listens hands the library afterKeys packets after the key exchange and
// not one more, until the handshake has ended. Then it counts nothing.
func TestTheGateHandsOnFewPacketsAfterTheKeys(t *testing.T) {
	var stream []byte
	stream = append(stream, clearPacket(20, 300)...)
	stream = append(stream, clearPacket(30, 1216)...)
	stream = append(stream, clearPacket(newKeys, 0)...)
	before := len(stream)
	for range afterKeys + 5 {
		stream = append(stream, sealedPacket(32)...)
	}
	one := len(sealedPacket(32))

	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	go func() { far.Write(stream) }()
	g := newGate(near, []byte(version+" hint\r\n"))
	near.SetDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(g)
	if !errors.Is(err, errTooMany) {
		t.Fatalf("the gate ended with %v, want %v", err, errTooMany)
	}
	want := len(version+" hint\r\n") + before + afterKeys*one
	if len(got) != want {
		t.Errorf("the gate handed on %d bytes, want %d: the line, the key exchange and %d packets",
			len(got), want, afterKeys)
	}
	if afterKeys >= 16 {
		t.Errorf("the gate hands on %d packets: the queue of the library holds 16", afterKeys)
	}

	// After the handshake has ended, everything passes.
	near, far = net.Pipe()
	defer near.Close()
	go func() {
		far.Write(stream)
		far.Close()
	}()
	g = newGate(near, nil)
	head := make([]byte, before+3*one)
	if _, err := io.ReadFull(g, head); err != nil {
		t.Fatal(err)
	}
	g.letThrough()
	rest, err := io.ReadAll(g)
	if err != nil || len(head)+len(rest) != len(stream) {
		t.Errorf("after the handshake the gate handed on %d of %d bytes (%v)", len(head)+len(rest), len(stream), err)
	}

	// A packet that is longer than any of a handshake ends the connection.
	for what, bad := range map[string][]byte{
		"a long packet before the keys": clearPacket(20, clearMost),
		"a long packet after the keys":  append(clearPacket(newKeys, 0), sealedPacket(sealedMost+1)...),
		"a packet of no length":         {0, 0, 0, 0, 0, 0, 0, 0},
	} {
		g := &gate{}
		if _, err := g.pass(bad); err == nil {
			t.Errorf("%s passed the gate", what)
		}
	}
}

// offerOf asks the port of hub with the first line of a client, and gives
// the ten lists of names of the offer that the hub answers with (RFC
// 4253, 7.1), and its own first line.
func offerOf(t *testing.T, hub *node, line string) (lists []string, theirs string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", hub.endpoint(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, line+"\r\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	theirs, err = r.ReadString('\n')
	if err != nil {
		t.Fatalf("the hub answered the line of a peer with %q: %v", theirs, err)
	}
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, binary.BigEndian.Uint32(head[:4])-1)
	if _, err := io.ReadFull(r, packet); err != nil {
		t.Fatal(err)
	}
	payload := packet[:len(packet)-int(head[4])]
	if payload[0] != 20 {
		t.Fatalf("the first packet of the hub has the number %d, want 20, the offer", payload[0])
	}
	rest := payload[17:] // the number, and 16 bytes of chance
	for range 10 {
		n := binary.BigEndian.Uint32(rest)
		lists = append(lists, string(rest[4:4+n]))
		rest = rest[4+n:]
	}
	return lists, strings.TrimRight(theirs, "\r\n")
}

// TestThePortOffersWhatTheDesignNoteSays (SSH-09 of the security review
// of 2026-12-12): what the port of a hub offers to a machine with the
// hint of a peer is the list of the design note, section 12.1, name for
// name. A library that offers one more after an update fails this.
func TestThePortOffersWhatTheDesignNoteSays(t *testing.T) {
	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))
	lists, theirs := offerOf(t, hub, sshConfig(t, hub, client).ClientVersion)
	if theirs != "SSH-2.0-tuntap" {
		t.Errorf("the first line of the hub is %q", theirs)
	}
	// A MAC is sent in the offer, and never used: AES-GCM has its own.
	macs := "hmac-sha2-256-etm@openssh.com"
	want := []struct{ what, names string }{
		// The third is the second under its older name, which the library
		// adds, and the fourth is no exchange: it says that the hub keeps
		// to the strict order of packets in the exchange.
		{"key exchanges", "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com"},
		{"host key algorithms", "ssh-ed25519"},
		{"ciphers, to the hub", "aes256-gcm@openssh.com"},
		{"ciphers, from the hub", "aes256-gcm@openssh.com"},
		{"MACs, to the hub", macs},
		{"MACs, from the hub", macs},
		{"compression, to the hub", "none"},
		{"compression, from the hub", "none"},
		{"languages, to the hub", ""},
		{"languages, from the hub", ""},
	}
	for i, w := range want {
		if lists[i] != w.names {
			t.Errorf("the port offers as %s:\n    %s\nwant:\n    %s", w.what, lists[i], w.names)
		}
	}
}

// TestTheNumberOfFailedHandshakesIsHeldAlsoWhenManyBeginAtOnce (SSH-03):
// a handshake counts from its beginning, so the number holds when the
// eleventh begins before the tenth has failed. Seen on Windows on
// 2026-12-13, where the count was made at the end alone: 11 key exchanges
// for a recorded hint, and 10 are the most.
func TestTheNumberOfFailedHandshakesIsHeldAlsoWhenManyBeginAtOnce(t *testing.T) {
	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))
	p := hub.tr.peers[client.public()]
	from := netip.MustParsePrefix("203.0.113.7/32")

	// Forty begin in the same moment, and none has ended.
	let := make(chan *tried, 40)
	for range 40 {
		go func() { let <- hub.tr.tryOne(p, from) }()
	}
	var open []*tried
	for range 40 {
		if rec := <-let; rec != nil {
			open = append(open, rec)
		}
	}
	if len(open) != failedMost {
		t.Fatalf("of 40 handshakes that began at once, %d got a key exchange, want %d", len(open), failedMost)
	}
	// Four of them end well: four more may begin. The six others fail:
	// their places are not given back in this minute.
	for n, rec := range open {
		hub.tr.triedOne(rec, n < 4)
	}
	more := 0
	for range 40 {
		if hub.tr.tryOne(p, from) != nil {
			more++
		}
	}
	if more != 4 {
		t.Errorf("after 4 handshakes that ended well and 6 that failed, %d more got a key exchange, want 4", more)
	}
}

// TestTheRecordsOfFailedHandshakesAreHeldToANumber (SSH-03): the hub
// keeps what it knows of failed handshakes for triesKept peers and
// networks. A machine that comes from more networks than that gets no
// more of the hub for it: the rest have one record together, with one
// number. And the log has linesMost lines a minute of failed handshakes,
// from however many networks they come.
func TestTheRecordsOfFailedHandshakesAreHeldToANumber(t *testing.T) {
	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))
	p := hub.tr.peers[client.public()]
	network := func(n int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)}), 32)
	}
	failed := errors.New("it showed no key")
	for n := range triesKept + 500 {
		if rec := hub.tr.tryOne(p, network(n)); rec != nil {
			hub.tr.triedOne(rec, false)
			hub.tr.refused(p, network(n), failed)
		} else {
			hub.tr.refused(p, network(n), errOften)
		}
	}
	hub.tr.mu.Lock()
	kept, rest := len(hub.tr.tries), hub.tr.tries[attempt{}]
	hub.tr.mu.Unlock()
	if kept != triesKept+1 || rest == nil {
		t.Fatalf("after failed handshakes from %d networks the hub keeps %d records, want %d and one for the rest",
			triesKept+500, kept, triesKept)
	}
	if rest.failed != failedMost {
		t.Errorf("the networks without a record of their own failed %d times together, want %d", rest.failed, failedMost)
	}
	if hub.tr.tryOne(p, network(triesKept+600)) != nil {
		t.Error("one more network gets a key exchange")
	}
	// And the log has linesMost lines of all of it, the last of which
	// says that no more are said in this minute.
	if lines := strings.Count(hub.log.String(), "ssh: "); lines != linesMost+1 {
		t.Errorf("the log has %d lines of %d failed handshakes, want %d and the one of the start:\n%.2000s",
			lines, triesKept+500, linesMost, hub.log)
	}
	if got := hub.log.String(); strings.Count(got, "The log says no more of failed handshakes in this minute") != 1 {
		t.Errorf("the log does not say once that it says no more:\n%.3000s", got)
	}
	// A minute later the old records make room.
	hub.tr.mu.Lock()
	for _, rec := range hub.tr.tries {
		rec.since, rec.said = rec.since.Add(-time.Minute), rec.said.Add(-time.Minute)
	}
	hub.tr.mu.Unlock()
	rec := hub.tr.tryOne(p, network(triesKept+700))
	if rec == nil || rec.of.from != network(triesKept+700) {
		t.Fatalf("a minute later a new network has no record of its own: %+v", rec)
	}
	hub.tr.triedOne(rec, true)
	hub.tr.mu.Lock()
	kept = len(hub.tr.tries)
	hub.tr.mu.Unlock()
	if kept > 1 {
		t.Errorf("a minute later the hub still keeps %d records", kept)
	}
}

// TestTheTunnelLivesThroughNewKeys: the keys of a connection are made
// new after rekeyAfter bytes each way. The review saw that on the pair
// with the cipher of then (A5-9 of its manual: 3 GB each way, and the
// connection stayed). The cipher is AES-256-GCM since its fixes, so here
// the number is made small, and one connection carries packets both ways
// through many new keys. Each time the client is shown the host key of
// the connection again, and takes no other.
func TestTheTunnelLivesThroughNewKeys(t *testing.T) {
	before := rekeyAfter
	rekeyAfter = 2048
	t.Cleanup(func() { rekeyAfter = before })
	hub, client := newNode(t, anyPort), newNode(t, 0)
	hub.set(t, client.asClient(firstClient))

	conf := sshConfig(t, hub, client)
	var exchanges atomic.Int32
	fixed := conf.HostKeyCallback
	conf.HostKeyCallback = func(host string, remote net.Addr, k gossh.PublicKey) error {
		exchanges.Add(1)
		return fixed(host, remote, k)
	}
	c, err := gossh.Dial("tcp", hub.endpoint(), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ch, reqs, err := c.OpenChannel(packets, nil)
	if err != nil {
		t.Fatal(err)
	}
	go gossh.DiscardRequests(reqs)
	eventually(t, "the hub does not have the connection", func() bool {
		return hub.link(client.public()) != nil
	})

	r := bufio.NewReader(ch)
	const rounds = 400
	sent := 0
	for i := range rounds {
		out := ping(hubAddress, firstClient)
		out[len(out)-1] = byte(i)
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(out)))
		if _, err := ch.Write(append(frame, out...)); err != nil {
			t.Fatalf("packet %d to the hub: %v", i, err)
		}
		if got := hub.gets(t); string(got) != string(out) {
			t.Fatalf("packet %d came to the hub as another", i)
		}
		back := ping(firstClient, hubAddress)
		back[len(back)-1] = byte(i)
		hub.sends(t, back)
		var size [2]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			t.Fatalf("packet %d from the hub: %v", i, err)
		}
		got := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, got); err != nil {
			t.Fatalf("packet %d from the hub: %v", i, err)
		}
		if string(got) != string(back) {
			t.Fatalf("packet %d came from the hub as another", i)
		}
		sent += len(out) + 2
	}
	// The first exchange, and one for every rekeyAfter bytes at least: a
	// packet is longer on the wire than in the channel.
	if got, want := int(exchanges.Load()), 1+sent/int(rekeyAfter); got < want {
		t.Errorf("%d bytes each way made %d key exchanges, want %d at least", sent, got, want)
	} else {
		t.Logf("%d bytes each way, %d key exchanges", sent, got)
	}
	if got := hub.log.String(); strings.Contains(got, "ended") || strings.Contains(got, "failed") {
		t.Errorf("the connection did not live through its new keys:\n%s", got)
	}
}
