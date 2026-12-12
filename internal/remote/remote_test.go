package remote

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/key"
)

// The remote start (docs/design/CX-and-the-tunnel.md, section 6).

// The addresses of the two machines of the tests in the tunnel.
var (
	hubAddr    = netip.MustParseAddr("10.10.0.1")
	clientAddr = netip.MustParseAddr("10.10.0.2")
	otherAddr  = netip.MustParseAddr("10.10.0.3")
)

func newKey(t testing.TB) key.Private {
	t.Helper()
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return private
}

// call is one request that came to the host with a proof that held.
type call struct {
	from netip.Addr
	req  Request
}

// testHost is the machine that is asked: its key, its peers, and what it
// does with a request.
type testHost struct {
	private key.Private

	mu    sync.Mutex
	peers map[netip.Addr]key.Key
	calls []call
	do    func(from netip.Addr, req Request) (Result, error)
}

func (h *testHost) PeerKey(from netip.Addr) (key.Key, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k, ok := h.peers[from]
	return k, ok
}

func (h *testHost) Private() (key.Private, error) { return h.private, nil }

func (h *testHost) Do(from netip.Addr, req Request) (Result, error) {
	h.mu.Lock()
	h.calls = append(h.calls, call{from, req})
	do := h.do
	h.mu.Unlock()
	if do == nil {
		return Result{Instances: []Instance{{Name: req.Name, State: "running"}}}, nil
	}
	return do(from, req)
}

func (h *testHost) did() []call {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.calls)
}

// fakeAddr is the address of a connection of the tests.
type fakeAddr string

func (fakeAddr) Network() string  { return "tcp" }
func (a fakeAddr) String() string { return string(a) }

// fromConn is a connection that comes from an address of the tests.
type fromConn struct {
	net.Conn
	from net.Addr
}

func (c fromConn) RemoteAddr() net.Addr { return c.from }

// pipes is a listener of the tests: its connections are pipes in memory,
// each from the address that the test says.
type pipes struct {
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipes() *pipes {
	return &pipes{accept: make(chan net.Conn), closed: make(chan struct{})}
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case conn := <-p.accept:
		return conn, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipes) Close() error   { p.once.Do(func() { close(p.closed) }); return nil }
func (p *pipes) Addr() net.Addr { return fakeAddr(netip.AddrPortFrom(hubAddr, Port).String()) }

// dial is a connection to the listener from the address.
func (p *pipes) dial(t testing.TB, from netip.Addr) net.Conn {
	t.Helper()
	here, there := net.Pipe()
	select {
	case p.accept <- fromConn{there, fakeAddr(netip.AddrPortFrom(from, 40000).String())}:
	case <-time.After(5 * time.Second):
		t.Fatal("the server takes no connection")
	}
	t.Cleanup(func() { here.Close() })
	return here
}

// logged is the log of a server of the tests.
type logged struct {
	mu    sync.Mutex
	lines []string
}

func (l *logged) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logged) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// machines are the hub of the tests, which is asked, with a client as
// its peer, and the listener that the client reaches it by.
type machines struct {
	hub    *testHost
	client key.Private
	ln     *pipes
	srv    *Server
	log    *logged
}

func newMachines(t testing.TB) *machines {
	t.Helper()
	m := &machines{client: newKey(t), ln: newPipes(), log: &logged{}}
	m.hub = &testHost{private: newKey(t), peers: map[netip.Addr]key.Key{clientAddr: m.client.Public()}}
	m.srv = NewServer(m.hub, m.log.logf)
	served := make(chan error, 1)
	go func() { served <- m.srv.Serve(m.ln) }()
	t.Cleanup(func() {
		m.ln.Close()
		m.srv.Close()
		if err := <-served; err != nil {
			t.Errorf("Serve gave %v", err)
		}
	})
	return m
}

// idle waits until the server serves no connection: it counts one until
// its goroutine ended, which is a moment after the asker has its answer.
func (m *machines) idle(t testing.TB) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		m.srv.mu.Lock()
		left := len(m.srv.conns)
		m.srv.mu.Unlock()
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections are still served", left)
		}
		time.Sleep(time.Millisecond)
	}
}

// ask is what the client asks the hub, as its server does.
func (m *machines) ask(t testing.TB, req Request) (Result, error) {
	t.Helper()
	return Ask(m.ln.dial(t, clientAddr), m.client, m.hub.private.Public(), req)
}

// TestAPeerAsksAndTheMachineDoesIt: each command comes to the host with
// the address it came from, and the answer comes back.
func TestAPeerAsksAndTheMachineDoesIt(t *testing.T) {
	m := newMachines(t)
	m.hub.do = func(from netip.Addr, req Request) (Result, error) {
		switch req.Command {
		case CommandList:
			return Result{Instances: []Instance{
				{Name: "worker", State: "running", StartedAt: "2026-12-12T10:00:00Z"},
				{Name: "job", State: "exited", EndedAt: "2026-12-12T09:00:00Z", Exited: true, Code: 3},
			}}, nil
		case CommandLogs:
			return Result{Lines: []string{"one", "two \x1b[31m<three>"}}, nil
		}
		return Result{Instances: []Instance{{Name: req.Name, State: "running"}}}, nil
	}
	list, err := m.ask(t, Request{Command: CommandList})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Instances) != 2 || list.Instances[0].Name != "worker" || list.Instances[1].Code != 3 ||
		!list.Instances[1].Exited || list.Instances[0].StartedAt != "2026-12-12T10:00:00Z" {
		t.Errorf("the list is %+v", list.Instances)
	}
	for _, command := range []string{CommandStart, CommandStop, CommandRestart} {
		got, err := m.ask(t, Request{Command: command, Name: "worker"})
		if err != nil || len(got.Instances) != 1 || got.Instances[0].Name != "worker" {
			t.Errorf("%s gave %+v, %v", command, got, err)
		}
	}
	log, err := m.ask(t, Request{Command: CommandLogs, Name: "worker", Lines: 7})
	if err != nil || !slices.Equal(log.Lines, []string{"one", "two \x1b[31m<three>"}) {
		t.Errorf("the log is %q, %v", log.Lines, err)
	}
	want := []call{
		{clientAddr, Request{Command: CommandList}},
		{clientAddr, Request{Command: CommandStart, Name: "worker"}},
		{clientAddr, Request{Command: CommandStop, Name: "worker"}},
		{clientAddr, Request{Command: CommandRestart, Name: "worker"}},
		{clientAddr, Request{Command: CommandLogs, Name: "worker", Lines: 7}},
	}
	if got := m.hub.did(); !slices.Equal(got, want) {
		t.Errorf("the host was asked\n %+v\nwant\n %+v", got, want)
	}
	if said := m.log.all(); said != "" {
		t.Errorf("the server logged %q, and nothing was refused", said)
	}
}

// TestTheRemoteStartGoesOverTCP: the same over a connection of the
// system, where the address of the other end is read from the
// connection.
func TestTheRemoteStartGoesOverTCP(t *testing.T) {
	client := newKey(t)
	loopback := netip.MustParseAddr("127.0.0.1")
	hub := &testHost{private: newKey(t), peers: map[netip.Addr]key.Key{loopback: client.Public()}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(hub, t.Logf)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	defer func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
		srv.Close()
		if err := <-served; err != nil {
			t.Errorf("Serve gave %v when its listener was closed", err)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := Ask(conn, client, hub.private.Public(), Request{Command: CommandStart, Name: "worker"})
	if err != nil || len(got.Instances) != 1 {
		t.Fatalf("the answer is %+v, %v", got, err)
	}
	if did := hub.did(); len(did) != 1 || did[0].from != loopback {
		t.Errorf("the host was asked %+v, want once from %s", did, loopback)
	}
}

// exchange is one connection as a test writes it by hand: what the
// asker sends, with what it likes in each place.
type exchange struct {
	from     netip.Addr
	hello    func(h *helloLine)               // changes the first line
	request  func(r *requestLine)             // changes the request after the proof was made
	proveBy  key.Private                      // makes the proof; the client when it is zero
	rawHello string                           // sent in place of the first line
	prove    func(k, a, b []byte, r *Request) // changes what the proof is over
}

// toTheEnd reads what a connection still gives, to its end.
func toTheEnd(conn net.Conn, r *bufio.Reader) string {
	// A pipe whose other end is closed takes no time limit, and needs
	// none.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if r == nil {
		r = bufio.NewReader(conn)
	}
	rest, _ := r.ReadBytes(0)
	return string(rest)
}

// send runs the exchange against the hub, and returns what the hub
// answered in the end: every byte after its number, or every byte when it
// gave none.
func (m *machines) send(t testing.TB, x exchange, req Request) string {
	t.Helper()
	if !x.from.IsValid() {
		x.from = clientAddr
	}
	if x.proveBy.IsZero() {
		x.proveBy = m.client
	}
	conn := m.ln.dial(t, x.from)
	r := bufio.NewReader(conn)
	number := bytes.Repeat([]byte{7}, numberSize)
	hello := helloLine{Protocol: protocol, Key: m.client.Public().String(), Number: hex.EncodeToString(number)}
	if x.hello != nil {
		x.hello(&hello)
	}
	if x.rawHello != "" {
		// The hub may stop reading a line that is too long before all of
		// it is written.
		go conn.Write([]byte(x.rawHello + "\n"))
	} else if err := writeLine(conn, hello); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := r.ReadBytes('\n')
	var first numberLine
	if err != nil || decode(bytes.TrimSpace(line), &first) != nil || first.Number == "" {
		return string(line) + toTheEnd(conn, r)
	}
	asked, err := hex.DecodeString(first.Number)
	if err != nil {
		t.Fatal(err)
	}
	k, err := proofKey(x.proveBy, m.hub.private.Public(), x.proveBy.Public(), m.hub.private.Public())
	if err != nil {
		t.Fatal(err)
	}
	proved := req
	if x.prove != nil {
		x.prove(k, number, asked, &proved)
	}
	line2 := requestLine{Command: req.Command, Name: req.Name, Lines: req.Lines,
		Proof: hex.EncodeToString(proveRequest(k, number, asked, proved))}
	if x.request != nil {
		x.request(&line2)
	}
	if err := writeLine(conn, line2); err != nil {
		t.Fatal(err)
	}
	return toTheEnd(conn, r)
}

// TestWhatIsNotDoneIsRefusedWithOneAnswer: whatever is wrong, the peer
// reads the same line, and the host is not asked. The log of the machine
// says why.
func TestWhatIsNotDoneIsRefusedWithOneAnswer(t *testing.T) {
	stranger := newKey(t)
	start := Request{Command: CommandStart, Name: "worker"}
	for _, tt := range []struct {
		name  string
		x     exchange
		req   Request
		why   string
		asked bool // whether the host is asked
	}{
		{"an address that is no peer's", exchange{from: otherAddr}, start,
			"10.10.0.3 is refused: its address is that of no peer", false},
		{"a key that is not the peer's", exchange{hello: func(h *helloLine) { h.Key = stranger.Public().String() }},
			start, "its public key is not the key of the peer with its address", false},
		{"the key of the peer, and the proof of another", exchange{proveBy: stranger}, start,
			"the proof of its request does not hold", false},
		{"another command than was proved", exchange{request: func(r *requestLine) { r.Command = CommandStop }},
			start, "the proof of its request does not hold", false},
		{"another name than was proved", exchange{request: func(r *requestLine) { r.Name = "other" }},
			start, "the proof of its request does not hold", false},
		{"another count of lines than was proved", exchange{request: func(r *requestLine) { r.Lines = 200 }},
			Request{Command: CommandLogs, Name: "worker", Lines: 10},
			"the proof of its request does not hold", false},
		{"a proof over another number of the asker", exchange{prove: func(_, a, _ []byte, _ *Request) { a[0] ^= 1 }},
			start, "the proof of its request does not hold", false},
		{"no proof", exchange{request: func(r *requestLine) { r.Proof = "" }}, start,
			"its request has no proof", false},
		{"a command that is none", exchange{}, Request{Command: "remove", Name: "worker"},
			`"remove" is no command of the remote start`, false},
		{"a start without a name", exchange{}, Request{Command: CommandStart},
			"start takes the name of an instance", false},
		{"more lines than an answer has", exchange{}, Request{Command: CommandLogs, Name: "worker", Lines: MaxLines + 1},
			"an answer has at most 200 lines", false},
		{"another protocol", exchange{hello: func(h *helloLine) { h.Protocol = "cx-remote/2" }}, start,
			"its first line is not that of the remote start", false},
		{"a first line with a field that is not known", exchange{rawHello: `{"tuntap":"cx-remote/1","key":"` +
			strings.Repeat("ab", 32) + `","number":"` + strings.Repeat("07", 32) + `","file":"x.cx"}`}, start,
			"its first line is not that of the remote start", false},
		{"a first line that is no JSON", exchange{rawHello: "GET / HTTP/1.1"}, start,
			"its first line is not that of the remote start", false},
		{"a first line that is too long", exchange{rawHello: strings.Repeat("x", MaxRequest+100)}, start,
			"its first line could not be read", false},
		{"an instance that is not open to the peer", exchange{}, Request{Command: CommandStart, Name: "closed"},
			"it may not ask this", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachines(t)
			m.hub.do = func(netip.Addr, Request) (Result, error) { return Result{}, ErrRefused }
			if got := m.send(t, tt.x, tt.req); got != `{"refused":true}`+"\n" {
				t.Errorf("the hub sent %q, want the one line of a refusal and nothing else", got)
			}
			if did := m.hub.did(); (len(did) == 1) != tt.asked {
				t.Errorf("the host was asked %d times: %+v", len(did), did)
			}
			if said := m.log.all(); !strings.Contains(said, tt.why) || !strings.Contains(said, "is refused: ") {
				t.Errorf("the log says %q, want why: %q", said, tt.why)
			}
		})
	}
	// And the asker reads all of them as one error.
	m := newMachines(t)
	m.hub.do = func(netip.Addr, Request) (Result, error) { return Result{}, ErrRefused }
	if _, err := m.ask(t, start); !errors.Is(err, ErrRefused) {
		t.Errorf("the asker got %v, want ErrRefused", err)
	}
	if _, err := Ask(m.ln.dial(t, otherAddr), m.client, m.hub.private.Public(), start); !errors.Is(err, ErrRefused) {
		t.Errorf("the asker at another address got %v, want ErrRefused", err)
	}
}

// TestARequestCannotBeSentASecondTime: what one connection sent, byte for
// byte, is refused on the next, because the machine gave another number.
func TestARequestCannotBeSentASecondTime(t *testing.T) {
	m := newMachines(t)
	// A good exchange, of which every line of the asker is kept.
	conn := m.ln.dial(t, clientAddr)
	r := bufio.NewReader(conn)
	number := bytes.Repeat([]byte{9}, numberSize)
	hello := helloLine{Protocol: protocol, Key: m.client.Public().String(), Number: hex.EncodeToString(number)}
	if err := writeLine(conn, hello); err != nil {
		t.Fatal(err)
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var first numberLine
	if err := decode(bytes.TrimSpace(line), &first); err != nil {
		t.Fatal(err)
	}
	asked, _ := hex.DecodeString(first.Number)
	k, err := proofKey(m.client, m.hub.private.Public(), m.client.Public(), m.hub.private.Public())
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Command: CommandStart, Name: "worker"}
	request := requestLine{Command: req.Command, Name: req.Name,
		Proof: hex.EncodeToString(proveRequest(k, number, asked, req))}
	if err := writeLine(conn, request); err != nil {
		t.Fatal(err)
	}
	if answer, err := r.ReadBytes('\n'); err != nil || !strings.Contains(string(answer), `"worker"`) {
		t.Fatalf("the first time the hub answered %q, %v", answer, err)
	}

	// The same lines again.
	again := m.ln.dial(t, clientAddr)
	r = bufio.NewReader(again)
	if err := writeLine(again, hello); err != nil {
		t.Fatal(err)
	}
	line, err = r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var second numberLine
	if err := decode(bytes.TrimSpace(line), &second); err != nil {
		t.Fatal(err)
	}
	if second.Number == first.Number || len(second.Number) != 2*numberSize {
		t.Fatalf("the hub gave the number %q the second time, and %q the first", second.Number, first.Number)
	}
	if err := writeLine(again, request); err != nil {
		t.Fatal(err)
	}
	if answer, _ := r.ReadBytes('\n'); string(answer) != `{"refused":true}`+"\n" {
		t.Errorf("the second time the hub answered %q, want a refusal", answer)
	}
	if did := m.hub.did(); len(did) != 1 {
		t.Errorf("the host was asked %d times, want once", len(did))
	}
}

// TestTheKeyOfTheProofIsOfTwoMachinesAndOneDirection: both machines make
// the same key, a third machine makes another, and the key of "A asks B"
// is not the key of "B asks A".
func TestTheKeyOfTheProofIsOfTwoMachinesAndOneDirection(t *testing.T) {
	a, b, c := newKey(t), newKey(t), newKey(t)
	ab, err := proofKey(a, b.Public(), a.Public(), b.Public())
	if err != nil {
		t.Fatal(err)
	}
	same, err := proofKey(b, a.Public(), a.Public(), b.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, same) || len(ab) != 32 {
		t.Fatalf("the two machines make the keys %x and %x", ab, same)
	}
	ba, _ := proofKey(a, b.Public(), b.Public(), a.Public())
	ac, _ := proofKey(a, c.Public(), a.Public(), c.Public())
	cb, _ := proofKey(c, b.Public(), a.Public(), b.Public())
	for name, other := range map[string][]byte{"the other direction": ba, "another machine asked": ac,
		"a third machine that says it is A": cb} {
		if bytes.Equal(ab, other) || len(other) != 32 {
			t.Errorf("%s makes the same key", name)
		}
	}
	// It is not the secret of the two keys itself, which WireGuard uses.
	if raw := a.Bytes(); bytes.Equal(ab, raw[:]) {
		t.Error("the key of the proof is the private key")
	}
	// A public key that shares the secret zero with everybody is refused.
	if _, err := proofKey(a, key.Key{}, a.Public(), key.Key{}); err == nil {
		t.Error("the zero key is taken as the key of the other machine")
	}
	low := key.Key{1} // a point of low order
	if _, err := proofKey(a, low, a.Public(), low); err == nil {
		t.Error("a key of low order is taken as the key of the other machine")
	}
}

// TestAProofIsOverEveryFieldOfTheRequest: no two requests have the same
// proof, and neither have two exchanges.
func TestAProofIsOverEveryFieldOfTheRequest(t *testing.T) {
	k := bytes.Repeat([]byte{1}, 32)
	a, b := bytes.Repeat([]byte{2}, numberSize), bytes.Repeat([]byte{3}, numberSize)
	base := Request{Command: CommandLogs, Name: "worker", Lines: 10}
	seen := map[string]string{hex.EncodeToString(proveRequest(k, a, b, base)): "the request"}
	for name, proof := range map[string][]byte{
		"another command":             proveRequest(k, a, b, Request{Command: CommandStop, Name: "worker", Lines: 10}),
		"another name":                proveRequest(k, a, b, Request{Command: CommandLogs, Name: "worker2", Lines: 10}),
		"another count":               proveRequest(k, a, b, Request{Command: CommandLogs, Name: "worker", Lines: 11}),
		"a letter moved to the name":  proveRequest(k, a, b, Request{Command: "log", Name: "sworker", Lines: 10}),
		"another number of the asker": proveRequest(k, b, b, base),
		"another number of the asked": proveRequest(k, a, a, base),
		"the numbers changed over":    proveRequest(k, b, a, base),
		"another key":                 proveRequest(bytes.Repeat([]byte{4}, 32), a, b, base),
		"the proof of an answer":      proveAnswer(k, a, b, []byte("logsworker")),
	} {
		text := hex.EncodeToString(proof)
		if other, there := seen[text]; there || len(proof) != proofSize {
			t.Errorf("%s has the proof of %s", name, other)
		}
		seen[text] = name
	}
	if !bytes.Equal(proveRequest(k, a, b, base), proveRequest(k, a, b, base)) {
		t.Error("the same request has two proofs")
	}
}

// answerer is a program that listens where the server of a machine
// should: it answers as it likes, and has no key.
func answerer(t testing.TB, lines func(asker, asked []byte) []string) net.Conn {
	t.Helper()
	here, there := net.Pipe()
	t.Cleanup(func() { here.Close() })
	go func() {
		defer there.Close()
		r := bufio.NewReader(there)
		first, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var hello helloLine
		if decode(bytes.TrimSpace(first), &hello) != nil {
			return
		}
		asker, _ := hex.DecodeString(hello.Number)
		asked := bytes.Repeat([]byte{5}, numberSize)
		if writeLine(there, numberLine{Number: hex.EncodeToString(asked)}) != nil {
			return
		}
		if _, err := r.ReadBytes('\n'); err != nil {
			return
		}
		for _, line := range lines(asker, asked) {
			if writeRaw(there, []byte(line)) != nil {
				return
			}
		}
	}()
	return here
}

// TestAnAnswerIsTakenOnlyWithTheProofOfTheMachine: a program that
// listens at the port of a machine cannot answer for its server. Only a
// refusal needs no proof: it says nothing.
func TestAnAnswerIsTakenOnlyWithTheProofOfTheMachine(t *testing.T) {
	client, hub, stranger := newKey(t), newKey(t), newKey(t)
	req := Request{Command: CommandList}
	answer := `{"instances":[{"name":"worker","state":"running"}]}`
	proofBy := func(by key.Private, line string) func(a, b []byte) string {
		return func(a, b []byte) string {
			k, err := proofKey(by, client.Public(), client.Public(), by.Public())
			if err != nil {
				t.Error(err)
			}
			return `{"proof":"` + hex.EncodeToString(proveAnswer(k, a, b, []byte(line))) + `"}`
		}
	}
	for _, tt := range []struct {
		name  string
		lines func(a, b []byte) []string
		want  error
	}{
		{"an answer and nothing after it", func(a, b []byte) []string { return []string{answer} }, ErrNoProof},
		{"an answer with a proof of zeros", func(a, b []byte) []string {
			return []string{answer, `{"proof":"` + strings.Repeat("00", proofSize) + `"}`}
		}, ErrNoProof},
		{"an answer with the proof of another machine", func(a, b []byte) []string {
			return []string{answer, proofBy(stranger, answer)(a, b)}
		}, ErrNoProof},
		{"an answer with the proof of another answer", func(a, b []byte) []string {
			return []string{answer, proofBy(hub, `{"instances":[]}`)(a, b)}
		}, ErrNoProof},
		{"an error without a proof", func(a, b []byte) []string {
			return []string{`{"error":"type your password"}`}
		}, ErrNoProof},
		{"an answer with the proof of the machine, over other numbers", func(a, b []byte) []string {
			return []string{answer, proofBy(hub, answer)(b, a)}
		}, ErrNoProof},
		{"a refusal", func(a, b []byte) []string { return []string{`{"refused":true}`} }, ErrRefused},
		{"the answer of the machine", func(a, b []byte) []string {
			return []string{answer, proofBy(hub, answer)(a, b)}
		}, nil},
	} {
		got, err := Ask(answerer(t, tt.lines), client, hub.Public(), req)
		if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
			t.Errorf("%s: the asker got %v, want %v", tt.name, err, tt.want)
		}
		if (len(got.Instances) != 0) != (tt.want == nil) {
			t.Errorf("%s: the asker took the instances %+v", tt.name, got.Instances)
		}
	}
}

// TestAnErrorOfACommandIsToldToThePeerThatMayAsk: what went wrong with a
// command that the machine took is said, as one line, with the proof.
func TestAnErrorOfACommandIsToldToThePeerThatMayAsk(t *testing.T) {
	m := newMachines(t)
	m.hub.do = func(netip.Addr, Request) (Result, error) {
		return Result{}, errors.New("the instance \"worker\" runs already\r\n\x1b[31mstop it first " +
			strings.Repeat("x", 2*maxError))
	}
	_, err := m.ask(t, Request{Command: CommandStart, Name: "worker"})
	var said *AnswerError
	if !errors.As(err, &said) || errors.Is(err, ErrRefused) {
		t.Fatalf("the asker got %v, want what the machine said", err)
	}
	if !strings.HasPrefix(said.Said, `the instance "worker" runs already [31mstop it first xxx`) ||
		len(said.Said) > maxError || strings.ContainsAny(said.Said, "\r\n\x1b") {
		t.Errorf("the error is %q", said.Said)
	}
}

// TestALogInAnAnswerHasItsLastLinesAndALimit: 200 lines at most, and
// 256 KiB: the first lines go.
func TestALogInAnAnswerHasItsLastLinesAndALimit(t *testing.T) {
	m := newMachines(t)
	var log []string
	for n := 0; n < 500; n++ {
		log = append(log, "line "+strconv.Itoa(n))
	}
	m.hub.do = func(netip.Addr, Request) (Result, error) { return Result{Lines: log}, nil }
	got, err := m.ask(t, Request{Command: CommandLogs, Name: "worker", Lines: MaxLines})
	if err != nil || len(got.Lines) != MaxLines || got.Lines[0] != "line 300" || got.Lines[MaxLines-1] != "line 499" {
		t.Fatalf("the log has %d lines, %v; want the last %d", len(got.Lines), err, MaxLines)
	}
	// Lines of 4 KiB each: 200 of them are more than an answer holds.
	for n := range log {
		log[n] = strconv.Itoa(n) + " " + strings.Repeat("y", 4096)
	}
	got, err = m.ask(t, Request{Command: CommandLogs, Name: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, line := range got.Lines {
		size += len(line)
	}
	if len(got.Lines) == 0 || len(got.Lines) >= MaxLines || size > MaxAnswer ||
		!strings.HasPrefix(got.Lines[len(got.Lines)-1], "499 ") {
		t.Errorf("the log has %d lines of %d bytes in all; want fewer than %d, at most %d bytes, "+
			"and the last line of the log last", len(got.Lines), size, MaxLines, MaxAnswer)
	}
	if data := marshalAnswer(answerLine{Lines: log}); len(data) > MaxAnswer {
		t.Errorf("an answer has %d bytes", len(data))
	}
}

// TestTheServerHoldsTheConnectionsToTheLimits: 8 at once and 2 of one
// address; one that says nothing is closed after its time, and its place
// is free again.
func TestTheServerHoldsTheConnectionsToTheLimits(t *testing.T) {
	m := newMachines(t)
	m.srv.timeout = 300 * time.Millisecond
	addr := func(n int) netip.Addr { return netip.AddrFrom4([4]byte{10, 10, 0, byte(100 + n)}) }
	waiting := func() int {
		m.srv.mu.Lock()
		defer m.srv.mu.Unlock()
		return len(m.srv.conns)
	}
	// Two of one address say nothing; the third is not taken.
	one, two := m.ln.dial(t, clientAddr), m.ln.dial(t, clientAddr)
	if _, err := m.ask(t, Request{Command: CommandList}); err == nil || errors.Is(err, ErrRefused) ||
		!strings.Contains(err.Error(), "closed the connection before it answered") {
		t.Errorf("the third connection of one address got %v, want that the machine closed it", err)
	}
	// Six of other addresses fill the eight; the ninth is not taken.
	var others []net.Conn
	for n := 0; n < MaxConns-2; n++ {
		others = append(others, m.ln.dial(t, addr(n)))
	}
	// The last of them is counted a moment after it was taken.
	for until := time.Now().Add(5 * time.Second); waiting() != MaxConns; {
		if time.Now().After(until) {
			t.Fatalf("%d connections are served, want %d", waiting(), MaxConns)
		}
		time.Sleep(time.Millisecond)
	}
	if got := toTheEnd(m.ln.dial(t, addr(50)), nil); got != "" {
		t.Errorf("the ninth connection read %q; want that it is closed", got)
	}
	// Each of the eight is refused when its time is over, and closed.
	for _, conn := range append(others, one, two) {
		if got := toTheEnd(conn, nil); got != `{"refused":true}`+"\n" {
			t.Errorf("a connection that said nothing read %q", got)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for waiting() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := waiting(); got != 0 {
		t.Fatalf("%d connections are still served", got)
	}
	// The places are free again.
	if _, err := m.ask(t, Request{Command: CommandList}); err != nil {
		t.Errorf("after that a request gave %v", err)
	}
	if did := m.hub.did(); len(did) != 1 {
		t.Errorf("the host was asked %d times, want once", len(did))
	}
}

// TestRequestsOfOneMachineOneAfterAnotherAreAllTaken: the machine counts
// a connection until its goroutine ended, a moment after the answer was
// sent, and it takes two connections of one address at once. The asker
// waits until the machine closed the connection, so no request of a row
// is closed unanswered for the place of the one before it. The Ubuntu
// check of the CI found this on 2026-12-12: with one or two processors
// the third request of a row was not taken.
func TestRequestsOfOneMachineOneAfterAnotherAreAllTaken(t *testing.T) {
	m := newMachines(t)
	m.hub.do = func(_ netip.Addr, req Request) (Result, error) {
		switch req.Name {
		case "closed":
			return Result{}, Refuse("the instance is open to nobody")
		case "running":
			return Result{}, errors.New("the instance runs already")
		}
		return Result{}, nil
	}
	names := []string{"worker", "closed", "running"}
	for n := 0; n < 90; n++ {
		name := names[n%len(names)]
		_, err := m.ask(t, Request{Command: CommandStart, Name: name})
		var said *AnswerError
		switch {
		case name == "worker" && err != nil,
			name == "closed" && !errors.Is(err, ErrRefused),
			name == "running" && !errors.As(err, &said):
			t.Fatalf("the request %d, for %q, gave %v", n, name, err)
		}
	}
	// A machine that is no peer is refused at its first line, and the
	// same holds for it.
	for n := 0; n < 30; n++ {
		if _, err := Ask(m.ln.dial(t, otherAddr), m.client, m.hub.private.Public(),
			Request{Command: CommandList}); !errors.Is(err, ErrRefused) {
			t.Fatalf("the request %d of a machine that is no peer gave %v", n, err)
		}
	}
	if did := m.hub.did(); len(did) != 90 {
		t.Errorf("the host was asked %d times, want 90", len(did))
	}
}

// TestManyRefusalsAreAFewLinesOfTheLog: a peer cannot fill the log of the
// machine with what it is refused.
func TestManyRefusalsAreAFewLinesOfTheLog(t *testing.T) {
	m := newMachines(t)
	for n := 0; n < 60; n++ {
		if _, err := Ask(m.ln.dial(t, otherAddr), m.client, m.hub.private.Public(),
			Request{Command: CommandList}); !errors.Is(err, ErrRefused) {
			t.Fatalf("the request %d gave %v", n, err)
		}
		m.idle(t)
	}
	m.log.mu.Lock()
	lines := len(m.log.lines)
	m.log.mu.Unlock()
	if lines == 0 || lines > 5 {
		t.Errorf("60 refusals are %d lines of the log, want a few:\n%s", lines, m.log.all())
	}
	// The next line after a second says how many were not said.
	m.srv.mu.Lock()
	m.srv.saidAt = time.Now().Add(-2 * time.Second)
	unsaid := m.srv.unsaid
	m.srv.mu.Unlock()
	if _, err := Ask(m.ln.dial(t, otherAddr), m.client, m.hub.private.Public(),
		Request{Command: CommandList}); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("(%d more were refused before it", unsaid); unsaid == 0 ||
		!strings.Contains(m.log.all(), want) {
		t.Errorf("the log does not say %q:\n%s", want, m.log.all())
	}
}

// TestCloseWaitsForWhatIsBeingDone: no goroutine of the server is left
// when Close returns (rule C3), and nothing is taken after it.
func TestCloseWaitsForWhatIsBeingDone(t *testing.T) {
	m := newMachines(t)
	doing, release := make(chan struct{}), make(chan struct{})
	m.hub.do = func(netip.Addr, Request) (Result, error) {
		close(doing)
		<-release
		return Result{}, nil
	}
	asked := make(chan error, 1)
	go func() {
		_, err := m.ask(t, Request{Command: CommandStop, Name: "worker"})
		asked <- err
	}()
	<-doing
	idle := m.ln.dial(t, otherAddr) // one that waits in its read
	closed := make(chan struct{})
	go func() {
		m.srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a command was being done")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return when the command was done")
	}
	<-asked             // what it got does not matter: the server was closing
	toTheEnd(idle, nil) // it ends: the connection that waited was closed
	m.srv.mu.Lock()
	left := len(m.srv.conns)
	m.srv.mu.Unlock()
	if left != 0 {
		t.Errorf("%d connections are left after Close", left)
	}
	if got := toTheEnd(m.ln.dial(t, clientAddr), nil); got != "" {
		t.Errorf("a connection after Close read %q; want that it is closed", got)
	}
}

// TestARequestIsCheckedBeforeItIsSent: the asker does not send what no
// machine does.
func TestARequestIsCheckedBeforeItIsSent(t *testing.T) {
	for _, req := range []Request{
		{Command: "remove", Name: "worker"},
		{Command: CommandList, Name: "worker"},
		{Command: CommandStart},
		{Command: CommandStart, Name: "worker", Lines: 5},
		{Command: CommandLogs, Name: "worker", Lines: MaxLines + 1},
		{Command: CommandLogs, Name: "worker", Lines: -1},
		{Command: CommandStop, Name: strings.Repeat("n", maxName+1)},
	} {
		here, there := net.Pipe()
		got := make(chan int, 1)
		go func() {
			n, _ := there.Read(make([]byte, 16))
			got <- n
		}()
		if _, err := Ask(here, newKey(t), newKey(t).Public(), req); err == nil {
			t.Errorf("%+v is asked", req)
		}
		here.Close()
		if n := <-got; n != 0 {
			t.Errorf("%+v: %d bytes were sent", req, n)
		}
		there.Close()
	}
}

// TestTheKeyOfTheProofIsTheOneOfTheVector (CXT-05 of the security review
// of 2026-12-13): the key of "Alice asks Bob", for the two machines of
// RFC 7748, 6.1. The vector was made without Go (see the test of
// key.Derive): X25519, and HKDF-SHA256 with the salt "tuntap pair secret
// 1" and the info "cx remote 2: proof", a zero byte, and the two public
// keys, the one of the asker first.
func TestTheKeyOfTheProofIsTheOneOfTheVector(t *testing.T) {
	machine := func(private string) key.Private {
		t.Helper()
		k, err := key.Parse(private)
		if err != nil {
			t.Fatal(err)
		}
		p, err := key.NewPrivate(k)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	alice := machine("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bob := machine("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	const want = "760651dedcd821eb4212bf0646f613e47542dd81315775b96697de44f41405f9"
	atAlice, err := proofKey(alice, bob.Public(), alice.Public(), bob.Public())
	if err != nil {
		t.Fatal(err)
	}
	atBob, err := proofKey(bob, alice.Public(), alice.Public(), bob.Public())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(atAlice); got != want {
		t.Errorf("the key of the proof is %s, want %s", got, want)
	}
	if !bytes.Equal(atAlice, atBob) {
		t.Error("the two machines made other keys")
	}
}
