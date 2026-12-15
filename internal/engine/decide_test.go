package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The instance that decides (M-Fixing, part 3; docs/design/M-Fixing.md,
// section 4). The program is the test binary (decide.cx of standInCX, in
// cx_test.go); the connections are those of the real stack, through the
// channel adapter.

// deciderOf runs the engine with the real stack and an instance that
// decides, whose program answers as what says: "accept", "block", "deaf",
// "slow" or "forward". The program has answered one question when this comes
// back: a process that is started does not read yet, on Windows sometimes not
// for seconds, and what is asked in that time is a question to nobody. The
// adapter is down; the test says which sockets it has, and brings it up.
func deciderOf(t *testing.T, what string, change ...func(*state.Config)) *testEngine {
	t.Helper()
	programs := t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "decide.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := downConfig()
	cfg.CX.Instances = append(cfg.CX.Instances,
		cxInstance("decide", "decide.cx", func(i *state.CXInstance) {
			i.Control = []string{"decide"}
			i.Autostart = true
			i.Args = []string{what}
		}))
	for _, c := range change {
		c(&cfg)
	}
	te := newRealEngineCX(t, cfg, CXOptions{Program: exe, Programs: programs,
		System: svc.CXProcesses{}})
	stop := runServer(t, te)
	waitFor(t, "the instance that decides to run", func() bool {
		list := te.e.CXList()
		return len(list) == 1 && list[0].PID != 0 &&
			list[0].State == api.CXStateRunning
	})
	t.Cleanup(func() { _ = stop() })
	name, _, _, answers := te.e.cx.Ask("out udp 10.10.0.2 53000 203.0.113.5 53")
	if name == "" {
		t.Fatal("the program that decides runs, and cannot be asked")
	}
	select {
	case said, ok := <-answers:
		if !ok || said != "accept" {
			t.Fatalf("the program that decides answered its first question with %q, %v", said, ok)
		}
	case <-time.After(time.Minute):
		t.Fatal("the program that decides did not answer its first question in a minute")
	}
	return te
}

// theConns is the table as lines: who decided, the protocol, and the two
// ends.
func theConns(te *testEngine) []string {
	var out []string
	for _, c := range te.e.Conns() {
		verdict := c.Verdict
		if c.By != "" {
			verdict = c.By
		}
		out = append(out, verdict+" "+c.Protocol+" "+
			c.Src+":"+strconv.Itoa(int(c.SrcPort))+" to "+
			c.Dst+":"+strconv.Itoa(int(c.DstPort)))
	}
	return out
}

// waitConns waits until a line of the table has the word in it, and gives
// the table as it is then.
func waitConns(t *testing.T, te *testEngine, within time.Duration, has string) []string {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		lines := theConns(te)
		for _, line := range lines {
			if strings.Contains(line, has) {
				return lines
			}
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("the table has no line with %q in %v: %v", has, within, lines)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// echoOfMachine is an echo request of a program of the machine, with the
// payload that Windows puts in one.
func echoOfMachine(src, dst netip.Addr, id, seq uint16) []byte {
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	src4, dst4 := src.As4(), dst.As4()
	copy(packet[12:16], src4[:])
	copy(packet[16:20], dst4[:])
	message := packet[20:]
	message[0] = 8 // echo request
	binary.BigEndian.PutUint16(message[4:6], id)
	binary.BigEndian.PutUint16(message[6:8], seq)
	copy(message[8:], payload)
	sum := func(buf []byte) uint16 {
		var s uint32
		for len(buf) >= 2 {
			s += uint32(binary.BigEndian.Uint16(buf))
			buf = buf[2:]
		}
		if len(buf) == 1 {
			s += uint32(buf[0]) << 8
		}
		for s>>16 != 0 {
			s = (s >> 16) + (s & 0xffff)
		}
		return ^uint16(s)
	}
	binary.BigEndian.PutUint16(message[2:4], sum(message))
	binary.BigEndian.PutUint16(packet[10:12], sum(packet[:20]))
	return packet
}

// rawWays is the socket of the pings as the test has it: it keeps what the
// stack sent on, and the test says whether a request went out.
type rawWays struct {
	mu   sync.Mutex
	sent [][]byte
	dead chan struct{}
	once sync.Once
}

func newRawWays() *rawWays { return &rawWays{dead: make(chan struct{})} }

func (r *rawWays) WriteTo(b []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	r.sent = append(r.sent, append([]byte(nil), b...))
	r.mu.Unlock()
	return len(b), nil
}

func (r *rawWays) ReadFrom(b []byte) (int, net.Addr, error) {
	<-r.dead
	return 0, nil, errors.New("the socket of the pings is closed")
}

func (r *rawWays) wrote(t *testing.T, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		got := len(r.sent)
		r.mu.Unlock()
		if got >= n {
			r.mu.Lock()
			defer r.mu.Unlock()
			return append([][]byte(nil), r.sent...)
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("%d pings went to the internet; want %d", got, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *rawWays) Close() error {
	r.once.Do(func() { close(r.dead) })
	return nil
}
func (r *rawWays) LocalAddr() net.Addr              { return &net.IPAddr{} }
func (r *rawWays) SetDeadline(time.Time) error      { return nil }
func (r *rawWays) SetReadDeadline(time.Time) error  { return nil }
func (r *rawWays) SetWriteDeadline(time.Time) error { return nil }

// TestTheOrderOfTheDecision is the table of the order of section 4.2: the
// deny list, the allow list, the instance that decides, the default.
func TestTheOrderOfTheDecision(t *testing.T) {
	me := netip.MustParseAddr("10.10.0.2")
	web := netip.MustParseAddr("203.0.113.5")
	question := func() []byte { return udpTo(web, me, 40001, 53, []byte("question")) }
	ruleOf := func(t *testing.T, text string) state.Rule {
		t.Helper()
		rule, err := filter.ParseRule(text)
		if err != nil {
			t.Fatal(err)
		}
		return state.Rule(rule)
	}

	t.Run("deny over an accept of the program", func(t *testing.T) {
		te := deciderOf(t, "accept", func(cfg *state.Config) {
			cfg.Filter.Deny = []state.Rule{ruleOf(t, web.String())}
		})
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		adapter.Outbound <- question()
		nothingCrosses(t, sock, adapter)
	})

	t.Run("allow without a question", func(t *testing.T) {
		// The program blocks what it is asked; the connection is made all
		// the same: the allow list was asked, and the program not.
		te := deciderOf(t, "block", func(cfg *state.Config) {
			cfg.Filter.Allow = []state.Rule{ruleOf(t, web.String())}
		})
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		adapter.Outbound <- question()
		q := askedOn(t, sock)
		if string(q.data) != "question" {
			t.Fatalf("the stack sent %q", q.data)
		}
		waitConns(t, te, 2*time.Second, "allow")
	})

	t.Run("no instance", func(t *testing.T) {
		te := newRealEngine(t, downConfig())
		stop := runServer(t, te)
		t.Cleanup(func() { _ = stop() })
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		adapter.Outbound <- question()
		nothingCrosses(t, sock, adapter)
		// What was decided of it was said by nobody: the default.
		lines := waitConns(t, te, 2*time.Second, "default")
		if !slices.ContainsFunc(lines, func(line string) bool {
			return strings.Contains(line, "203.0.113.5")
		}) {
			t.Fatalf("the connection of the question is not in the table: %v", lines)
		}
	})

	t.Run("no answer in time", func(t *testing.T) {
		te := deciderOf(t, "slow", func(cfg *state.Config) {
			cfg.CX.AskMs = 100
		})
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		started := time.Now()
		adapter.Outbound <- question()
		nothingCrosses(t, sock, adapter)
		waitConns(t, te, 2*time.Second, "default")
		if took := time.Since(started); took > time.Second {
			t.Errorf("the default came after %v; want it near the time limit",
				took.Round(time.Millisecond))
		}
	})

	t.Run("a full queue", func(t *testing.T) {
		te := deciderOf(t, "deaf")
		// The program reads nothing more, so the questions pile up: in the
		// queue of the questions, and in the pipe to the program behind
		// it. What asks while the queue is full gets the default at once,
		// and it is not counted as a lost event (section 4.4). The exact
		// number that fits is of the manager (ask_test.go there).
		filled := 0
		for {
			name, _, _, answers := te.e.cx.Ask("out udp 10.10.0.2 53000 203.0.113.5 53")
			if name == "" {
				break
			}
			filled++
			if filled > 10000 {
				t.Fatal("the queue of the questions never filled")
			}
			_ = answers
		}
		if filled < 64 {
			t.Errorf("only %d questions were taken; the queue holds 64", filled)
		}
		// The pipe to the program fills, and the one goroutine that
		// writes the questions waits in its write: the queue stays full
		// then. The first rejection only says that the queue was full for
		// a moment, for the test asks faster than the manager writes; the
		// asks go on until five of them were refused one after another.
		rejections := 0
		for rejections < 5 {
			if name, _, _, _ := te.e.cx.Ask("out udp 10.10.0.2 53000 203.0.113.5 53"); name == "" {
				rejections++
				// The manager may write what waits and make room: the
				// pause says whether the pipe is full.
				time.Sleep(30 * time.Millisecond)
			} else {
				rejections = 0
			}
		}
		probe, _, _, _ := te.e.cx.Ask("out udp 10.10.0.2 53998 203.0.113.5 53")
		if probe != "" {
			t.Fatalf("the queue of the questions took one more; the pipe is not full")
		}
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		started := time.Now()
		adapter.Outbound <- question()
		nothingCrosses(t, sock, adapter)
		waitConns(t, te, 2*time.Second, "default")
		if took := time.Since(started); took > 500*time.Millisecond {
			t.Errorf("the default came after %v; want it at once, for the "+
				"queue was full", took.Round(time.Millisecond))
		}
		if !strings.Contains(te.log.String(),
			"for the queue of the questions was full") {
			t.Errorf("the log says nothing of the full queue:\n%s", te.log.String())
		}
	})

	t.Run("an answer that is refused", func(t *testing.T) {
		te := deciderOf(t, "forward")
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		adapter.Outbound <- question()
		nothingCrosses(t, sock, adapter)
		waitConns(t, te, 2*time.Second, "default")
		// What the program reads of it is of the manager (ask_test.go
		// there). The log of the engine says what came of the answer.
		if !strings.Contains(te.log.String(), "were refused") {
			t.Errorf("the log says nothing of the refused answer:\n%s", te.log.String())
		}
	})
}

// TestTheProgramDecidesOfEachKind: a connection of TCP, a flow of UDP and a
// ping wait for the answer, and what the program said is done (section
// 4.5). The connection that it accepted is in the table with its name.
func TestTheProgramDecidesOfEachKind(t *testing.T) {
	me := netip.MustParseAddr("10.10.0.2")
	web := netip.MustParseAddr("203.0.113.5")

	t.Run("tcp", func(t *testing.T) {
		te := deciderOf(t, "accept")
		heard := make(chan net.Conn, 1)
		server, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		go func() {
			for {
				c, err := server.Accept()
				if err != nil {
					return
				}
				heard <- c
			}
		}()
		te.mu.Lock()
		te.sockets = func(o *forward.Options) {
			o.Dial = func(ctx context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
				return net.Dial("tcp", server.Addr().String())
			}
			o.ListenEcho = noICMP
			o.Own = func() ([]netip.Addr, error) { return nil, nil }
			o.Broadcasts = func() ([]netip.Addr, error) { return nil, nil }
		}
		te.mu.Unlock()
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		const first = 1000
		adapter.Outbound <- segment(me, web, 40000, 80, first, 0, 0x02, nil)
		// The handshake: the stack answers in the name of the internet,
		// and the machine says yes. The connection is made then, and the
		// internet is dialed for it.
		var answer tcpPart
		waitFor(t, "the answer to the SYN", func() bool {
			for raw := range adapter.Inbound {
				answer = readSegment(t, raw)
				return true
			}
			return false
		})
		if answer.src != web || answer.flags != 0x12 {
			t.Fatalf("the answer to the SYN is %+v; want SYN and ACK of %s", answer, web)
		}
		adapter.Outbound <- segment(me, web, 40000, 80, first+1, answer.seq+1, 0x10, nil)
		var upstream net.Conn
		select {
		case upstream = <-heard:
		case <-time.After(5 * time.Second):
			t.Fatal("the connection was not made, for the program said accept")
		}
		defer upstream.Close()
		lines := waitConns(t, te, 2*time.Second, "decide")
		if !slices.ContainsFunc(lines, func(line string) bool {
			return strings.HasPrefix(line, "decide tcp")
		}) {
			t.Fatalf("the table says %v; want the connection with the name of "+
				"the instance", lines)
		}
	})

	t.Run("udp", func(t *testing.T) {
		te := deciderOf(t, "accept")
		sock := udpSockets(te)
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		adapter.Outbound <- udpTo(web, me, 40001, 53, []byte("question"))
		if q := askedOn(t, sock); string(q.data) != "question" {
			t.Fatalf("the stack sent %q", q.data)
		}
		waitConns(t, te, 2*time.Second, "decide")
	})

	t.Run("a ping", func(t *testing.T) {
		te := deciderOf(t, "accept")
		raw := newRawWays()
		te.mu.Lock()
		te.sockets = func(o *forward.Options) {
			o.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) {
				return nil, errors.New("no flows of UDP in this test")
			}
			o.ListenEcho = func(string, string) (net.PacketConn, error) {
				return raw, nil
			}
			o.Own = func() ([]netip.Addr, error) { return nil, nil }
			o.Broadcasts = func() ([]netip.Addr, error) { return nil, nil }
		}
		te.mu.Unlock()
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		adapter := te.adapter()
		adapter.Outbound <- echoOfMachine(me, web, 0x1234, 1)
		raw.wrote(t, 1)
		waitConns(t, te, 2*time.Second, "decide")
	})
}

// TestTheListsCloseWhatTheProgramAccepted: the lists change, and the
// connection that the program had accepted is closed (section 4.1).
func TestTheListsCloseWhatTheProgramAccepted(t *testing.T) {
	me := netip.MustParseAddr("10.10.0.2")
	web := netip.MustParseAddr("203.0.113.5")
	te := deciderOf(t, "accept")

	heard := make(chan net.Conn, 1)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			heard <- c
		}
	}()
	var mu sync.Mutex
	var upstream net.Conn
	te.mu.Lock()
	te.sockets = func(o *forward.Options) {
		o.Dial = func(ctx context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
			c, err := net.Dial("tcp", server.Addr().String())
			mu.Lock()
			upstream = c
			mu.Unlock()
			return c, err
		}
		o.ListenEcho = noICMP
		o.Own = func() ([]netip.Addr, error) { return nil, nil }
		o.Broadcasts = func() ([]netip.Addr, error) { return nil, nil }
	}
	te.mu.Unlock()
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	var (
		outMu sync.Mutex
		out   [][]byte
	)
	go func() {
		for raw := range adapter.Inbound {
			outMu.Lock()
			out = append(out, raw)
			outMu.Unlock()
		}
	}()
	sent := func() [][]byte {
		outMu.Lock()
		defer outMu.Unlock()
		return slices.Clone(out)
	}
	const first = 1000
	adapter.Outbound <- segment(me, web, 40000, 80, first, 0, 0x02, nil)
	// The handshake, as ever: the stack answers in the name of the
	// internet, and the machine says yes. The internet is dialed then.
	var answer tcpPart
	waitFor(t, "the answer to the SYN", func() bool {
		for raw := range adapter.Inbound {
			answer = readSegment(t, raw)
			return true
		}
		return false
	})
	if answer.src != web || answer.flags != 0x12 {
		t.Fatalf("the answer to the SYN is %+v; want SYN and ACK of %s", answer, web)
	}
	adapter.Outbound <- segment(me, web, 40000, 80, first+1, answer.seq+1, 0x10, nil)
	select {
	case <-heard:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not made")
	}
	waitConns(t, te, 2*time.Second, "decide")

	// The deny list names the connection now: it is closed. The machine
	// sees the end of the connection, and the internet too.
	before := len(sent())
	if err := te.e.AddRule(context.Background(), api.ListDeny, web.String()); err != nil {
		t.Fatal(err)
	}
	// The machine reads nothing more: what the deny list names is dropped
	// in both directions, and the end of the connection is dropped with
	// the rest. It waits for its own limit, as with every denied
	// connection. The internet sees the end at once.
	if got := len(sent()); got != before {
		t.Fatalf("%d packets went to the machine after the deny; want none", got-before)
	}
	time.Sleep(300 * time.Millisecond)
	if got := len(sent()); got != before {
		t.Fatalf("%d packets went to the machine after the deny; want none", got-before)
	}
	mu.Lock()
	up := upstream
	mu.Unlock()
	if up == nil {
		t.Fatal("the test has no connection to the internet")
	}
	dead := make(chan struct{})
	go func() {
		buf := make([]byte, 16)
		for {
			if _, err := up.Read(buf); err != nil {
				close(dead)
				return
			}
		}
	}()
	select {
	case <-dead:
	case <-time.After(5 * time.Second):
		t.Error("the internet did not see the end of the connection")
	}
	waitConns(t, te, 2*time.Second, "deny")
}

// TestTheProcessThatDecidesEnds: the questions that wait get the default at
// once (section 4.4). The answer of a question of a process that ended is
// none, and it is none at once.
func TestTheProcessThatDecidesEnds(t *testing.T) {
	te := deciderOf(t, "deaf")

	// A question that waits, as a connection asks one.
	name, _, _, answers := te.e.cx.Ask("out udp 10.10.0.2 53000 203.0.113.5 53")
	if name == "" {
		t.Fatal("the instance that decides was not asked")
	}
	if _, err := te.e.CXStop("decide"); err != nil {
		t.Fatal(err)
	}
	select {
	case said, ok := <-answers:
		if ok {
			t.Fatalf("the stopped process answered %q", said)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the question of a stopped process was never answered none")
	}
}

// TestAnInstanceThatDecidesRunsAlone: the second one is refused, where it
// is started: by hand, as a run, and while the first runs after an exit of
// it (section 4.3).
func TestAnInstanceThatDecidesRunsAlone(t *testing.T) {
	programs := t.TempDir()
	for _, name := range []string{"one.cx", "two.cx"} {
		if err := os.WriteFile(filepath.Join(programs, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	instance := func(name, file string) state.CXInstance {
		return cxInstance(name, file, func(i *state.CXInstance) {
			i.Control = []string{"decide"}
			i.Autostart = true
		})
	}
	cfg := downConfig()
	cfg.CX.Instances = []state.CXInstance{instance("one", "one.cx")}
	te := newTestEngineCX(t, cfg, CXOptions{Program: exe, Programs: programs,
		System: svc.CXProcesses{}})
	stop := runServer(t, te)
	t.Cleanup(func() { _ = stop() })
	waitFor(t, "the first instance to run", func() bool {
		list := te.e.CXList()
		return len(list) == 1 && list[0].PID != 0 &&
			list[0].State == api.CXStateRunning
	})

	// The second, by hand.
	if _, err := te.e.CXAdd(context.Background(), api.CXConfig{
		Name: "two", File: "two.cx", Control: []string{"decide"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.CXStart("two"); err == nil {
		t.Fatal("the second instance that decides was started")
	} else if !strings.Contains(err.Error(), "decides already") {
		t.Fatalf("the start of the second says %v; want that it decides already", err)
	}

	// A run, while the first decides.
	if _, err := te.e.CXRun(context.Background(), api.CXRun{
		File: "two.cx", Control: []string{"decide"}}); err == nil {
		t.Fatal("a run that decides was started next to one that decides")
	}

	// The first runs still: the second is stopped, with no process.
	list := te.e.CXList()
	if len(list) != 2 || list[0].Name != "one" || list[0].PID == 0 {
		t.Fatalf("the instances are %+v", list)
	}
	if list[1].State != api.CXStateStopped || list[1].PID != 0 {
		t.Fatalf("the second instance is %+v; want it stopped with no process", list[1])
	}
}

// TestTheNameOfAnInstanceThatDecides: an instance that decides is never
// named what a decision says (section 4.6).
func TestTheNameOfAnInstanceThatDecides(t *testing.T) {
	for _, name := range []string{"allow", "deny", "default"} {
		def := cxInstance(name, "decide.cx", func(i *state.CXInstance) {
			i.Control = []string{"decide"}
		})
		if err := def.Validate(); err == nil {
			t.Errorf("the instance %q that decides was taken", name)
		}
	}
	// Without the word, the name is of no account.
	def := cxInstance("allow", "decide.cx")
	if err := def.Validate(); err != nil {
		t.Errorf("the instance %q without the word was refused: %v", "allow", err)
	}
}

// TestFilterVisibleBeforeStackStarts: the engine publishes e.flt before
// starting the stack, so a decision made during stack.Start sees the live
// filter (R-Fixing-05).
func TestFilterVisibleBeforeStackStarts(t *testing.T) {
	cfg := downConfig()
	rule, err := filter.ParseRule("203.0.113.5")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Filter.Allow = []state.Rule{state.Rule(rule)}
	te := newTestEngine(t, cfg)
	var seen *filter.Device
	te.e.opts.Stack = func(tunnel uint64, opts forward.Options) (Stack, error) {
		seen = te.e.filter()
		return &fakeStack{done: make(chan struct{})}, nil
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen == nil {
		t.Fatal("e.filter() was nil when Stack was created; want published filter before Start")
	}
}

// TestAChangeOfTheListsAtTheMomentOfTheDecision: the lists change after the
// connection was judged, and before it is in the table of what was decided.
// The change finds no connection to close then, and the decision finds the
// change: nothing of the connection goes on (R-Fixing-05).
func TestAChangeOfTheListsAtTheMomentOfTheDecision(t *testing.T) {
	web := netip.MustParseAddr("203.0.113.5")
	rule, err := filter.ParseRule(web.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(te *testEngine) error
	}{
		{"the allow rule is taken away", func(te *testEngine) error {
			return te.e.RemoveRule(context.Background(), api.ListAllow, web.String())
		}},
		{"a deny rule comes", func(te *testEngine) error {
			return te.e.AddRule(context.Background(), api.ListDeny, web.String())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := downConfig()
			cfg.Filter.Allow = []state.Rule{state.Rule(rule)}
			te := newRealEngine(t, cfg)
			sock := udpSockets(te)
			changed := make(chan error, 1)
			te.e.atVerdict = func(forward.Question) { changed <- tc.change(te) }
			if err := te.e.Up(context.Background()); err != nil {
				t.Fatal(err)
			}
			adapter := te.adapter()
			adapter.Outbound <- udpTo(web, me, 40001, 53, []byte("question"))
			if err := <-changed; err != nil {
				t.Fatalf("changing the lists: %v", err)
			}
			nothingCrosses(t, sock, adapter)
			waitConns(t, te, 2*time.Second, "deny udp")
		})
	}
}

// TestTheFilterIsClearedAfterAStartThatFailed: the filter is there for the
// decisions before the stack starts, and is there no more when the adapter
// did not come up, whatever failed. The engine may wait for minutes before
// it tries again (R-Fixing-05).
func TestTheFilterIsClearedAfterAStartThatFailed(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(te *testEngine, l *fakeLock)
	}{
		{"the lock with the adapter", func(te *testEngine, l *fakeLock) {
			// The first lock, without the adapter, goes on.
			l.tellOrder = func(what string) {
				if what == "lock on" && len(l.enabled) == 1 {
					l.err = errNoLock
				}
			}
		}},
		{"the routes", func(te *testEngine, _ *fakeLock) { te.net.applyErr = errors.New("Windows says no") }},
		{"the making of the stack", func(te *testEngine, _ *fakeLock) { te.stackErr = errors.New("no stack") }},
		{"the start of the stack", func(te *testEngine, _ *fakeLock) { te.startErr = errors.New("no start") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			te := newTestEngine(t, fullTunnel(false))
			l := &fakeLock{}
			wire(te, l)
			tc.fail(te, l)
			te.e.opMu.Lock()
			_, flt, _, err := te.e.makeAdapter(context.Background(), fullTunnel(false))
			te.e.opMu.Unlock()
			if err == nil || flt != nil {
				t.Fatalf("the adapter came up (%v); want an error", flt)
			}
			if te.lastDev() == nil {
				t.Fatalf("no adapter was made, so there was no filter: %v", err)
			}
			if te.e.filter() != nil {
				t.Errorf("the filter of the adapter that did not come up is still there, after: %v", err)
			}
		})
	}
}

// deciderThatWaits is an engine with an instance that decides, whose
// program reads every question and answers when the test says so.
func deciderThatWaits(t *testing.T, askMs int) (*testEngine, *scriptedTree) {
	t.Helper()
	sys := newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = askMs
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("dec", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	t.Cleanup(stop)
	waitFor(t, "the instance that decides to run", func() bool {
		return sys.latest("dec") != nil && te.e.cx.Decider() == "dec"
	})
	return te, sys.latest("dec")
}

// questionOf is a question of a connection of TCP, with the number n.
func questionOf(n uint64) forward.Question {
	return forward.Question{ID: n, Proto: forward.ProtoTCP,
		Src: me, SrcPort: uint16(40000 + n),
		Dst: netip.MustParseAddr("203.0.113.5"), DstPort: 443}
}

// TestTheEngineTakesBackWhatItDoesNotWaitForAnyMore: a program that reads
// and does not answer. Every question runs into the time limit, one round
// after another, and none of them is remembered after it; an answer that
// comes late is one to a question that no one waits for, and the program is
// told so (R-Fixing-04).
func TestTheEngineTakesBackWhatItDoesNotWaitForAnyMore(t *testing.T) {
	te, tree := deciderThatWaits(t, 100)
	const rounds, atOnce = 5, 20
	for round := range rounds {
		var asked sync.WaitGroup
		for n := range atOnce {
			asked.Add(1)
			go func() {
				defer asked.Done()
				q := questionOf(uint64(round*atOnce + n + 1))
				if a := te.e.decide(q); a.By != byDefault {
					t.Errorf("a question that was not answered was decided by %q; want the default", a.By)
				}
				te.e.forgot(q)
			}()
		}
		asked.Wait()
	}
	if t.Failed() {
		return
	}
	// The numbers of the manager are from 1 on, one for each question.
	tree.say("@tuntap answer 1 accept")
	tree.expectStdin(t, "error answer 1 no question of that number waits", 5*time.Second)
	for n := uint64(1); n <= rounds*atOnce; n++ {
		if te.e.cx.RetireQuestion("dec", 0, n) {
			t.Errorf("question %d is still waited for after its time limit", n)
		}
	}
}

// TestAQuestionEndsWithTheStackThatAsked: the stack is being closed while a
// program thinks. The question is taken back at once, and not at the time
// limit, and nothing is noted of it (R-Fixing-09).
func TestAQuestionEndsWithTheStackThatAsked(t *testing.T) {
	te, tree := deciderThatWaits(t, 10000)
	over := make(chan struct{})
	q := questionOf(1)
	q.Done = over
	answered := make(chan forward.Answer, 1)
	go func() { answered <- te.e.decide(q) }()
	number := tree.waitAsk(t, 5*time.Second)
	close(over)
	select {
	case a := <-answered:
		if a.Allow || a.Action != forward.ActionBlock {
			t.Errorf("the answer is %+v; want one that allows nothing", a)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the question is still waited for, three seconds after the stack ended")
	}
	if te.e.cx.RetireQuestion("dec", 0, number) {
		t.Error("the manager still waits for the answer")
	}
	te.e.decidedMu.Lock()
	defer te.e.decidedMu.Unlock()
	if len(te.e.decided) != 0 {
		t.Errorf("%d connections are noted as decided; want none", len(te.e.decided))
	}
}

// TestDownDoesNotWaitForTheProgramThatDecides: "down" while the program
// thinks of a connection of TCP, of a flow of UDP and of a ping, with the
// longest time limit there is (R-Fixing-09).
func TestDownDoesNotWaitForTheProgramThatDecides(t *testing.T) {
	te, tree := deciderThatWaits(t, 10000)
	te.mu.Lock()
	sockets := te.sockets
	te.sockets = func(o *forward.Options) {
		sockets(o)
		o.ListenEcho = func(string, string) (net.PacketConn, error) { return newRawWays(), nil }
	}
	te.mu.Unlock()
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	web := netip.MustParseAddr("203.0.113.5")
	te.adapter().Outbound <- segment(me, web, 41001, 443, 1000, 0, 0x02, nil)
	te.adapter().Outbound <- udpTo(web, me, 41002, 53, []byte("question"))
	te.adapter().Outbound <- echoOfMachine(me, web, 7, 1)
	for range 3 {
		tree.waitAsk(t, 5*time.Second)
	}
	started := time.Now()
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Errorf("down took %v; want it not to wait for the program", took.Round(time.Millisecond))
	}
}
