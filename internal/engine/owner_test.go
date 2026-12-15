package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What is remembered of whose port it is (owner.go), and the flows of UDP
// that an answer "process" gave to a process and that end with it
// (docs/design/M-Fixing.md, sections 5.1 and 5.3).

// handClock is a clock that stands until the test moves it. It counts how
// often it was read.
type handClock struct {
	mu   sync.Mutex
	at   time.Time
	read int
}

func newHandClock() *handClock {
	return &handClock{at: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
}

func (c *handClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.read++
	return c.at
}

func (c *handClock) goOn(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

func (c *handClock) reads() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.read
}

// portAsks is Windows as a test has it: whose port it is, and how often it
// was asked.
type portAsks struct {
	mu    sync.Mutex
	asked int
	said  bool
	err   error
}

func (p *portAsks) check(string, uint64, string, uint16) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked++
	return p.said, p.err
}

func (p *portAsks) say(yes bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.said, p.err = yes, err
}

func (p *portAsks) times() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// TestAYesIsGoodForAMoment: a "yes" is taken for what was asked less than
// 100 ms before, counted from before Windows was asked, and for nothing that
// may be older. It is of one process, one protocol and one port.
func TestAYesIsGoodForAMoment(t *testing.T) {
	clock := newHandClock()
	o := &owners{now: clock.now}
	asked := 0
	takes := time.Duration(0) // how long Windows takes for the answer
	ask := func() bool { asked++; clock.goOn(takes); return true }
	key := ownerKey{instance: "one", procID: 1, proto: "udp", port: 7007}
	look := func(key ownerKey, want int, when string) {
		t.Helper()
		if !o.still(key, ask) {
			t.Errorf("%s: the port is not the program's", when)
		}
		if asked != want {
			t.Errorf("%s: Windows was asked %d times; want %d", when, asked, want)
		}
	}
	look(key, 1, "at first")
	look(key, 1, "at the same moment")
	clock.goOn(ownerFor - clockStep - time.Nanosecond)
	look(key, 1, "while the yes is fresh")
	clock.goOn(time.Nanosecond)
	look(key, 2, "when the yes may be 100 ms old, by a clock that steps")
	clock.goOn(ownerFor)
	look(key, 3, "after 100 ms")

	// The time is counted from before Windows was asked.
	clock.goOn(ownerFor)
	takes = 60 * time.Millisecond
	look(key, 4, "when Windows takes its time")
	takes = 0
	clock.goOn(30 * time.Millisecond)
	look(key, 5, "90 ms after that question began")

	for n, other := range []ownerKey{
		{instance: "one", procID: 2, proto: "udp", port: 7007},
		{instance: "two", procID: 1, proto: "udp", port: 7007},
		{instance: "one", procID: 1, proto: "tcp", port: 7007},
		{instance: "one", procID: 1, proto: "udp", port: 7008},
	} {
		look(other, 6+n, fmt.Sprintf("for %+v", other))
	}
	look(key, 9, "for the first port again")
}

// TestANoIsNeverRemembered: after a "no", and after an error, the next one
// asks Windows at once. A "yes" from before goes with the "no".
func TestANoIsNeverRemembered(t *testing.T) {
	te := portsRig(t)
	clock, windows := newHandClock(), &portAsks{}
	te.e.owners.now, te.e.checkListener = clock.now, windows.check
	key := ownerKey{instance: "one", procID: 1, proto: "udp", port: 7007}
	for n, tc := range []struct {
		said bool
		err  error
		want bool
	}{
		{false, nil, false},
		{false, errors.New("the system says no"), false},
		{true, errors.New("the system says no"), false},
		{false, nil, false},
		{true, nil, true},
	} {
		windows.say(tc.said, tc.err)
		if got := te.e.stillOwns(key); got != tc.want {
			t.Errorf("look %d, when Windows says %v, %v: %v; want %v", n+1, tc.said, tc.err, got, tc.want)
		}
		if got := windows.times(); got != n+1 {
			t.Errorf("after look %d Windows was asked %d times; want each time", n+1, got)
		}
	}
	// The "yes" is there now. What makes a flow asks all the same.
	windows.say(false, nil)
	if te.e.ownsNow(key) {
		t.Error("what makes a flow was told by what is remembered")
	}
	if !te.e.stillOwns(key) {
		t.Error("the yes of this moment is not remembered")
	}
	clock.goOn(ownerFor)
	for range 2 {
		if te.e.stillOwns(key) {
			t.Error("the yes stayed when Windows said no")
		}
	}
	if got := windows.times(); got != 8 {
		t.Errorf("Windows was asked %d times; want 8", got)
	}
}

// TestTwoThatAskAtTheSameMomentMakeOneQuestion: the second waits for the
// answer to the question of the first, a "no" too.
func TestTwoThatAskAtTheSameMomentMakeOneQuestion(t *testing.T) {
	for _, said := range []bool{true, false} {
		t.Run(fmt.Sprint(said), func(t *testing.T) {
			clock := newHandClock()
			o := &owners{now: clock.now}
			var asked atomic.Int32
			asks, goes := make(chan struct{}, 2), make(chan struct{})
			ask := func() bool {
				asked.Add(1)
				asks <- struct{}{}
				<-goes
				return said
			}
			got := make(chan bool, 2)
			look := func() { got <- o.still(ownerKey{port: 7007}, ask) }
			go look()
			<-asks
			before := clock.reads()
			go look()
			// The second reads the clock as it comes, and again when it has
			// seen whether somebody asks.
			waitFor(t, "the second to come", func() bool { return clock.reads() >= before+2 })
			close(goes)
			for range 2 {
				if one := <-got; one != said {
					t.Errorf("one of the two was told %v; Windows said %v", one, said)
				}
			}
			if n := asked.Load(); n != 1 {
				t.Errorf("Windows was asked %d times; want once for both", n)
			}
		})
	}
}

// TestWhoWaitedTakesNoYesThatIsTooOld: Windows takes long. Who came after
// that question had begun 100 ms before, and waited, asks for themselves.
func TestWhoWaitedTakesNoYesThatIsTooOld(t *testing.T) {
	clock := newHandClock()
	o := &owners{now: clock.now}
	asks, goes := make(chan struct{}), make(chan struct{})
	first := make(chan bool)
	go func() {
		first <- o.still(ownerKey{port: 7007}, func() bool { close(asks); <-goes; return true })
	}()
	<-asks
	clock.goOn(ownerFor)
	before := clock.reads()
	second := make(chan bool)
	go func() { second <- o.still(ownerKey{port: 7007}, func() bool { return false }) }()
	waitFor(t, "the second to come", func() bool { return clock.reads() >= before+2 })
	close(goes)
	if !<-first {
		t.Error("the one who asked was not told what Windows said")
	}
	if <-second {
		t.Error("the second took a yes that was asked for 100 ms before they came")
	}
}

// TestWhatIsForgottenIsNotTakenAnyMore: what is remembered goes with the
// port and with the process, also the answer to a question that is being
// asked at that moment. What is too old is not kept either.
func TestWhatIsForgottenIsNotTakenAnyMore(t *testing.T) {
	key := ownerKey{instance: "one", procID: 1, proto: "udp", port: 7007}
	others := []ownerKey{
		{instance: "one", procID: 1, proto: "udp", port: 7008},
		{instance: "one", procID: 2, proto: "udp", port: 7007},
		{instance: "two", procID: 1, proto: "udp", port: 7007},
	}
	for _, tc := range []struct {
		name   string
		forget func(o *owners)
		stay   []ownerKey
	}{
		{"the port", func(o *owners) { o.forgetPort(key) }, others},
		{"the process", func(o *owners) { o.forgetProcess("one", 1) }, others[1:]},
		{"every process of the instance", func(o *owners) { o.forgetProcess("one", 0) }, others[2:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &owners{now: newHandClock().now}
			yes := func() bool { return true }
			for _, one := range append(slices.Clone(others), key) {
				o.still(one, yes)
			}
			tc.forget(o)
			if o.still(key, func() bool { return false }) {
				t.Error("what was forgotten is still taken")
			}
			for _, one := range tc.stay {
				if !o.still(one, func() bool { return false }) {
					t.Errorf("%+v was forgotten with it", one)
				}
			}
			// While Windows is being asked: the answer is for the one who
			// asked, and for nobody after them.
			if !o.still(key, func() bool { tc.forget(o); return true }) {
				t.Error("the one who asked was not told what Windows said")
			}
			if o.still(key, func() bool { return false }) {
				t.Error("the answer to a question that was forgotten is taken")
			}
			// And a "no" that comes late takes nothing from the next one.
			o.still(key, func() bool { tc.forget(o); o.still(key, yes); return false })
			if !o.still(key, func() bool { return false }) {
				t.Error("a late no took the yes of the question after it")
			}
		})
	}
	t.Run("what is too old", func(t *testing.T) {
		clock := newHandClock()
		o := &owners{now: clock.now}
		for port := range uint16(1000) {
			o.still(ownerKey{port: port}, func() bool { return true })
			clock.goOn(time.Millisecond)
		}
		if n := len(o.known); n > 100 {
			t.Errorf("%d ports are remembered after a second; want those of the last moment", n)
		}
	})
}

// TestManyDatagramsMakeOneQuestion: two flows go to one port of a program.
// Windows is asked three times for each flow as it is made, and once for all
// their datagrams and replies, until 100 ms went by.
func TestManyDatagramsMakeOneQuestion(t *testing.T) {
	own, _, from, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
	defer done()
	te := portsRig(t)
	clock, windows := newHandClock(), &portAsks{said: true}
	te.e.owners.now, te.e.checkListener = clock.now, windows.check
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	asks(t, te, "one", fmt.Sprintf("port open udp 8081 %d", own))
	many := func(want int, when string) {
		t.Helper()
		for range 5 {
			for _, srcPort := range []uint16{45001, 45002} {
				exchange(t, te.adapter(), srcPort, 8081, "one:", from)
			}
		}
		if got := windows.times(); got != want {
			t.Errorf("%s Windows was asked %d times; want %d", when, got, want)
		}
	}
	// One for the port as it was opened; for each flow one for the answer,
	// one before its socket is made and one after; and one for the datagrams.
	many(8, "with two flows of five datagrams")
	many(8, "with five more of each")
	clock.goOn(ownerFor)
	many(9, "after 100 ms")

	// Windows says no: the datagram does not reach the program, and the
	// flow ends. Nothing is remembered of it, and the next flow is asked of
	// anew.
	clock.goOn(ownerFor)
	windows.say(false, nil)
	te.adapter().Outbound <- udpTo(tuntapAddress, me, 45001, 8081, []byte("lost"))
	waitFor(t, "the flow to end", func() bool { return openFlows(te, 8081) == 1 })
	te.adapter().Outbound <- udpTo(tuntapAddress, me, 45002, 8081, []byte("lost"))
	waitFor(t, "the other flow to end", func() bool { return openFlows(te, 8081) == 0 })
	if got := windows.times(); got != 11 {
		t.Errorf("after two datagrams that Windows said no of it was asked %d times; want 11", got)
	}
	windows.say(true, nil)
	exchange(t, te.adapter(), 45001, 8081, "one:", from)
	if got := windows.times(); got != 15 {
		t.Errorf("after the next flow Windows was asked %d times; want 15", got)
	}
}

// TestAClosedPortStopsTheNextDatagram: that a port is open by its opening is
// asked for every datagram, and never remembered. A datagram that comes after
// the close does not reach the program although the "yes" of Windows is
// fresh, and although nobody has ended its flow yet.
func TestAClosedPortStopsTheNextDatagram(t *testing.T) {
	own, hits, from, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
	defer done()
	te := portsRig(t)
	clock, windows := newHandClock(), &portAsks{said: true}
	te.e.owners.now, te.e.checkListener = clock.now, windows.check
	var between *betweenStack
	te.e.opts.Stack = func(tunnel uint64, o forward.Options) (Stack, error) {
		st, err := te.makeStack(tunnel, o)
		if err != nil {
			return nil, err
		}
		between = &betweenStack{adapterStack: st.(*adapterStack)}
		return between, nil
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	asks(t, te, "one", fmt.Sprintf("port open udp 8081 %d", own))
	exchange(t, te.adapter(), 45001, 8081, "one:", from)
	between.between = func() {
		// Another flow of the same program had asked a moment ago.
		key := ownerKey{instance: "one", proto: "udp", port: own}
		if !te.e.stillOwns(key) {
			t.Error("the port on the loopback is not the program's")
		}
		before := windows.times()
		te.adapter().Outbound <- udpTo(tuntapAddress, me, 45001, 8081, []byte("late"))
		waitFor(t, "the datagram to end the flow", func() bool { return openFlows(te, 8081) == 0 })
		if got := windows.times(); got != before {
			t.Errorf("Windows was asked %d times for a port that is closed; want never", got-before)
		}
	}
	asks(t, te, "one", "port close udp 8081")
	if got := hits.Load(); got != 1 {
		t.Errorf("%d datagrams reached the program; want the one from before", got)
	}
}

// TestWhatIsRememberedGoesWithThePortAndTheProcess: the close of a port and
// the end of a process let go of the "yes" of it.
func TestWhatIsRememberedGoesWithThePortAndTheProcess(t *testing.T) {
	te := portsRig(t)
	te.e.owners.now = newHandClock().now
	known := func() int {
		te.e.owners.mu.Lock()
		defer te.e.owners.mu.Unlock()
		return len(te.e.owners.known)
	}
	for _, tc := range []struct {
		name string
		ends func()
	}{
		{"the close of the port", func() { asks(t, te, "one", "port close udp 8081") }},
		{"the end of the process", func() { te.e.processEnded("one", 0) }},
	} {
		asks(t, te, "one", "port open udp 8081 9")
		answer := te.e.openPort(forward.Question{ID: 1, Proto: forward.ProtoUDP, Src: me,
			SrcPort: 45001, Dst: tuntapAddress, DstPort: 8081})
		if answer.VerifyDatagram == nil || !answer.VerifyDatagram() || known() != 1 {
			t.Fatalf("a datagram to the open port was not looked at, or is not remembered: %+v", answer)
		}
		tc.ends()
		if known() != 0 {
			t.Errorf("%s left what was remembered", tc.name)
		}
		if answer.VerifyDatagram() {
			t.Errorf("after %s a datagram still goes to the program", tc.name)
		}
	}
}

// TestManyFlowsToOnePort: many flows go to one port at the same time, for a
// while, as the port is closed at the end under their datagrams. However
// many there are, Windows is asked for the datagrams once in a moment.
func TestManyFlowsToOnePort(t *testing.T) {
	const flows, rounds = 40, 10
	own, _, _, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
	defer done()
	te := portsRig(t)
	windows := &portAsks{said: true}
	te.e.checkListener = windows.check
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	asks(t, te, "one", fmt.Sprintf("port open udp 8081 %d", own))
	adapter := te.adapter()
	begin := time.Now()
	for round := range rounds {
		var sent sync.WaitGroup
		for n := range uint16(flows) {
			sent.Add(1)
			go func() {
				defer sent.Done()
				adapter.Outbound <- udpTo(tuntapAddress, me, 45001+n, 8081, []byte("hi"))
			}()
		}
		for n := range flows {
			select {
			case <-adapter.Inbound:
			case <-time.After(5 * time.Second):
				t.Fatalf("in round %d %d answers came back; want %d", round+1, n, flows)
			}
		}
		sent.Wait()
	}
	if got := openFlows(te, 8081); got != flows {
		t.Errorf("there are %d flows; want %d", got, flows)
	}
	// One for the port, three for each flow, and for the datagrams one at
	// the beginning and one whenever the "yes" was too old.
	most := 1 + 3*flows + 1 + int(time.Since(begin)/(ownerFor-clockStep))
	if got := windows.times(); got > most {
		t.Errorf("Windows was asked %d times for %d flows of %d datagrams; want %d at the most",
			got, flows, rounds, most)
	}
	for n := range uint16(flows) {
		adapter.Outbound <- udpTo(tuntapAddress, me, 45001+n, 8081, []byte("hi"))
	}
	asks(t, te, "one", "port close udp 8081")
	waitFor(t, "every flow to end", func() bool { return openFlows(te, 8081) == 0 })
}

// processRig is an engine with an instance that decides and may answer
// "process", the real stack, and sockets of the loopback. Every port is the
// program's, whoever asks and whenever: what ends a flow in these tests is
// the end of the process alone. made is asked before the stack gets a socket
// for a flow.
func processRig(t testing.TB) (te *testEngine, sys *scriptedSystem, made *atomic.Pointer[func()]) {
	t.Helper()
	sys = newScriptedSystem(t)
	cfg := downConfig()
	cfg.CX.AskMs = 5000
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("proc", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide, cxmgr.ControlProcess}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	t.Cleanup(stop)
	te.e.checkListener = func(string, uint64, string, uint16) (bool, error) { return true, nil }
	made = new(atomic.Pointer[func()])
	te.mu.Lock()
	others := te.sockets
	te.sockets = func(o *forward.Options) {
		others(o)
		o.ListenPacket = func(network string, at *net.UDPAddr, _ netip.Addr) (net.PacketConn, error) {
			if f := made.Load(); f != nil {
				(*f)()
			}
			return net.ListenUDP(network, at)
		}
	}
	te.mu.Unlock()
	waitFor(t, "the instance that decides to run", func() bool {
		return sys.latest("proc") != nil && te.e.cx.Decider() == "proc"
	})
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	return te, sys, made
}

// processWeb is where the flows of these tests go to.
var processWeb = netip.MustParseAddr("203.0.113.7")

// giveFlow sends the first datagram of a flow, and answers the question of it
// with "process" and the port, as the process that runs now.
func giveFlow(t testing.TB, te *testEngine, tree *scriptedTree, srcPort, own uint16) {
	t.Helper()
	te.adapter().Outbound <- udpTo(processWeb, me, srcPort, 5353, []byte("hi"))
	tree.say(fmt.Sprintf("@tuntap answer %d process %d", tree.waitAsk(t, 5*time.Second), own))
}

// givenFlow is giveFlow, and the answer of the program.
func givenFlow(t testing.TB, te *testEngine, tree *scriptedTree, srcPort, own uint16) {
	t.Helper()
	giveFlow(t, te, tree, srcPort, own)
	if got, ok := readUDPReply(t, te.adapter(), processWeb, 5353, srcPort, 5*time.Second); !ok || string(got) != "one:hi" {
		t.Fatalf("the program answered %q (%v); want one:hi", got, ok)
	}
}

// TestWhatMakesAFlowAsksWindowsEachTime: the two looks of a new flow ask
// Windows, for an open port and for an answer "process", although a datagram
// of another flow to the same port asked a moment ago. So does everything of
// TCP.
func TestWhatMakesAFlowAsksWindowsEachTime(t *testing.T) {
	te, sys, _ := processRig(t)
	clock, windows := newHandClock(), &portAsks{said: true}
	te.e.owners.now, te.e.checkListener = clock.now, windows.check
	te.e.checkTCPPeer = func(string, uint64, uint16, uint16) (bool, error) {
		return windows.check("", 0, "", 0)
	}
	giveFlow(t, te, sys.latest("proc"), 42001, 7007) // nobody is at the port
	waitFor(t, "the flow to be given to the process", func() bool { return processOfFlows(te) != 0 })
	process := processOfFlows(te)

	if got := te.e.control(cxmgr.Command{Instance: "proc", ProcID: process,
		May: []string{cxmgr.ControlPorts}, Text: "port open udp 8081 7008"}); got != "ok" {
		t.Fatalf("the port was not opened: %q", got)
	}
	q := forward.Question{ID: 1000, Proto: forward.ProtoUDP, Src: me, SrcPort: 45001,
		Dst: tuntapAddress, DstPort: 8081}
	var given forward.Answer
	if !te.e.applyProgramAnswer(forward.Question{ID: 1001, Proto: forward.ProtoUDP, Src: me,
		SrcPort: 45002, Dst: processWeb, DstPort: 53}, te.e.filter(), "proc", process, 1, "process 7009", &given) {
		t.Fatal("the answer of the program was refused")
	}
	for name, answer := range map[string]forward.Answer{"an open port": te.e.openPort(q), "an answer process": given} {
		windows.say(true, nil)
		if !answer.VerifyListener() || !answer.VerifyDatagram() {
			t.Fatalf("%s: the port is not the program's", name)
		}
		before := windows.times()
		windows.say(false, nil)
		if !answer.VerifyDatagram() {
			t.Errorf("%s: the yes of this moment is not good for a datagram", name)
		}
		if answer.VerifyListener() {
			t.Errorf("%s: a new flow took the yes that a datagram had asked for", name)
		}
		if answer.VerifyTCPPeer(50000) {
			t.Errorf("%s: a connection of TCP took the yes that a datagram had asked for", name)
		}
		if got := windows.times() - before; got != 2 {
			t.Errorf("%s: Windows was asked %d times; want for the flow and for the connection of TCP", name, got)
		}
		clock.goOn(ownerFor)
	}
}

// ways a process ends: the program ends by itself, and the instance is
// stopped and started again.
func waysToEnd() map[string]func(te *testEngine, tree *scriptedTree) error {
	return map[string]func(te *testEngine, tree *scriptedTree) error{
		"the program ends by itself": func(te *testEngine, tree *scriptedTree) error {
			tree.exitSelf()
			return nil
		},
		"the instance is stopped": func(te *testEngine, _ *scriptedTree) error {
			_, err := te.e.CXStop("proc")
			return err
		},
		"the instance is started again": func(te *testEngine, _ *scriptedTree) error {
			_, err := te.e.CXRestart("proc")
			return err
		},
	}
}

// TestAFlowGivenToAProcessEndsWithIt: a flow of UDP that was answered with
// "process" ends when that process ends, with no datagram of either side, and
// with a check of the port that always says yes. A flow that the next process
// of the same instance was given goes on when the end of the first is said
// late.
func TestAFlowGivenToAProcessEndsWithIt(t *testing.T) {
	for name, end := range waysToEnd() {
		t.Run(name, func(t *testing.T) {
			own, _, _, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
			defer done()
			te, sys, _ := processRig(t)
			first := sys.latest("proc")
			givenFlow(t, te, first, 42001, own)
			givenFlow(t, te, first, 42002, own)
			firstID := processOfFlows(te)
			if err := end(te, first); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the flows of the process to end", func() bool { return openFlows(te, 5353) == 0 })

			if sys.latest("proc") == first {
				if _, err := te.e.CXStart("proc"); err != nil {
					t.Fatal(err)
				}
			}
			next := sys.latest("proc")
			givenFlow(t, te, next, 42003, own)
			if id := processOfFlows(te); id == firstID || id == 0 {
				t.Fatalf("the flow of the next process has the number %d, and the first process had %d", id, firstID)
			}
			te.e.processEnded("proc", firstID)
			te.adapter().Outbound <- udpTo(processWeb, me, 42003, 5353, []byte("again"))
			if got, ok := readUDPReply(t, te.adapter(), processWeb, 5353, 42003, 5*time.Second); !ok || string(got) != "one:again" {
				t.Errorf("the flow of the next process answered %q (%v); want one:again", got, ok)
			}
		})
	}
}

// processOfFlows is the process that the flows of port 5353 were given to.
func processOfFlows(te *testEngine) uint64 {
	te.e.decidedMu.Lock()
	defer te.e.decidedMu.Unlock()
	for _, one := range te.e.decided {
		if one.q.DstPort == 5353 {
			return one.process
		}
	}
	return 0
}

// TestAProcessThatEndsAsItsFlowIsMade: the process ends between its answer
// and the first datagram: before the engine knows the flow, before the flow
// has a socket, and as whose port it is is looked at for the last time. No
// datagram goes to the port, which may be another program's by then, and the
// flow ends.
func TestAProcessThatEndsAsItsFlowIsMade(t *testing.T) {
	for name, end := range waysToEnd() {
		if name == "the program ends by itself" {
			continue // nothing says when tuntap saw it: the other two return after that
		}
		t.Run(name, func(t *testing.T) {
			for _, moment := range []string{"before the engine knows the flow",
				"before the flow has a socket", "at the last look"} {
				t.Run(moment, func(t *testing.T) {
					own, hits, _, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
					defer done()
					te, sys, made := processRig(t)
					tree := sys.latest("proc")
					ended := make(chan error, 1)
					var once sync.Once
					now := func() { once.Do(func() { ended <- end(te, tree) }) }
					switch moment {
					case "before the flow has a socket":
						made.Store(&now)
					case "at the last look":
						// The answer, before the socket, and after it.
						var looks atomic.Int32
						te.e.checkListener = func(string, uint64, string, uint16) (bool, error) {
							if looks.Add(1) == 3 {
								now()
							}
							return true, nil
						}
					default:
						te.e.atVerdict = func(forward.Question) { now() }
					}
					giveFlow(t, te, tree, 42001, own)
					select {
					case err := <-ended:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(10 * time.Second):
						t.Fatal("the moment of the test did not come")
					}
					waitFor(t, "the flow to end", func() bool { return openFlows(te, 5353) == 0 })
					if _, ok := readUDPReply(t, te.adapter(), processWeb, 5353, 42001, 100*time.Millisecond); ok {
						t.Error("an answer came back from the port of a process that had ended")
					}
					if got := hits.Load(); got != 0 {
						t.Errorf("%d datagrams went to the port of a process that had ended", got)
					}
				})
			}
		})
	}
}

// TestTheEndOfAProcessEndsItsFlowsOfUDPAlone: what the end of a process ends
// is known by the process. A connection of TCP is not ended by it: what the
// program wrote last is still on its way.
func TestTheEndOfAProcessEndsItsFlowsOfUDPAlone(t *testing.T) {
	te := newTestEngine(t, downConfig())
	var ended []uint64
	te.e.decided = map[uint64]*live{}
	for id, one := range map[uint64]struct {
		proto   uint8
		process uint64
	}{1: {forward.ProtoUDP, 7}, 2: {forward.ProtoUDP, 8}, 3: {forward.ProtoUDP, 0}, 4: {forward.ProtoTCP, 7}, 5: {forward.ProtoUDP, 7}} {
		te.e.decided[id] = &live{process: one.process, q: forward.Question{ID: id, Proto: one.proto,
			Cancel: func() { ended = append(ended, id) }}}
	}
	te.e.endFlowsOf(0) // no process has this number
	if len(ended) != 0 {
		t.Errorf("no process ended, and %v were ended", ended)
	}
	te.e.endFlowsOf(7)
	slices.Sort(ended)
	if !slices.Equal(ended, []uint64{1, 5}) {
		t.Errorf("the end of the process 7 ended %v; want its two flows of UDP, 1 and 5", ended)
	}
}
