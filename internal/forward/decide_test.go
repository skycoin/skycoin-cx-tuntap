package forward

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// The wait for the answer of a connection (M-Fixing, part 3, sections 4.1
// and 4.4 to 4.6). The decider of the test holds every question until the
// test says what is to be answered of it.

// deciderOfTest is what Decide is in these tests: it keeps the questions,
// and says what the test told it to say. The answers wait on hold, which
// the test closes; every question is given to the test on got.
type deciderOfTest struct {
	mu          sync.Mutex
	got         []Question
	hold        chan struct{}
	releaseOnce sync.Once
	answer      Answer
	// bounded is the questions that were asked bounded: their answer came
	// at once.
	bounded int
	// cancels are the questions that have a Cancel, by their ID.
	cancels map[uint64]func()
}

func newDecider() *deciderOfTest {
	return &deciderOfTest{hold: make(chan struct{}), cancels: map[uint64]func(){}}
}

// decide is what the test gives the stack as Options.Decide.
func (d *deciderOfTest) decide(q Question) Answer {
	d.mu.Lock()
	d.got = append(d.got, q)
	if q.Cancel != nil {
		d.cancels[q.ID] = q.Cancel
	}
	bounded := q.Bounded
	if bounded {
		d.bounded++
	}
	answer := d.answer
	d.mu.Unlock()
	if bounded {
		// Answered at once: no place to wait.
		return answer
	}
	<-d.hold
	return answer
}

// ask is what the test gives the stack as Options.Ended.
func (d *deciderOfTest) ended(q Question) {}

// release answers every question that waits, so that the goroutines of the
// stack end at the close of it. It is asked at the end of the test, and may
// be asked twice.
func (d *deciderOfTest) release() {
	d.releaseOnce.Do(func() { close(d.hold) })
}

// waitQuestions waits until n questions were asked, and gives them.
func (d *deciderOfTest) waitQuestions(t *testing.T, n int) []Question {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.mu.Lock()
		got := len(d.got)
		d.mu.Unlock()
		if got >= n {
			return d.questions()
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("%d questions were asked; want %d", got, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// questions is what was asked, with the fields of the connection.
func (d *deciderOfTest) questions() []Question {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Question(nil), d.got...)
}

// howManyBounded is how many questions were asked bounded.
func (d *deciderOfTest) howManyBounded() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bounded
}

// cancel closes the connection of the ID, as the one who decided does when
// the lists changed.
func (d *deciderOfTest) cancel(id uint64) {
	d.mu.Lock()
	cancel := d.cancels[id]
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// startDecide is startLocal with a decider, and the machine of the tests
// with one address.
func (r *rig) startDecide(t *testing.T, decider *deciderOfTest) {
	t.Helper()
	o := r.options(nil)
	o.Local, o.Adapter = []netip.Addr{machine}, adapterNet
	o.Decide = decider.decide
	o.Ended = decider.ended
	l, err := New(r.lists, o)
	if err != nil {
		t.Fatalf("making the stack behind the adapter: %v", err)
	}
	r.own(t, l)
	if err := l.Start(); err != nil {
		t.Fatalf("starting the stack behind the adapter: %v", err)
	}
}

// TestAConnectionOfTCPWaitsForTheAnswer: the SYN is answered nothing while
// the question waits, and the handshake is answered where the answer is
// there (section 4.5). The program sends its SYN again, and the stack
// passes the repeats over.
func TestAConnectionOfTCPWaitsForTheAnswer(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	time.Sleep(150 * time.Millisecond)
	if got := r.lists.toAdapter(); len(got) != 0 {
		t.Fatalf("%d packets went to the adapter while the question waited; "+
			"want none: % x", len(got), got)
	}
	// A repeat of the SYN is passed over: it is answered nothing either.
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	time.Sleep(50 * time.Millisecond)
	if got := r.lists.toAdapter(); len(got) != 0 {
		t.Fatalf("a repeat of the SYN was answered: % x", got)
	}
	close(decider.hold)
	synAck := parse(t, r.written(t, 1)[0])
	if synAck.src != web || synAck.srcPort != 80 || synAck.flags&syn == 0 ||
		synAck.flags&ack == 0 || synAck.ack != seqOne+1 {
		t.Fatalf("the answer to the connection is %+v; want SYN and ACK for %d",
			synAck, seqOne+1)
	}
	asked := decider.questions()
	if len(asked) != 1 || asked[0].Proto != ProtoTCP ||
		asked[0].Src != machine || asked[0].SrcPort != 40000 ||
		asked[0].Dst != web || asked[0].DstPort != 80 {
		t.Fatalf("the question was %+v; want tcp %s:40000 to %s:80",
			asked, machine, web)
	}
}

// TestAConnectionOfTCPThatIsBlockedIsReset: the program of the machine
// reads "refused" at once, and does not wait (section 4.6).
func TestAConnectionOfTCPThatIsBlockedIsReset(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: false, By: "test"}
	close(decider.hold) // the answer is ready
	r.startDecide(t, decider)

	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	reset := parse(t, r.written(t, 1)[0])
	if reset.src != web || reset.dst != machine || reset.flags&rst == 0 {
		t.Fatalf("the answer to the blocked connection is %+v; want a reset",
			reset)
	}
	if asked := decider.waitQuestions(t, 1); len(asked) != 1 {
		t.Fatalf("%d questions were asked; want one", len(asked))
	}
}

// TestTheListsCloseAConnectionOfTCP: the Cancel of the question resets the
// connection that was being made (section 4.1). One that was made is
// closed by the same Cancel; that is the work of pipe, and is tried in the
// tests of the engine, where the lists change under a connection that
// crosses.
func TestTheListsCloseAConnectionOfTCP(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	// While the connection is being made, Cancel resets it. The question
	// is registered before the answer waits, so the test can close the
	// connection while the answer waits.
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	asked := decider.waitQuestions(t, 1)
	decider.cancel(asked[0].ID)
	reset := parse(t, r.written(t, 1)[0])
	if reset.flags&rst == 0 {
		t.Fatalf("the closed connection is %+v; want a reset", reset)
	}
	close(decider.hold) // the answer goes to a connection that is closed
}

// TestAFlowOfUDPKeepsItsFirstDatagrams: while the question waits, the flow
// keeps 8 datagrams, and what comes beyond is dropped; what was kept goes
// on where the answer allows (section 4.5).
func TestAFlowOfUDPKeepsItsFirstDatagrams(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	for i := 0; i < keptDatagrams+2; i++ {
		r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	}
	time.Sleep(150 * time.Millisecond)
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Fatalf("%d datagrams went to the internet while the question waited; "+
			"want none", len(sent))
	}
	close(decider.hold)
	deadline := time.Now().Add(5 * time.Second)
	var sent []string
	for time.Now().Before(deadline) {
		sent, _ = r.udp.wrote()
		if len(sent) >= keptDatagrams {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(sent) != keptDatagrams {
		t.Fatalf("%d datagrams went to the internet; want the %d that were kept, "+
			"and not the 2 that came beyond", len(sent), keptDatagrams)
	}
	// After the answer, what the flow sends goes on as it comes.
	r.send(udpSeg(machine, dns, 53001, 53, []byte("another")))
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sent, _ = r.udp.wrote()
		if len(sent) == keptDatagrams+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(sent) != keptDatagrams+1 {
		t.Fatalf("%d datagrams went to the internet; want %d", len(sent), keptDatagrams+1)
	}
}

// TestAFlowOfUDPThatIsBlockedIsDropped: what was kept goes nowhere, and
// the flow takes nothing more (section 4.6).
func TestAFlowOfUDPThatIsBlockedIsDropped(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: false, By: "test"}
	r.startDecide(t, decider)

	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	time.Sleep(150 * time.Millisecond)
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Fatalf("%d datagrams of a blocked flow went to the internet", len(sent))
	}
	// The answer is of no account any more; the wait ends, so that the
	// stack can be closed.
	close(decider.hold)
}

// TestTheFlowsOfUDPThatWaitAreAtMost64: the 65th is asked bounded, and is
// answered from the lists and the default alone, at once (section 4.5).
func TestTheFlowsOfUDPThatWaitAreAtMost64(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)
	t.Cleanup(func() { decider.release() })

	for i := 0; i < maxWaitingUDP; i++ {
		r.send(udpSeg(machine, dns, uint16(53000+i), 53, []byte("query?")))
	}
	// The 65th flow, while the 64 wait.
	r.send(udpSeg(machine, dns, 53100, 53, []byte("query?")))
	asked := decider.waitQuestions(t, maxWaitingUDP+1)
	if got := decider.howManyBounded(); got != 1 {
		t.Fatalf("%d questions were bounded; want one: at most %d flows wait, "+
			"and the one that asked when the place was gone is answered from "+
			"the lists alone, at once (which one it is is of the order in "+
			"which the goroutines came)", got, maxWaitingUDP)
	}
	for _, one := range asked {
		if one.Bounded && one.SrcPort == 53100 && len(asked) != maxWaitingUDP+1 {
			t.Fatalf("the bounded question is of %+v", one)
		}
	}
	// What is answered at once is sent on at once: the 65th asked for
	// nothing of the internet being there. It goes by the reader and the
	// flow, which the one processor of the test schedules in its own time.
	waitForWrote(t, r, 1)
}

// waitForWrote waits until the socket of the flows of UDP sent n
// datagrams.
func waitForWrote(t *testing.T, r *rig, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sent, _ := r.udp.wrote()
		if len(sent) >= n && slices.Contains(sent, "query?") {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("the datagram of the bounded flow did not go on: %v", sent)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAPingWaitsForItsAnswerAndItsRepeatsAreDropped: the request is kept
// until the answer is there, and a repeat waits for nothing (section 4.5).
func TestAPingWaitsForItsAnswerAndItsRepeatsAreDropped(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	r.send(pingPacket(machine, web, 0x1234, 1, payload))
	// A repeat, while the question waits.
	r.send(pingPacket(machine, web, 0x1234, 2, payload))
	time.Sleep(150 * time.Millisecond)
	if sent, _, ok := r.raw.wrote(); ok && len(sent) != 0 {
		t.Fatalf("%d pings went to the internet while the question waited", len(sent))
	}
	close(decider.hold)
	if !r.raw.waitSent(1) {
		t.Fatalf("the request was not sent on where the answer allowed it")
	}
	sent, to, _ := r.raw.wrote()
	if len(sent) != 1 || to[0] != web {
		t.Fatalf("%d pings went to %v; want the one request, to %s", len(sent), to, web)
	}
	ours := uint16(decider.questions()[0].ID)
	if ours < echoIDFirst || ours > echoIDLast {
		t.Fatalf("the id of the ping is %d; want one of %d to %d", ours, echoIDFirst, echoIDLast)
	}
	// A repeat after the answer goes on, as every request of the flow.
	r.send(pingPacket(machine, web, 0x1234, 3, payload))
	if !r.raw.waitSent(2) {
		t.Fatalf("the repeat after the answer was not sent on")
	}
}

// TestAPingThatIsBlockedIsDropped: no request goes on, and the repeats
// take nothing (section 4.6).
func TestAPingThatIsBlockedIsDropped(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: false, By: "test"}
	r.startDecide(t, decider)

	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	r.send(pingPacket(machine, web, 0x1234, 1, payload))
	r.send(pingPacket(machine, web, 0x1234, 2, payload))
	close(decider.hold)
	time.Sleep(150 * time.Millisecond)
	sent, _, ok := r.raw.wrote()
	if ok && len(sent) != 0 {
		t.Fatalf("%d pings of a blocked flow went to the internet", len(sent))
	}
}

// TestThePingsThatWaitAreAtMost16: the 17th is asked bounded (section 4.5).
func TestThePingsThatWaitAreAtMost16(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	for id := 1; id <= maxWaitingEcho; id++ {
		r.send(pingPacket(machine, web, uint16(id), 1, payload))
	}
	r.send(pingPacket(machine, web, uint16(maxWaitingEcho+1), 1, payload))
	time.Sleep(150 * time.Millisecond)
	asked := decider.questions()
	if len(asked) != maxWaitingEcho+1 {
		t.Fatalf("%d questions were asked; want %d", len(asked), maxWaitingEcho+1)
	}
	if got := decider.howManyBounded(); got != 1 {
		t.Fatalf("%d questions were bounded; want the 17th alone", got)
	}
	close(decider.hold)
}

// TestTheListsCloseAFlowOfUDPAndAPing: the Cancel of the question ends the
// flow, and the ping takes nothing more (section 4.1).
func TestTheListsCloseAFlowOfUDPAndAPing(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	flow := decider.waitQuestions(t, 1)[0]
	decider.cancel(flow.ID)
	// The endpoint of the flow is closed: what the flow is sent now is
	// taken by nobody. The datagrams that were kept are dropped.
	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	time.Sleep(150 * time.Millisecond)
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Fatalf("%d datagrams of a closed flow went to the internet", len(sent))
	}

	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	r.send(pingPacket(machine, web, 0x1234, 1, payload))
	// The datagram that was sent to the closed flow made a flow of its
	// own, with a question of its own: the answer is for that connection
	// alone. Three questions have been asked then: the two of UDP and the
	// one of the ping.
	asked := decider.waitQuestions(t, 3)
	var ping Question
	for _, one := range asked {
		if one.Proto == ProtoICMP {
			ping = one
		}
	}
	if ping.ID == 0 {
		t.Fatal("the ping was not asked")
	}
	decider.cancel(ping.ID)
	// A repeat of a closed ping is dropped.
	r.send(pingPacket(machine, web, 0x1234, 2, payload))
	close(decider.hold)
	time.Sleep(150 * time.Millisecond)
	sent, _, _ := r.raw.wrote()
	if len(sent) != 0 {
		t.Fatalf("%d pings of a closed flow went to the internet: % x", len(sent), sent)
	}
}
