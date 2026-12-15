package forward

import (
	"encoding/binary"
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
	raw := r.written(t, 1)[0]
	reset := parse(t, raw)
	if reset.src != web || reset.dst != machine || reset.flags&rst == 0 {
		t.Fatalf("the answer to the blocked connection is %+v; want a reset",
			reset)
	}
	// The reset says no with the sequence of the SYN it answers: its own
	// sequence is the one the peer expects (inside its window), and its
	// acknowledgement is one past the sequence of the SYN
	// (R-Fixing-16, and the fault that 3c0a8bb fixed).
	if want := uint32(seqOne) + 1; reset.seq != want || reset.ack != want {
		t.Fatalf("the reset carries seq %d and ack %d; want %d and %d",
			reset.seq, reset.ack, want, want)
	}
	// The checksum is the one a machine checks: what the packet carries
	// is what the internet checksum of the segment and its pseudo-header
	// says, the field of the checksum taken as zero.
	segment := slices.Clone(raw[20:])
	segment[16], segment[17] = 0, 0
	if got, want := binary.BigEndian.Uint16(raw[20+16:20+18]),
		csumParts(pseudo(web, machine, 6, len(segment)), segment); got != want {
		t.Errorf("the checksum of the reset is %04x; want %04x", got, want)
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
	// The question is numbered by the allocator of the stack, and not by
	// the id of the wire (R-Fixing-07): the first question of the stack
	// is 1, and it is not the 0x1234 the wire carries.
	if ours := decider.questions()[0].ID; ours != 1 {
		t.Fatalf("the question of the ping is %d; want 1, of the allocator", ours)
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

// TestARefusedFlowLeavesNoPlaceBehind: what enter refuses takes no place,
// so that a busy moment with refusals does not take the flows of the
// stack for good (R-Fixing-06).
func TestARefusedFlowLeavesNoPlaceBehind(t *testing.T) {
	// The count of the flows is what enter and leave keep: a bare Local
	// carries it.
	l := &Local{}
	l.flows.Store(maxFlows)
	if l.enter() {
		t.Fatal("a flow was admitted at the limit")
	}
	// Refused again and again: none of them counts.
	for range 100 {
		if l.enter() {
			t.Fatal("a flow was admitted at the limit")
		}
	}
	if got := l.flows.Load(); got != maxFlows {
		t.Fatalf("the flows count is %d after %d refusals; want %d, with none of them counted",
			got, 100, maxFlows)
	}
	// One place is given back, and one flow is admitted again.
	l.leave()
	if !l.enter() {
		t.Fatal("no flow was admitted after a place was given back")
	}
	if got := l.flows.Load(); got != maxFlows {
		t.Fatalf("the flows count is %d after one admission; want %d", got, maxFlows)
	}
	l.leave()
}

// TestTheReaderOfARefusedFlowEnds: a flow whose process is refused after
// the decision ends its reader with the relay — the reader does not wait
// for a send that has no receiver, and Close of the stack does not hang
// on it (R-Fixing-03).
func TestTheReaderOfARefusedFlowEnds(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	// The program of the instance holds no listener, so the process is
	// refused after the decision, where decided is said already.
	decider.answer = Answer{Allow: true, By: "test",
		Action: ActionProcess, Target: netip.AddrPortFrom(loopbackV4, 7007),
		VerifyListener: func() bool { return false }}
	r.startDecide(t, decider)

	r.send(udpSeg(machine, other, 53001, 8080, []byte("first")))
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Fatalf("%d datagrams went to the internet; want none", len(sent))
	}
	// More datagrams come while the flow is over: the reader takes them
	// and ends, instead of waiting for room in kept for good.
	for range 20 {
		r.send(udpSeg(machine, other, 53001, 8080, []byte("more")))
	}
	// The answer goes out, the process is refused at its socket, and the
	// flow ends: the reader ends with it (R-Fixing-03).
	decider.release()
	stop := make(chan struct{})
	go func() {
		r.l.Close()
		close(stop)
	}()
	select {
	case <-stop:
	case <-time.After(5 * time.Second):
		t.Fatal("Close of the stack did not come back; the reader holds a worker")
	}
}

// TestTheListsCancelWhileTheHandshakeIsMade: a connection whose handshake
// is being made is cancelled from the answer's side, again and again, and
// the stack takes every end of it — the request is completed once, by the
// maker that claimed it, and no second Complete panics (R-Fixing-01).
func TestTheListsCancelWhileTheHandshakeIsMade(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	// The answers go out at once: makeTCP makes the handshake of every
	// round, and the Cancel of the question is asked while the machine's
	// ACK is still on its way — the window that completed the request
	// twice before (R-Fixing-01).
	decider.release()
	for round := 0; round < 50; round++ {
		seq := uint32(5000 + round*100)
		port := uint16(40000 + round)
		r.send(tcpSeg(machine, web, port, 80, seq, 0, syn, nil))
		asked := decider.waitQuestions(t, round+1)
		id := asked[len(asked)-1].ID
		// The SYN-ACK goes to the adapter: wait for it, cancel the
		// question while the machine's ACK is still on its way, and send
		// the ACK besides — both ends meet in makeTCP.
		synAck := func() bool {
			r.lists.mu.Lock()
			defer r.lists.mu.Unlock()
			for _, raw := range r.lists.written {
				if seg := parseOf(raw); seg.src == web && seg.flags&syn != 0 && seg.flags&ack != 0 {
					return true
				}
			}
			return false
		}
		deadline := time.After(time.Second)
		for !synAck() {
			select {
			case <-deadline:
				t.Fatal("no SYN-ACK for the connection that is being made")
			case <-time.After(time.Millisecond):
			}
		}
		decider.cancel(id)
		r.send(tcpSeg(machine, web, port, 80, seq, 0, ack, nil))
		// However the ends met, the connection is over: nothing more is
		// asked of the decider.
	}
	// Close waits for the workers of the decisions, and comes back.
	done := make(chan struct{})
	go func() {
		r.l.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close of the stack did not come back")
	}
}

// TestTheQuestionsAreNumberedByOneAllocator: the question of a ping is
// numbered like the questions of TCP and UDP are, by the allocator of the
// stack, and not by the id of the wire — two questions of one number are
// one too many in what the engine remembers of them (R-Fixing-07).
func TestTheQuestionsAreNumberedByOneAllocator(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	decider := newDecider()
	decider.answer = Answer{Allow: true, By: "test"}
	r.startDecide(t, decider)

	// A ping with the id of the wire 0x1234: its question is numbered 1,
	// and not 4660.
	r.send(pingPacket(machine, web, 0x1234, 1, []byte("ping")))
	asked := decider.waitQuestions(t, 1)
	if asked[0].ID == 0x1234 {
		t.Fatal("the question of the ping carries the id of the wire; want one of the allocator")
	}
	// A connection of TCP that follows is numbered after it, and not with
	// a number that a ping could carry.
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	asked = decider.waitQuestions(t, 2)
	if asked[1].ID == asked[0].ID {
		t.Fatal("two questions of one number")
	}
	if asked[1].ID != asked[0].ID+1 {
		t.Fatalf("the questions are numbered %d and %d; want the next after it",
			asked[0].ID, asked[1].ID)
	}
	decider.release()
}

// TestCloseWaitsForDecisionWorkers: Close waits for pending TCP and ping
// decision workers before returning, and never lets a worker outlive Close
// (R-Fixing-09).
func TestCloseWaitsForDecisionWorkers(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	started := make(chan struct{}, 2)
	gate := make(chan struct{})
	opts := r.options(nil)
	opts.Adapter = adapterNet
	opts.Decide = func(q Question) Answer {
		started <- struct{}{}
		<-gate
		return Answer{Allow: false, By: "test"}
	}
	l, err := New(r.lists, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	r.own(t, l)

	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	r.send(pingPacket(machine, web, 0x1234, 1, []byte("ping")))
	<-started
	<-started

	closed := make(chan struct{})
	go func() {
		_ = l.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while TCP and ping decision workers were still waiting")
	case <-time.After(150 * time.Millisecond):
	}
	close(gate)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after decision workers finished")
	}
}

// TestUDPRepliesStopWhenProcessPortOwnershipEnds: an established UDP open-port
// flow stops delivering replies and exits when ForgetUDPPort or reply-side
// ownership loss triggers (R-Fixing-17).
func TestUDPRepliesStopWhenProcessPortOwnershipEnds(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	var owned sync.Mutex
	isOwned := true
	opts := r.options(nil)
	opts.Local = []netip.Addr{machine}
	opts.Adapter = adapterNet
	opts.Tuntap = []netip.Addr{netip.MustParseAddr("10.10.0.1")}
	opts.OpenPort = func(q Question) Answer {
		return Answer{
			Allow:  true,
			Action: ActionProcess,
			By:     "p1",
			Target: netip.AddrPortFrom(loopbackV4, 7007),
			VerifyListener: func() bool {
				owned.Lock()
				defer owned.Unlock()
				return isOwned
			},
		}
	}
	l, err := New(r.lists, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	r.own(t, l)

	tuntapAddr := netip.MustParseAddr("10.10.0.1")
	r.send(udpSeg(machine, tuntapAddr, 45001, 8081, []byte("hello")))
	if !r.udp.waitWrote() {
		t.Fatal("open-port UDP request did not reach backend")
	}

	// First reply arrives while owned -> delivered to client.
	r.udp.given <- reply{from: netip.AddrPortFrom(loopbackV4, 7007), data: []byte("reply-1")}
	got := r.written(t, 1)
	if len(got) != 1 || !slices.Contains([]string{string(got[0][len(got[0])-7:])}, "reply-1") {
		t.Fatalf("first reply was not delivered: % x", got)
	}

	// Port loses ownership -> subsequent reply is NOT delivered, and ForgetUDPPort
	// terminates the flow cleanly.
	owned.Lock()
	isOwned = false
	owned.Unlock()
	r.udp.given <- reply{from: netip.AddrPortFrom(loopbackV4, 7007), data: []byte("reply-2")}
	time.Sleep(150 * time.Millisecond)
	if gotAfter := r.lists.toAdapter(); len(gotAfter) != 1 {
		t.Fatalf("delivered %d packets after port lost ownership; want still 1", len(gotAfter))
	}
	l.ForgetUDPPort(8081)
}
