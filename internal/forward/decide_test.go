package forward

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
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

// answerTo waits for a segment of TCP that the stack sent to the port of the
// machine, and that has every one of the flags.
func (r *rig) answerTo(t *testing.T, port uint16, flags byte) packet {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, raw := range r.lists.toAdapter() {
			if seg := parseOf(raw); len(raw) > 9 && raw[9] == 6 && seg.dstPort == port && seg.flags&flags == flags {
				return seg
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no segment with the flags %#x came to port %d", flags, port)
		}
		time.Sleep(time.Millisecond)
	}
}

// overTo waits until the stack said to the port of the machine that the
// connection is over: with a reset, or with the end of what it sends.
func (r *rig) overTo(t *testing.T, port uint16) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, raw := range r.lists.toAdapter() {
			if seg := parseOf(raw); len(raw) > 9 && raw[9] == 6 && seg.dstPort == port && seg.flags&(rst|fin) != 0 {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the connection of port %d did not end", port)
		}
		time.Sleep(time.Millisecond)
	}
}

// nothingHeld waits until the stack holds no address for the moment.
func (r *rig) nothingHeld(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.l.mu.Lock()
		held := len(r.l.held)
		r.l.mu.Unlock()
		if held == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stack still holds %d addresses for connections that ended", held)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestTheListsCancelWhileTheHandshakeIsMade: a connection is cancelled by
// the one who decided while its handshake is being made. The request has one
// maker, who completes it once; the stack panics on a second time
// (R-Fixing-01). However the two ends meet, the connection ends, the engine
// is told once, and nothing is dialed for what was cancelled before it was
// made.
func TestTheListsCancelWhileTheHandshakeIsMade(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	b := newBook(Answer{Allow: true, By: "test"})
	b.release()
	r.startBook(t, b)

	const each = 10
	for round := range 3 * each {
		// Each round has ports of its own, at both ends: nothing of another
		// round is taken for it.
		from, to, seq := uint16(40000+round), uint16(80+round), uint32(5000+round*100)
		r.send(tcpSeg(machine, web, from, to, seq, 0, syn, nil))
		synAck := r.answerTo(t, from, syn|ack)
		if synAck.ack != seq+1 {
			t.Fatalf("round %d: the SYN-ACK acknowledges %d; want %d", round, synAck.ack, seq+1)
		}
		asked := b.questionFrom(t, from)
		made := tcpSeg(machine, web, from, to, seq+1, synAck.seq+1, ack, nil)
		dialed := func() bool {
			return slices.Contains(r.dialed(), netip.AddrPortFrom(web, to))
		}
		switch round % 3 {
		case 0:
			// Cancelled, and then made: the handshake goes on under the
			// maker, who finds that it was cancelled.
			asked.Cancel()
			r.send(made)
			r.overTo(t, from)
			b.waitEnded(t, asked.ID)
			if dialed() {
				t.Errorf("round %d: the internet was dialed for a connection that was cancelled", round)
			}
		case 1:
			// Made, and then cancelled.
			r.send(made)
			eventually(t, "the internet to be dialed", dialed)
			asked.Cancel()
			r.overTo(t, from)
		case 2:
			// Both at the same moment.
			cancelled := make(chan struct{})
			go func() {
				defer close(cancelled)
				asked.Cancel()
			}()
			r.send(made)
			<-cancelled
			r.overTo(t, from)
		}
		b.waitEnded(t, asked.ID)
	}
	r.nothingHeld(t)
	closesSoon(t, r.l)
	b.check(t)
}

// TestACancelBeforeTheClaimReleasesTheAddress: the connection is cancelled
// between the last look at that and the moment the maker takes the request.
// The address of its destination is the stack's no more after it
// (R-Fixing-21).
func TestACancelBeforeTheClaimReleasesTheAddress(t *testing.T) {
	t.Run("accept", func(t *testing.T) {
		r := newRig(t)
		r.lists = &lists{Device: r.adapt}
		b := newBook(Answer{Allow: true, By: "test"})
		r.startBook(t, b, func(o *Options) {
			// The addresses of the machine are asked for again between
			// the answer and the handshake (forbidden): the connection is
			// cancelled there.
			own := o.Own
			o.Own = func() ([]netip.Addr, error) {
				if asked := b.questions(); len(asked) > 0 {
					asked[0].Cancel()
				}
				return own()
			}
		})
		r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
		b.questionFrom(t, 40000)
		r.l.mu.Lock()
		r.l.ownAt = time.Time{}
		r.l.mu.Unlock()
		b.release()
		r.answerTo(t, 40000, rst)
		b.waitEnded(t, b.questions()[0].ID)
		r.nothingHeld(t)
	})
	t.Run("process", func(t *testing.T) {
		r := newRig(t)
		r.lists = &lists{Device: r.adapt}
		yes := func() bool { return true }
		b := newBook(Answer{})
		b.answer = Answer{Allow: true, By: "test", Action: ActionProcess,
			Target: netip.AddrPortFrom(loopbackV4, 7007), VerifyListener: yes,
			VerifyTCPPeer: func(uint16) bool { return true },
			// The program is told right before the handshake.
			OnProcess: func(uint16) { b.questions()[0].Cancel() }}
		b.release()
		r.startBook(t, b, func(o *Options) {
			o.Dial = func(context.Context, string, netip.AddrPort) (net.Conn, error) {
				here, there := net.Pipe()
				t.Cleanup(func() { there.Close() })
				return portedConn{here}, nil
			}
		})
		r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
		r.answerTo(t, 40000, rst)
		b.waitEnded(t, b.questionFrom(t, 40000).ID)
		r.nothingHeld(t)
	})
}

// portedConn is a connection of a test with a port of its own.
type portedConn struct{ net.Conn }

func (portedConn) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5007} }

// TestAnAddressThatCouldNotBeHeldIsNotCounted: the stack could not take the
// address, so nobody releases it. The next connection to it tries again, and
// is made.
func TestAnAddressThatCouldNotBeHeldIsNotCounted(t *testing.T) {
	r := makeLocalRig(t, nil)
	// The address is on the stack already, and so it cannot be added.
	address := tcpip.AddrFromSlice(web.AsSlice())
	if err := r.l.st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: address.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	r.answerTo(t, 40000, rst)
	r.nothingHeld(t)
	if err := r.l.st.RemoveAddress(nicID, address); err != nil {
		t.Fatal(err)
	}
	r.send(tcpSeg(machine, web, 40001, 80, seqOne, 0, syn, nil))
	r.answerTo(t, 40001, syn|ack)
}

// TestAFullStackCountsNothingOfWhatItRefuses: connections of TCP and flows
// of UDP come while every place is taken. They are refused and take none,
// and a place that is given back is one for the next (R-Fixing-06).
func TestAFullStackCountsNothingOfWhatItRefuses(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.l.flows.Store(maxFlows)
	for n := range uint16(20) {
		r.send(tcpSeg(machine, web, 40000+n, 80, seqOne, 0, syn, nil))
		r.answerTo(t, 40000+n, rst)
		r.send(udpSeg(machine, dns, 53000+n, 53, []byte("query?")))
	}
	// What came after the last datagram was taken after it.
	r.send(tcpSeg(machine, web, 40100, 80, seqOne, 0, syn, nil))
	r.answerTo(t, 40100, rst)
	if got := r.l.flows.Load(); got != maxFlows {
		t.Fatalf("%d places are taken after the refusals; want the %d that were", got, maxFlows)
	}
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Fatalf("%d datagrams went on from a stack that is full", len(sent))
	}

	// One place comes free, and the next one gets it: of TCP, and of UDP.
	r.l.leave()
	r.send(tcpSeg(machine, web, 40200, 80, seqOne, 0, syn, nil))
	r.answerTo(t, 40200, syn|ack)
	if got := r.l.flows.Load(); got != maxFlows {
		t.Fatalf("%d places are taken; want all %d", got, maxFlows)
	}
	r.send(tcpSeg(machine, web, 40201, 80, seqOne, 0, syn, nil))
	r.answerTo(t, 40201, rst)
	r.l.leave()
	r.send(udpSeg(machine, dns, 53100, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatal("the datagram that found a place did not go on")
	}
	if got := r.l.flows.Load(); got != maxFlows {
		t.Fatalf("%d places are taken; want all %d", got, maxFlows)
	}
}

// TestAPingHasOneNumber: the question of a ping is numbered by the allocator
// that numbers those of TCP and of UDP, and not by the id of the wire
// (R-Fixing-07). The end is of the same number as the question, it is said
// once, and after the answer: whatever became of the ping, and also of one
// beyond the pings that may wait (R-Fixing-20).
func TestAPingHasOneNumber(t *testing.T) {
	const wire = 0x1234
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	// old makes every ping one that asked nothing for the whole time, and
	// another ping then finds them so.
	old := func(r *rig) {
		r.l.mu.Lock()
		for _, flow := range r.l.echo.flows {
			flow.at = flow.at.Add(-2 * echoIdle)
		}
		r.l.mu.Unlock()
		r.send(pingPacket(machine, dns, 0x4321, 1, payload))
	}
	for _, tc := range []struct {
		name   string
		answer Answer
		// pings is how many are sent, with ids of the wire from wire on.
		pings int
		// then ends the first of them; it answers the questions too.
		then func(t *testing.T, r *rig, b *book, first Question)
		// ended says that the end is there before Close.
		ended bool
	}{
		{"it goes on until Close", Answer{Allow: true}, 1,
			func(t *testing.T, r *rig, b *book, _ Question) {
				b.release()
				if !r.raw.waitSent(1) {
					t.Fatal("the ping was not sent on")
				}
			}, false},
		{"it is blocked", Answer{}, 1,
			func(_ *testing.T, _ *rig, b *book, _ Question) { b.release() }, true},
		{"it is cancelled while its question waits", Answer{Allow: true}, 1,
			func(_ *testing.T, _ *rig, b *book, first Question) { first.Cancel(); b.release() }, true},
		{"it is cancelled after it went on", Answer{Allow: true}, 1,
			func(t *testing.T, r *rig, b *book, first Question) {
				b.release()
				if !r.raw.waitSent(1) {
					t.Fatal("the ping was not sent on")
				}
				first.Cancel()
			}, true},
		{"it ran out", Answer{Allow: true}, 1,
			func(t *testing.T, r *rig, b *book, _ Question) {
				b.release()
				if !r.raw.waitSent(1) {
					t.Fatal("the ping was not sent on")
				}
				old(r)
			}, true},
		{"it ran out while its question waits", Answer{Allow: true}, 1,
			func(t *testing.T, r *rig, b *book, _ Question) {
				old(r)
				b.questionsOf(t, 2)
				b.release()
			}, true},
		{"it is beyond the limit, and goes on", Answer{Allow: true}, maxWaitingEcho + 1,
			func(_ *testing.T, _ *rig, b *book, _ Question) { b.release() }, false},
		{"it is beyond the limit, and is blocked", Answer{}, maxWaitingEcho + 1,
			func(_ *testing.T, _ *rig, b *book, _ Question) { b.release() }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.lists = &lists{Device: r.adapt}
			b := newBook(tc.answer)
			r.startBook(t, b)
			for n := range tc.pings {
				r.send(pingPacket(machine, web, uint16(wire+n), 1, payload))
			}
			asked := b.questionsOf(t, tc.pings)
			bounded := 0
			for _, q := range asked {
				if q.Bounded {
					bounded++
				}
				// The numbers are those of the allocator, from 1 on.
				if q.ID == 0 || q.ID > uint64(tc.pings) {
					t.Errorf("a ping has the number %d; want one from 1 to %d", q.ID, tc.pings)
				}
			}
			if want := max(0, tc.pings-maxWaitingEcho); bounded != want {
				t.Errorf("%d questions were bounded; want %d", bounded, want)
			}
			tc.then(t, r, b, asked[0])
			if tc.ended {
				b.waitEnded(t, asked[0].ID)
			}
			closesSoon(t, r.l)
			b.check(t)
		})
	}
}

// TestTheQuestionsOfEveryKindHaveOneRowOfNumbers: a ping, a connection of
// TCP and a flow of UDP at the same time (R-Fixing-07).
func TestTheQuestionsOfEveryKindHaveOneRowOfNumbers(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	b := newBook(Answer{Allow: true, By: "test"})
	r.startBook(t, b)
	r.send(pingPacket(machine, web, 1, 1, []byte("ping")))
	b.questionsOf(t, 1)
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	b.questionsOf(t, 2)
	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	for n, q := range b.questionsOf(t, 3) {
		if q.ID != uint64(n+1) {
			t.Errorf("question %d, of protocol %d, has the number %d", n+1, q.Proto, q.ID)
		}
	}
	b.release()
	closesSoon(t, r.l)
	b.check(t)
}
