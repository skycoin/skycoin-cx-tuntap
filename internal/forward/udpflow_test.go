package forward

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// waitingUDP is the socket of a flow whose writes wait until the test lets them
// go or the socket is closed, as the ones of a system do that has no room. It
// writes down every write that began, also one after the close.
type waitingUDP struct {
	fakeUDP
	began chan string
	gate  chan struct{}
	// ends is what the write gives that the close found waiting: an error,
	// or nil for one that the system took at the last moment.
	ends error

	inside sync.Mutex // held while a write is made
}

func newWaitingUDP() *waitingUDP {
	return &waitingUDP{fakeUDP: fakeUDP{given: make(chan reply, 16), closed: make(chan struct{})},
		began: make(chan string, 64), gate: make(chan struct{})}
}

func (s *waitingUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	s.inside.Lock()
	defer s.inside.Unlock()
	s.began <- string(b)
	select {
	case <-s.gate:
	case <-s.closed:
		// The system is not through with the datagram at once.
		time.Sleep(10 * time.Millisecond)
		if s.ends != nil {
			return 0, s.ends
		}
	}
	return len(b), nil
}

// waitsInTheStack is how long the first datagram is that the flow's reader
// has not taken yet, and 0 when there is none. A test whose datagrams each
// have a length of their own knows by it how far the reader is.
func waitsInTheStack(l *Local) int {
	for _, one := range l.st.RegisteredEndpoints() {
		ep, ok := one.(tcpip.Endpoint)
		if !ok {
			continue
		}
		if info, ok := ep.Info().(*stack.TransportEndpointInfo); !ok || info.TransProto != udp.ProtocolNumber {
			continue
		}
		if n, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption); err == nil {
			return n
		}
	}
	return 0
}

// fillReader sends datagrams with the lengths from first on, until the reader
// of the flow has one in its hand that it can give to nobody: kept is full,
// and held of them are with the relay.
func (r *rig) fillReader(t *testing.T, to netip.AddrPort, first, held int) {
	t.Helper()
	// What the relay holds, what kept takes, and the one in the hand of the
	// reader: the next one waits in the stack.
	// That one is the last: one more would begin a new flow when this one is
	// over.
	waits := held + keptDatagrams + 2
	for n := first; n <= waits; n++ {
		r.send(udpSeg(machine, to.Addr(), 53001, to.Port(), make([]byte, n)))
	}
	eventually(t, "the reader of the flow to have no room", func() bool {
		return waitsInTheStack(r.l) == waits
	})
}

// TestTheReaderOfAFlowEndsWithTheRelay: the reader of a flow has a datagram
// in its hand that nobody takes any more. It ends with the relay, when the
// relay ends early and when the stack is closed (R-Fixing-03).
func TestTheReaderOfAFlowEndsWithTheRelay(t *testing.T) {
	t.Run("the relay ends before it takes anything", func(t *testing.T) {
		// The port is not the program's when the relay looks again. The
		// flow is decided then, and the relay takes nothing.
		r := newRig(t)
		to := netip.AddrPortFrom(dns, 53)
		b := newBook(Answer{})
		looks, filled := make(chan struct{}), make(chan struct{})
		b.answer = Answer{Allow: true, By: "test", Action: ActionProcess,
			Target: netip.AddrPortFrom(loopbackV4, 7007),
			VerifyListener: func() bool {
				close(looks)
				<-filled
				return false
			}}
		b.release()
		r.startBook(t, b)
		r.send(udpSeg(machine, to.Addr(), 53001, to.Port(), make([]byte, 1)))
		<-looks
		r.fillReader(t, to, 2, 0)
		close(filled)
		// The flow ends by itself, without the Close of the stack.
		b.waitEnded(t, 1)
		eventually(t, "the place of the flow to be given back", func() bool { return r.l.flows.Load() == 0 })
		closesSoon(t, r.l)
	})
	t.Run("the stack is closed", func(t *testing.T) {
		r := newRig(t)
		to := netip.AddrPortFrom(dns, 53)
		b := newBook(Answer{Allow: true, By: "test"})
		b.release()
		slow := newWaitingUDP()
		slow.ends = net.ErrClosed // the relay takes nothing after it
		r.startBook(t, b, func(o *Options) {
			o.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) { return slow, nil }
		})
		r.send(udpSeg(machine, to.Addr(), 53001, to.Port(), make([]byte, 1)))
		<-slow.began // the relay sends the first one, and is not through
		r.fillReader(t, to, 2, 1)
		closesSoon(t, r.l)
	})
}

// TestNothingIsSentAfterACancel: the lists close a flow while its first
// datagrams go on. When Cancel came back, none is being sent, and what the
// flow had kept is not sent (R-Fixing-05).
func TestNothingIsSentAfterACancel(t *testing.T) {
	r := newRig(t)
	b := newBook(Answer{Allow: true, By: "test"})
	slow := newWaitingUDP()
	r.startBook(t, b, func(o *Options) {
		o.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) { return slow, nil }
	})
	r.send(udpSeg(machine, dns, 53001, 53, []byte("one")))
	asked := b.questionFrom(t, 53001)
	for _, data := range []string{"two", "three", "four"} {
		r.send(udpSeg(machine, dns, 53001, 53, []byte(data)))
	}
	// All four came to the flow, and none waits in the stack. One that came
	// after the cancel would begin a flow of its own, with its own question.
	eventually(t, "the flow to keep its datagrams", func() bool {
		return r.l.st.Stats().UDP.PacketsReceived.Value() == 4 && waitsInTheStack(r.l) == 0
	})
	b.release()
	if got := <-slow.began; got != "one" {
		t.Fatalf("the flow began with %q; want its first datagram", got)
	}
	asked.Cancel()
	if !slow.inside.TryLock() {
		t.Error("Cancel came back while a datagram was being sent")
	} else {
		slow.inside.Unlock()
	}
	b.waitEnded(t, asked.ID)
	closesSoon(t, r.l)
	select {
	case got := <-slow.began:
		t.Errorf("%q was sent after the flow was cancelled", got)
	default:
	}
	if said := r.logged(); len(said) != 0 {
		t.Errorf("the end of a flow that was cancelled was said as an error: %v", said)
	}
}

// failingUDP is the socket of a flow that fails where the test says.
type failingUDP struct {
	fakeUDP
	write, read, shut error
}

func (f *failingUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	if f.write != nil {
		return 0, f.write
	}
	return f.fakeUDP.WriteTo(b, addr)
}

func (f *failingUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	if f.read != nil {
		return 0, nil, f.read
	}
	return f.fakeUDP.ReadFrom(b)
}

func (f *failingUDP) Close() error {
	f.fakeUDP.Close()
	return f.shut
}

// TestAFlowOfUDPSaysWhatWentWrong: every read, write and close of a flow
// that fails by itself is said, with the two ends of the flow
// (R-Fixing-14).
func TestAFlowOfUDPSaysWhatWentWrong(t *testing.T) {
	errSystem := errors.New("the system says no")
	for _, tc := range []struct {
		name              string
		write, read, shut error // of the socket
		// then makes it fail, when the socket does not by itself.
		then func(r *rig, s *failingUDP, q func() Question)
		says string
	}{
		{"a datagram cannot be sent on", errSystem, nil, nil, nil,
			"sending a datagram on: the system says no"},
		{"what comes back cannot be read", nil, errSystem, nil, nil,
			"reading what comes back: the system says no"},
		{"what came back cannot be given to the program", nil, nil, nil,
			func(_ *rig, s *failingUDP, _ func() Question) {
				// Longer than a datagram may be. The buffer of the relay
				// grows at each, from udpLeast to udpMost (datagrams).
				for n := udpLeast; n <= udpMost; n *= 2 {
					s.given <- reply{from: netip.AddrPortFrom(dns, 53), data: make([]byte, udpMost)}
				}
			}, "giving the program what came back: "},
		{"the end of the program fails", nil, nil, nil,
			func(r *rig, _ *failingUDP, _ func() Question) {
				for _, ep := range r.l.st.RegisteredEndpoints() {
					ep.Abort()
				}
			}, "reading what the program sends: "},
		{"the socket cannot be closed", nil, nil, errSystem,
			func(_ *rig, _ *failingUDP, q func() Question) { q().Cancel() },
			"closing the socket: the system says no"},
	} {
		for _, decides := range []bool{true, false} {
			name := tc.name
			if !decides {
				if tc.shut != nil {
					continue // nothing ends this flow from outside
				}
				name += ", and nobody decides"
			}
			t.Run(name, func(t *testing.T) {
				r := newRig(t)
				b := newBook(Answer{Allow: true, By: "test"})
				b.release()
				socket := &failingUDP{write: tc.write, read: tc.read, shut: tc.shut,
					fakeUDP: fakeUDP{given: make(chan reply, 1), closed: make(chan struct{})}}
				r.startBook(t, b, func(o *Options) {
					o.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) {
						return socket, nil
					}
					if !decides {
						o.Decide = nil
					}
				})
				r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
				if tc.then != nil {
					if !socket.waitWrote() {
						t.Fatal("the datagram was not sent on")
					}
					tc.then(r, socket, func() Question { return b.questionFrom(t, 53001) })
				}
				want := "forward: the flow of UDP from 10.10.0.2:53001 to 198.51.100.53:53: " + tc.says
				eventually(t, "the error to be said", func() bool {
					return strings.Contains(strings.Join(r.logged(), "\n"), want)
				})
				eventually(t, "the flow to end", func() bool { return r.l.flows.Load() == 0 })
				if said := r.logged(); len(said) != 1 {
					t.Errorf("the log says %v; want the one error", said)
				}
			})
		}
	}
}

// TestAnOpeningOfAPortEndsItsFlows: ForgetUDPPort ends the flows that came to
// the port by that opening, with no datagram of either side, and no others
// (R-Fixing-17, R-Fixing-22).
func TestAnOpeningOfAPortEndsItsFlows(t *testing.T) {
	r := newRig(t)
	b := newBook(Answer{})
	b.release()
	tuntap := netip.MustParseAddr("10.10.0.1")
	opening := uint64(1)
	r.startBook(t, b, func(o *Options) {
		o.Tuntap = []netip.Addr{tuntap}
		o.OpenPort = func(q Question) Answer {
			b.decide(q)
			return Answer{Allow: true, Action: ActionProcess, By: "one", Opening: opening,
				Target:         netip.AddrPortFrom(loopbackV4, 7007),
				VerifyListener: func() bool { return true }}
		}
		o.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) {
			return &fakeUDP{given: make(chan reply, 1), closed: make(chan struct{})}, nil
		}
	})
	remembered := func(id uint64) int {
		r.l.openPortMu.Lock()
		defer r.l.openPortMu.Unlock()
		return len(r.l.openPortFlows[id])
	}
	// Two flows by the first opening of the port, and one by the next.
	r.send(udpSeg(machine, tuntap, 45001, 8081, []byte("hello")),
		udpSeg(machine, tuntap, 45002, 8081, []byte("hello")))
	eventually(t, "the flows of the first opening", func() bool { return remembered(1) == 2 })
	opening = 2
	r.send(udpSeg(machine, tuntap, 45003, 8081, []byte("hello")))
	eventually(t, "the flow of the next opening", func() bool { return remembered(2) == 1 })

	r.l.ForgetUDPPort(1)
	b.waitEnded(t, b.questionFrom(t, 45001).ID)
	b.waitEnded(t, b.questionFrom(t, 45002).ID)
	eventually(t, "the places of the two flows to be given back", func() bool { return r.l.flows.Load() == 1 })
	if got := remembered(2); got != 1 {
		t.Errorf("%d flows of the next opening are left; want the one", got)
	}
	r.l.ForgetUDPPort(1) // a second time is nothing
	closesSoon(t, r.l)
	b.check(t)
}

// ownerAsks is a port of a CX program in a test: whose it is, as the two
// checks of an answer say (Answer.VerifyListener, Answer.VerifyDatagram), and
// how often each was asked.
type ownerAsks struct {
	mu                 sync.Mutex
	listener, owned    bool // what the two checks say
	listens, datagrams int  // how often they were asked
}

func (o *ownerAsks) verifyListener() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.listens++
	return o.listener
}

func (o *ownerAsks) verifyDatagram() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.datagrams++
	return o.owned
}

// say changes what the two checks say from now on.
func (o *ownerAsks) say(listener, datagram bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.listener, o.owned = listener, datagram
}

func (o *ownerAsks) asked() (listens, datagrams int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.listens, o.datagrams
}

// TestThePortIsLookedAtAgainOnceTheSocketIsMade: the port changes its owner
// between the first check of a flow and its socket. The second check finds
// it, and no datagram goes to whoever has the port now. The check for each
// datagram says yes here: it does not stand in for the second one, for it may
// remember what was so a moment before.
func TestThePortIsLookedAtAgainOnceTheSocketIsMade(t *testing.T) {
	r := newRig(t)
	owner := &ownerAsks{listener: true, owned: true}
	b := newBook(Answer{Allow: true, Action: ActionProcess, By: "one",
		Target:         netip.AddrPortFrom(loopbackV4, 7007),
		VerifyListener: owner.verifyListener, VerifyDatagram: owner.verifyDatagram})
	b.release()
	r.startBook(t, b, func(o *Options) {
		listen := o.ListenPacket
		o.ListenPacket = func(network string, at *net.UDPAddr, to netip.Addr) (net.PacketConn, error) {
			if listens, _ := owner.asked(); listens != 1 {
				t.Errorf("the port was looked at %d times before the socket was made; want once", listens)
			}
			owner.say(false, true)
			return listen(network, at, to)
		}
	})
	r.send(udpSeg(machine, web, 45001, 8081, []byte("hello")))
	b.waitEnded(t, 1)
	closesSoon(t, r.l)
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Errorf("%q went to a port that is not the program's", sent)
	}
	if listens, datagrams := owner.asked(); listens != 2 || datagrams != 0 {
		t.Errorf("the port was looked at %d times for the flow and %d times for a datagram; want 2 and 0",
			listens, datagrams)
	}
	if said := r.logged(); len(said) != 0 {
		t.Errorf("the log says %v; want nothing", said)
	}
}

// TestADatagramGoesOnOnlyWhileThePortIsTheProgramsOwn: whose port it is is
// asked for every datagram that goes to the program, also when the program
// answers nothing. The one after the port changed its owner is not sent, and
// the flow ends. An answer without a check for the datagrams is asked the
// other one each time.
func TestADatagramGoesOnOnlyWhileThePortIsTheProgramsOwn(t *testing.T) {
	for _, own := range []bool{true, false} {
		name := "by the check for a datagram"
		if !own {
			name = "by the check for a flow"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			owner := &ownerAsks{listener: true, owned: true}
			answer := Answer{Allow: true, Action: ActionProcess, By: "one",
				Target: netip.AddrPortFrom(loopbackV4, 7007), VerifyListener: owner.verifyListener}
			if own {
				answer.VerifyDatagram = owner.verifyDatagram
			}
			b := newBook(answer)
			b.release()
			r.startBook(t, b)
			for n, data := range []string{"one", "two", "three"} {
				r.send(udpSeg(machine, web, 45001, 8081, []byte(data)))
				eventually(t, "the datagram to reach the program", func() bool {
					sent, _ := r.udp.wrote()
					return len(sent) == n+1
				})
			}
			want := [2]int{2, 3} // the two of the flow, and one for each datagram
			if !own {
				want = [2]int{5, 0}
			}
			if listens, datagrams := owner.asked(); listens != want[0] || datagrams != want[1] {
				t.Errorf("the port was looked at %d times for the flow and %d times for a datagram; want %v",
					listens, datagrams, want)
			}
			// The check that is not asked goes on to say yes.
			owner.say(own, !own)
			r.send(udpSeg(machine, web, 45001, 8081, []byte("four")))
			b.waitEnded(t, 1)
			closesSoon(t, r.l)
			if sent, _ := r.udp.wrote(); len(sent) != 3 {
				t.Errorf("to the port went %q; want the three from before", sent)
			}
			if said := r.logged(); len(said) != 0 {
				t.Errorf("the log says %v; want nothing", said)
			}
		})
	}
}

// TestRepliesStopWhenThePortIsNotTheProgramsAnyMore: the port changed its
// owner, and nobody said so. The next reply finds it, is not given to the
// program of the machine, and ends the flow (R-Fixing-17).
func TestRepliesStopWhenThePortIsNotTheProgramsAnyMore(t *testing.T) {
	r := newRig(t)
	own := netip.AddrPortFrom(loopbackV4, 7007)
	owner := &ownerAsks{listener: true, owned: true}
	b := newBook(Answer{Allow: true, Action: ActionProcess, By: "one", Target: own,
		VerifyListener: owner.verifyListener, VerifyDatagram: owner.verifyDatagram})
	b.release()
	r.startBook(t, b)
	r.send(udpSeg(machine, web, 45001, 8081, []byte("hello")))
	if !r.udp.waitWrote() {
		t.Fatal("the datagram did not reach the program")
	}
	r.udp.given <- reply{from: own, data: []byte("reply-1")}
	if got := parse(t, r.written(t, 1)[0]); string(got.payload) != "reply-1" {
		t.Fatalf("the reply is %q; want reply-1", got.payload)
	}
	// The two of the flow, and one for the datagram and one for the reply.
	if listens, datagrams := owner.asked(); listens != 2 || datagrams != 2 {
		t.Errorf("the port was looked at %d times for the flow and %d times for a datagram; want 2 and 2",
			listens, datagrams)
	}
	owner.say(true, false)
	r.udp.given <- reply{from: own, data: []byte("reply-2")}
	b.waitEnded(t, 1)
	closesSoon(t, r.l)
	if got := r.lists.toAdapter(); len(got) != 1 {
		t.Errorf("%d replies were given to the program of the machine; want the one from before", len(got))
	}
	if said := r.logged(); len(said) != 0 {
		t.Errorf("the log says %v; want nothing", said)
	}
}
