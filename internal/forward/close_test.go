package forward

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Close of the stack: it waits for every goroutine of the stack, and for
// nobody else (rule C3).

// moments lets a test hold the stack at a moment (Local.atTest): what comes
// to the moment says so on reached, and goes on when the test lets it.
type moments struct {
	want    moment
	reached chan struct{}
	gate    chan struct{}
	times   atomic.Int32
	once    sync.Once
}

func holdAt(t *testing.T, l *Local, want moment) *moments {
	m := &moments{want: want, reached: make(chan struct{}, 16), gate: make(chan struct{})}
	l.atTest = func(now moment) {
		if now != m.want {
			return
		}
		m.times.Add(1)
		m.reached <- struct{}{}
		<-m.gate
	}
	t.Cleanup(m.letGo)
	return m
}

func (m *moments) letGo() { m.once.Do(func() { close(m.gate) }) }

// startHeld makes the stack with the book, holds it at the moment, and
// starts it.
func (r *rig) startHeld(t *testing.T, b *book, want moment) *moments {
	t.Helper()
	l := r.newBook(t, b)
	m := holdAt(t, l, want)
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	return m
}

// stillCloses checks that Close did not come back yet.
func stillCloses(t *testing.T, done <-chan struct{}, why string) {
	t.Helper()
	select {
	case <-done:
		t.Fatalf("Close came back while %s", why)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestCloseWaitsForTheOneThatAsks: the engine is being asked about a
// connection, and nothing else of the stack runs on. Close waits for that
// goroutine alone, of TCP, of UDP and of a ping each (R-Fixing-09).
func TestCloseWaitsForTheOneThatAsks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		packet []byte
	}{
		{"tcp", tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil)},
		{"udp", udpSeg(machine, dns, 53001, 53, []byte("query?"))},
		{"ping", pingPacket(machine, web, 0x1234, 1, []byte("ping"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			asked, gate := make(chan struct{}), make(chan struct{})
			r.startBook(t, newBook(Answer{}), func(o *Options) {
				// This one waits out its own time, whatever Done says.
				o.Decide = func(Question) Answer {
					close(asked)
					<-gate
					return Answer{}
				}
			})
			r.send(tc.packet)
			<-asked
			done := closing(r.l)
			stillCloses(t, done, "the engine was being asked")
			close(gate)
			within(t, "Close after the answer", done)
		})
	}
}

// TestCloseWaitsForAConnectionThatHasNotBegun: the stack took a connection
// of TCP, and the system has not let its goroutine run yet. Close waits for
// it, and it asks nothing when it runs (R-Fixing-09).
func TestCloseWaitsForAConnectionThatHasNotBegun(t *testing.T) {
	r := newRig(t)
	b := newBook(Answer{Allow: true, By: "test"})
	b.release()
	m := r.startHeld(t, b, tcpBegins)
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	<-m.reached
	done := closing(r.l)
	stillCloses(t, done, "a connection was about to begin")
	m.letGo()
	within(t, "Close after the connection began", done)
	if asked := b.questions(); len(asked) != 0 {
		t.Errorf("the engine was asked of %d connections while the stack closed; want none", len(asked))
	}
}

// TestAStackThatClosesTakesNothingNew: a connection of TCP, a flow of UDP
// and a ping come while Close runs, and the adapter still gives packets.
// Each is turned away, and nothing begins for it (R-Fixing-09).
func TestAStackThatClosesTakesNothingNew(t *testing.T) {
	r := newRig(t)
	b := newBook(Answer{Allow: true, By: "test"})
	b.release()
	l := r.newBook(t, b)
	// Close waits for this handshake before it closes anything.
	m := holdAt(t, l, handshakeBegins)
	var began atomic.Int32
	held := l.atTest
	l.atTest = func(now moment) {
		if now == tcpBegins {
			began.Add(1)
		}
		held(now)
	}
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	<-m.reached
	done := closing(l)
	eventually(t, "Close to begin", l.isClosed)
	r.send(tcpSeg(machine, web, 40001, 80, seqOne, 0, syn, nil),
		udpSeg(machine, dns, 53001, 53, []byte("query?")),
		pingPacket(machine, web, 0x1234, 1, []byte("ping")),
		// The adapter gives this one when it is through with those.
		udpSeg(machine, dns, 53002, 53, []byte("query?")))
	stillCloses(t, done, "a handshake was being made")
	m.letGo()
	within(t, "Close", done)
	if got := began.Load(); got != 1 {
		t.Errorf("%d connections of TCP began; want the one from before Close", got)
	}
	if asked := b.questions(); len(asked) != 1 {
		t.Errorf("the engine was asked of %d connections; want the one from before Close", len(asked))
	}
	b.check(t)
}

// TestCloseEndsTheWaitForAnAnswer: the one who answers would think for an
// hour. Close says that nobody waits any more, of TCP, of UDP, of a ping
// and of a port that a program opened (R-Fixing-09).
func TestCloseEndsTheWaitForAnAnswer(t *testing.T) {
	r := newRig(t)
	b := newBook(Answer{Allow: true, By: "test"}) // and it is never released
	tuntap := netip.MustParseAddr("10.10.0.1")
	r.startBook(t, b, func(o *Options) {
		o.Tuntap, o.OpenPort = []netip.Addr{tuntap}, b.decide
	})
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil),
		udpSeg(machine, dns, 53001, 53, []byte("query?")),
		pingPacket(machine, web, 0x1234, 1, []byte("ping")),
		tcpSeg(machine, tuntap, 40001, 8080, seqOne, 0, syn, nil),
		udpSeg(machine, tuntap, 53002, 8081, []byte("query?")))
	b.questionsOf(t, 5)
	closesSoon(t, r.l)
	b.check(t)
}

// TestCloseEndsAHandshakeThatNobodyAnswers: the SYN-ACK went out, and the
// ACK does not come. The stack would send the SYN-ACK again for two minutes
// (R-Fixing-25).
func TestCloseEndsAHandshakeThatNobodyAnswers(t *testing.T) {
	r := newRig(t)
	b := newBook(Answer{Allow: true, By: "test"})
	b.release()
	r.startBook(t, b)
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	r.answerTo(t, 40000, syn|ack)
	closesSoon(t, r.l)
	b.check(t)
}

// TestCloseEndsAHandshakeThatBeginsWithIt: the answer lets the connection go
// on at the moment that Close starts. A handshake that begins after the stack
// ended its connections is ended too, or is not begun (R-Fixing-25).
func TestCloseEndsAHandshakeThatBeginsWithIt(t *testing.T) {
	t.Run("at the same moment", func(t *testing.T) {
		// Who waits for the answer does not go by Done here: the answer
		// comes as it would when it was on its way already.
		r := newRig(t)
		asked, gate := make(chan struct{}), make(chan struct{})
		r.startBook(t, newBook(Answer{}), func(o *Options) {
			o.Decide = func(Question) Answer {
				close(asked)
				<-gate
				return Answer{Allow: true, By: "test"}
			}
		})
		r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
		<-asked
		go close(gate)
		closesSoon(t, r.l)
	})
	t.Run("between the two looks of the stack", func(t *testing.T) {
		// The stack lists its sockets and ends them, and then waits for
		// all that it has. The socket of this handshake comes in between:
		// it is waited for, and nobody ended it.
		r := newRig(t)
		b := newBook(Answer{Allow: true, By: "test"})
		b.release()
		l := r.newBook(t, b)
		m := holdAt(t, l, handshakeBegins)
		late := &endsLate{abort: func() {
			m.letGo()
			eventually(t, "the handshake to have its socket", func() bool {
				return len(l.st.RegisteredEndpoints()) == 2
			})
		}}
		if err := l.st.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber},
			tcp.ProtocolNumber, stack.TransportEndpointID{LocalPort: 9}, late, ports.Flags{}, 0); err != nil {
			t.Fatal(err)
		}
		if err := l.Start(); err != nil {
			t.Fatal(err)
		}
		r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
		<-m.reached
		closesSoon(t, l)
		b.check(t)
	})
	t.Run("counted, and not begun", func(t *testing.T) {
		// Between the look at whether the stack is closed and the
		// handshake: the stack knows of no connection to end.
		r := newRig(t)
		b := newBook(Answer{Allow: true, By: "test"})
		b.release()
		m := r.startHeld(t, b, handshakeBegins)
		r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
		<-m.reached
		done := closing(r.l)
		stillCloses(t, done, "a handshake was about to begin")
		m.letGo()
		within(t, "Close", done)
		b.check(t)
	})
}

// endsLate is a socket of the stack that does what the test says when it is
// ended for the first time. It is nothing else: no packet comes to it.
type endsLate struct {
	stack.TransportEndpoint
	once  sync.Once
	abort func()
}

func (e *endsLate) UniqueID() uint64 { return 0 }
func (e *endsLate) Abort()           { e.once.Do(e.abort) }
func (e *endsLate) Wait()            {}
