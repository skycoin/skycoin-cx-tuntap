package forward

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// What the engine is asked and told, as a test writes it down: every
// question, its answer and its end, in the order in which they came. The
// engine keeps a connection by the number of its question from the answer to
// the end, so the three must have one number and come in this order.

// book is Decide, OpenPort and Ended of the stack in a test. The answers
// wait until the test releases them, or until the stack waits for them no
// more (Question.Done), as the engine does.
type book struct {
	answer Answer
	hold   chan struct{}
	once   sync.Once

	mu    sync.Mutex
	asked []Question
	lines []bookLine
}

type bookLine struct {
	what string // asked, answered, ended
	id   uint64
}

func newBook(answer Answer) *book { return &book{answer: answer, hold: make(chan struct{})} }

func (b *book) write(what string, id uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = append(b.lines, bookLine{what, id})
}

func (b *book) decide(q Question) Answer {
	b.mu.Lock()
	b.asked = append(b.asked, q)
	b.lines = append(b.lines, bookLine{"asked", q.ID})
	b.mu.Unlock()
	defer b.write("answered", q.ID)
	if q.Bounded {
		return b.answer
	}
	select {
	case <-b.hold:
		return b.answer
	case <-q.Done:
		return Answer{}
	}
}

func (b *book) ended(q Question) { b.write("ended", q.ID) }

// release answers every question that waits, and all that come after.
func (b *book) release() { b.once.Do(func() { close(b.hold) }) }

func (b *book) questions() []Question {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.asked)
}

// questionsOf waits for n questions, and gives them.
func (b *book) questionsOf(t *testing.T, n int) []Question {
	t.Helper()
	eventually(t, "the questions to be asked", func() bool { return len(b.questions()) >= n })
	return b.questions()
}

// questionFrom waits for the question of the connection from the port.
func (b *book) questionFrom(t *testing.T, port uint16) (asked Question) {
	t.Helper()
	eventually(t, "the question to be asked", func() bool {
		for _, q := range b.questions() {
			if q.SrcPort == port {
				asked = q
				return true
			}
		}
		return false
	})
	return asked
}

// waitEnded waits until the end of the question was said.
func (b *book) waitEnded(t *testing.T, id uint64) {
	t.Helper()
	eventually(t, "the end of the connection to be said", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return slices.Contains(b.lines, bookLine{"ended", id})
	})
}

// check checks the whole book, after Close of the stack: every question has
// a number of its own, one answer, and one end after it; and nothing was
// said to have ended that was not asked.
func (b *book) check(t *testing.T) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	said := map[uint64][]string{}
	for _, line := range b.lines {
		said[line.id] = append(said[line.id], line.what)
	}
	for id, words := range said {
		if !slices.Equal(words, []string{"asked", "answered", "ended"}) {
			t.Errorf("of the connection %d the engine was told %v; want asked, answered, ended", id, words)
		}
	}
}

// startBook makes the stack behind the adapter with the book, and starts it.
func (r *rig) startBook(t *testing.T, b *book, change ...func(*Options)) {
	t.Helper()
	l := r.newBook(t, b, change...)
	if err := l.Start(); err != nil {
		t.Fatalf("starting the stack behind the adapter: %v", err)
	}
}

// newBook makes the stack and does not start it: a test puts what it needs
// in it first.
func (r *rig) newBook(t *testing.T, b *book, change ...func(*Options)) *Local {
	t.Helper()
	if r.lists == nil {
		r.lists = &lists{Device: r.adapt}
	}
	o := r.options(nil)
	o.Local, o.Adapter = []netip.Addr{machine}, adapterNet
	o.Decide, o.Ended = b.decide, b.ended
	for _, one := range change {
		one(&o)
	}
	l, err := New(r.lists, o)
	if err != nil {
		t.Fatalf("making the stack behind the adapter: %v", err)
	}
	r.own(t, l)
	return l
}

// eventually waits until holds is true.
func eventually(t *testing.T, what string, holds func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !holds() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s for five seconds", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// closesSoon closes the stack, and fails the test when that takes long: the
// longest wait of the stack for another is two minutes, and Close waits for
// nobody.
func closesSoon(t *testing.T, l *Local) {
	t.Helper()
	within(t, "Close of the stack", closing(l))
}

// closing closes the stack in a goroutine, and gives what is closed when
// Close came back.
func closing(l *Local) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Close() // own says what it gave, at the end of the test
	}()
	return done
}

// within fails the test when done is not closed in five seconds.
func within(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not come back in five seconds", what)
	}
}
