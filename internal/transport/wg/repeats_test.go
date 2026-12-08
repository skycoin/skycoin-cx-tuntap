package wg

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is the clock of a lineRepeats in a test: it goes only when the test
// says so.
type clock struct{ now time.Time }

func (c *clock) at() time.Time { return c.now }

// repeatsWithClock is a lineRepeats with a clock of a test.
func repeatsWithClock() (*lineRepeats, *clock) {
	r := newLineRepeats()
	c := &clock{now: time.Unix(1700000000, 0)}
	r.now = c.at
	return r, c
}

// TestALineThatKeepsComingIsSaidOnceAMinuteAndThenLess: on a hub of R2 the
// line of WireGuard came every 5 seconds, and half of the lines of the log
// were that one (R2-03). Now it is said once in a minute, and then with how
// many times it came. As it kept coming, its next wait is twice as long.
func TestALineThatKeepsComingIsSaidOnceAMinuteAndThenLess(t *testing.T) {
	r, c := repeatsWithClock()
	start := c.now
	if said, came := r.note("no known endpoint for peer"); !said || came != 0 {
		t.Fatalf("the first time: said %v, came %d; want true and 0", said, came)
	}
	// Every 5 seconds, for the minute of its wait.
	for sec := 5; sec < 60; sec += 5 {
		c.now = start.Add(time.Duration(sec) * time.Second)
		if said, _ := r.note("no known endpoint for peer"); said {
			t.Fatalf("the line was said again %d seconds after it was said last",
				sec)
		}
	}
	// At the minute it is said once more, with how many times it came.
	c.now = start.Add(time.Minute)
	if said, came := r.note("no known endpoint for peer"); !said || came != 11 {
		t.Fatalf("a minute after it was said: said %v, came %d; want true and 11",
			said, came)
	}
	// It kept coming, so it is not said again after one more minute.
	c.now = start.Add(2 * time.Minute)
	if said, _ := r.note("no known endpoint for peer"); said {
		t.Fatal("the line was said again after two minutes; its wait is two " +
			"minutes now")
	}
	c.now = start.Add(3 * time.Minute)
	if said, came := r.note("no known endpoint for peer"); !said || came != 1 {
		t.Fatalf("three minutes after the start: said %v, came %d; want true and 1",
			said, came)
	}
}

// TestTheWaitOfALineThatKeepsComingDoublesUpToAnHour: so a line that comes
// for hours is said at most once an hour, and not once every try.
func TestTheWaitOfALineThatKeepsComingDoublesUpToAnHour(t *testing.T) {
	r, c := repeatsWithClock()
	r.note("a")
	for i := 0; i < 8; i++ {
		wait := r.wait
		// It comes in the middle of the wait, and at its end.
		c.now = c.now.Add(wait / 2)
		if said, _ := r.note("a"); said {
			t.Fatalf("the line was said again in the middle of a wait of %v",
				wait)
		}
		c.now = c.now.Add(wait / 2)
		if said, came := r.note("a"); !said || came != 1 {
			t.Fatalf("at the end of a wait of %v: said %v, came %d; want true "+
				"and 1", wait, said, came)
		}
	}
	if r.wait != saidAgainAtMost {
		t.Errorf("after eight waits that doubled, the wait is %v; want %v",
			r.wait, saidAgainAtMost)
	}
}

// TestALineThatWasQuietForItsWholeWaitIsANewLine: when a line is not seen
// for its whole wait, its next coming is that of a new line. So a line that
// comes back hours later is said at once, and not passed over.
func TestALineThatWasQuietForItsWholeWaitIsANewLine(t *testing.T) {
	r, c := repeatsWithClock()
	r.note("a")
	// It kept coming: its wait doubles, to two minutes.
	c.now = c.now.Add(30 * time.Second)
	r.note("a")
	c.now = c.now.Add(90 * time.Second)
	if said, came := r.note("a"); !said || came != 1 || r.wait != 2*time.Minute {
		t.Fatalf("said %v, came %d, wait %v; want true, 1 and 2m0s", said, came,
			r.wait)
	}
	// Then it is not seen for ten minutes.
	c.now = c.now.Add(10 * time.Minute)
	if said, came := r.note("a"); !said || came != 0 || r.wait != saidAgainAfter {
		t.Fatalf("ten minutes later: said %v, came %d, wait %v; want true, 0 "+
			"and %v", said, came, r.wait, saidAgainAfter)
	}
}

// TestALineThatComesAgainAfterAnotherIsSaid: only the line that was said
// last is kept. Two lines that come in turn are both said.
func TestALineThatComesAgainAfterAnotherIsSaid(t *testing.T) {
	r, c := repeatsWithClock()
	r.note("a")
	c.now = c.now.Add(time.Second)
	if said, came := r.note("b"); !said || came != 0 {
		t.Fatalf("another line: said %v, came %d; want true and 0", said, came)
	}
	c.now = c.now.Add(time.Second)
	if said, came := r.note("a"); !said || came != 0 {
		t.Fatalf("the first line again, after another was said: said %v, came "+
			"%d; want true and 0", said, came)
	}
}

// TestLinesFromManyGoroutines: WireGuard logs from its own goroutines. The
// race detector says so when it runs this. Of many lines that come at once,
// one is said.
func TestLinesFromManyGoroutines(t *testing.T) {
	r := newLineRepeats()
	var said atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				if say, _ := r.note("a"); say {
					said.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if said.Load() != 1 {
		t.Errorf("%d of 8000 lines were said; want 1", said.Load())
	}
}

// TestALineOfWireGuardThatComesAgainAndAgainIsSaidNowAndThen: what WireGuard
// logs goes through the logger of the transport, so the line of a hub that
// has a packet for a client it has not heard from is said once in a minute,
// and then with how many times it came (R2-03). Another line is said at
// once. What WireGuard said last is kept as the last error, said or not.
func TestALineOfWireGuardThatComesAgainAndAgainIsSaidNowAndThen(t *testing.T) {
	tt := newTestTransport(t, 0)
	r, c := repeatsWithClock()
	newRepeats = func() *lineRepeats { return r }
	t.Cleanup(func() { newRepeats = newLineRepeats })
	if err := tt.Start(&fakeAdapter{mtu: 1420}); err != nil {
		t.Fatal(err)
	}
	line := "peer(" + keyA + ") - Failed to send handshake initiation: no " +
		"known endpoint for peer"

	// Once every 5 seconds, for a minute: as on a hub of R2.
	for i := 0; i < 12; i++ {
		c.now = c.now.Add(5 * time.Second)
		tt.dev.logger.Errorf("%s", line)
	}
	want := "wireguard: " + line + "\n"
	if got := tt.log.String(); got != want {
		t.Fatalf("twelve lines in a minute gave:\n%s\nwant:\n%s", got, want)
	}

	// A minute after it was said, it comes again.
	c.now = c.now.Add(time.Minute)
	tt.dev.logger.Errorf("%s", line)
	want += "wireguard: " + line + " (and 11 more times since it was said last)\n"
	if got := tt.log.String(); got != want {
		t.Fatalf("after the line came again a minute later:\n%s\nwant:\n%s", got,
			want)
	}

	// Another line is said at once.
	tt.dev.logger.Errorf("%s", "Failed to decode initiation message")
	if got := tt.log.String(); !strings.HasSuffix(got,
		"wireguard: Failed to decode initiation message\n") {
		t.Errorf("another line was not said at once:\n%s", got)
	}

	// The last error is what WireGuard said last: now this line, which is
	// not the one that was said last, and then the same once more.
	tt.dev.logger.Errorf("%s", line)
	tt.dev.logger.Errorf("%s", line)
	if st := tt.Status(); st.Err == nil || st.Err.Error() != line {
		t.Errorf("the last error is %v; want the last line of WireGuard, said "+
			"or not", st.Err)
	}
}
