package wg

import (
	"sync"
	"time"
)

// How long the transport waits before it says a line of WireGuard again that
// keeps coming. Each time the line is still coming when its wait is over,
// the wait doubles, up to saidAgainAtMost.
const (
	saidAgainAfter  = time.Minute
	saidAgainAtMost = time.Hour
)

// newRepeats makes what says whether a line of WireGuard is logged (see
// lineRepeats). A test replaces it, for a clock of its own.
var newRepeats = newLineRepeats

// lineRepeats says whether a line that WireGuard logs again and again is to
// be logged now (see logger).
//
// WireGuard logs some lines once per try. A hub that has a packet for a
// client it has not heard from tries every 5 seconds to begin a handshake,
// and logs "Failed to send handshake initiation: no known endpoint for
// peer" each time. On a machine of R2, half of the lines of the hub's log
// were that one (R2-03). So a line that comes again while its wait is not
// over is passed over and counted. When the wait is over, it is said once
// more, with how many times it came.
//
// Only the line that was said last is kept. A line that comes again after
// another one was said is said too.
//
// It is safe for use from more than one goroutine: WireGuard logs from its
// own.
type lineRepeats struct {
	mu   sync.Mutex
	now  func() time.Time
	wait time.Duration // how long the last line that was said is not said again
	last string        // the line that was said last
	at   time.Time     // when it was said
	n    int           // how many times it came since, without being said
}

func newLineRepeats() *lineRepeats {
	return &lineRepeats{now: time.Now, wait: saidAgainAfter}
}

// note takes a line that WireGuard logged. It says whether the line is to be
// logged now, and how many times it came before without being logged: 0
// when it never came without being logged.
func (r *lineRepeats) note(line string) (say bool, came int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if line == r.last {
		if now.Sub(r.at) < r.wait {
			r.n++
			return false, 0
		}
		came = r.n
	}
	r.last, r.at, r.n = line, now, 0
	switch {
	case came == 0:
		// A new line, or one that was quiet for its whole wait.
		r.wait = saidAgainAfter
	case r.wait < saidAgainAtMost:
		// It kept coming: the next wait is twice as long.
		r.wait = min(2*r.wait, saidAgainAtMost)
	}
	return true, came
}
