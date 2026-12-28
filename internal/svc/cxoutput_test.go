package svc

import (
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// How much of what a process prints is read (cxPace).

func TestWhatAProcessPrintsWithoutEndIsReadAtARate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &cxPace{ended: make(chan struct{})}
		took := func(n int) time.Duration {
			began := time.Now()
			p.took(n)
			return time.Since(began)
		}
		for step, c := range []struct {
			n    int
			want time.Duration
		}{
			{cxOutputBurst, 0},                  // at once
			{cxOutputRate / 2, time.Second / 2}, // and then at the rate
			{cxOutputRate, time.Second},
		} {
			if got := took(c.n); got != c.want {
				t.Errorf("step %d: %d bytes held the reader back for %v; want %v", step, c.n, got, c.want)
			}
		}
		// A process that was silent may print as much at once again, and not
		// more for having been silent longer.
		time.Sleep(time.Hour)
		if got := took(cxOutputBurst) + took(cxOutputRate); got != time.Second {
			t.Errorf("after an hour: %v; want a second", got)
		}
		// What is left in the pipes when the process ended is read at once.
		close(p.ended)
		if got := took(10 * cxOutputRate); got != 0 {
			t.Errorf("after the process ended: %v; want no wait", got)
		}
	})
}

// counter counts what is written to it.
type counter struct{ n atomic.Int64 }

func (c *counter) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }

// TestAProcessThatPrintsWithoutEndIsHeldBack: by its pipe, which is read at the
// rate; and its end is not.
func TestAProcessThatPrintsWithoutEndIsHeldBack(t *testing.T) {
	printed := &counter{}
	o, err := newCXOutput(cxmgr.Run{Stdout: printed, Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	stdout, _ := o.files()
	began := time.Now()
	var wrote int64
	block := make([]byte, 64<<10)
	for wrote < cxOutputBurst+cxOutputRate/2 {
		n, err := stdout.Write(block)
		if wrote += int64(n); err != nil {
			t.Fatal(err)
		}
	}
	// The last of it may be in the pipe still, and in the hand of the copier.
	if took := time.Since(began); took < 200*time.Millisecond {
		t.Errorf("%d bytes were taken in %v; want the time that the rate gives", wrote, took)
	}
	o.given()
	began = time.Now()
	if err := o.wait(); err != nil {
		t.Error(err)
	}
	if took := time.Since(began); took > cxOutputGrace || printed.n.Load() != wrote {
		t.Errorf("after the end %d of %d bytes were read in %v", printed.n.Load(), wrote, took)
	}
}
