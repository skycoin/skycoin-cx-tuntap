package svc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// cxOutputGrace is how long the output of a process is waited for after
// the process and everything it started ended. The pipes hold a few pages
// each, which is read in far less time. Past it, the output is cut.
const cxOutputGrace = 500 * time.Millisecond

// How much of what a process prints is read (S4-14): cxOutputRate bytes in a
// second, and cxOutputBurst at once. A process that prints more waits in its
// print until the rest was read. The log keeps two MiB of it, and a process that
// prints without end would have the server write to the disk without end.
const (
	cxOutputRate  = 1 << 20
	cxOutputBurst = 4 << 20
)

// cxPace holds back the copiers of one output.
type cxPace struct {
	// ended is closed when the process ended: what is left in the pipes is
	// read at once.
	ended chan struct{}

	mu sync.Mutex
	// until is the moment at which all that was read is paid for.
	until time.Time
}

// took says that n bytes were read, and returns when more may be.
func (p *cxPace) took(n int) {
	const burst = time.Second * cxOutputBurst / cxOutputRate
	now := time.Now()
	p.mu.Lock()
	if from := now.Add(-burst); p.until.Before(from) {
		p.until = from
	}
	p.until = p.until.Add(time.Second * time.Duration(n) / cxOutputRate)
	wait := p.until.Sub(now)
	p.mu.Unlock()
	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-p.ended:
	}
}

// cxOutput is the output of a process of an instance: what the process
// prints, on its output and on its errors, goes through two pipes that are
// ours, and from there to where the manager says (the log of the instance).
// The same on every system.
//
// The process gets the ends it writes to as they are, as files. exec.Cmd
// makes no pipe of its own then, and no goroutine: its Wait ends when the
// process ended, and not when its output was closed. That matters when a
// process started another and ended: what it started holds the output
// open, and the process ended all the same. The manager hears that at
// once, ends what was left of the tree (the Tree does), and what was
// printed is read to the last line.
//
// A goroutine copies each pipe. Both end when all that wrote to the pipes
// ended, or when the output is cut (rule C3).
type cxOutput struct {
	read  [2]*os.File // the ends that are read: ours
	write [2]*os.File // the ends the process writes to; nil once closed here
	where [2]*cxSink  // where each goes
	pace  *cxPace     // how fast both are read
	wg    sync.WaitGroup

	mu  sync.Mutex
	cut bool    // the pipes were closed here: the output was still open
	err []error // what could not be done with the output
}

// cxOutputNames names the two pipes in what is said of them.
var cxOutputNames = [2]string{"output", "errors"}

// newCXOutput makes the pipes for the output of run and starts the
// copiers. Nothing is printed before the process is started, so the order
// in which the process prints is kept.
func newCXOutput(run cxmgr.Run) (*cxOutput, error) {
	pace := &cxPace{ended: make(chan struct{})}
	o := &cxOutput{where: [2]*cxSink{{to: run.Stdout, pace: pace}, {to: run.Stderr, pace: pace}}, pace: pace}
	for n := range o.read {
		r, w, err := os.Pipe()
		if err != nil {
			err = fmt.Errorf("making the pipe for the %s of the process: %w",
				cxOutputNames[n], err)
			return nil, errors.Join(err, o.abandon())
		}
		o.read[n], o.write[n] = r, w
	}
	for n := range o.read {
		o.wg.Add(1)
		go o.copy(n)
	}
	return o, nil
}

// files are the ends the process writes to: its output and its errors.
func (o *cxOutput) files() (stdout, stderr *os.File) {
	return o.write[0], o.write[1]
}

// given says that the ends the process writes to are the process's now:
// this side closes them. Only the process, and what it starts, holds them
// open then, so the ends that are read say that the output ended when they
// ended.
func (o *cxOutput) given() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeEnds(o.write[:], "the %s of the process after its start")
}

// copy is the goroutine of one pipe: it writes what comes out of it where
// it goes, until the pipe is closed by all that write to it, or here.
func (o *cxOutput) copy(n int) {
	defer o.wg.Done()
	if _, err := io.Copy(o.where[n], o.read[n]); err != nil {
		o.mu.Lock()
		cut := o.cut
		o.mu.Unlock()
		if !cut {
			o.problem(fmt.Errorf("the %s of the process is read no more, so what "+
				"it prints from now on is not in the log: %w", cxOutputNames[n], err))
		}
	}
}

// wait ends when both copiers ended, and returns what went wrong with the
// output. It is asked once. It waits cxOutputGrace for the output to be closed. Is it still
// open then, a process outside the tree of the process holds it, one that
// left the process group or the job object: the output is cut, and the
// error says so.
func (o *cxOutput) wait() error {
	close(o.pace.ended)
	done := make(chan struct{})
	go func() {
		o.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(cxOutputGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		o.problem(fmt.Errorf("the output of the process was still open %v "+
			"after the process and everything it started ended: a process outside "+
			"their number holds it. What it prints from now on is not in the log",
			cxOutputGrace))
		o.cutOff()
		<-done
	}
	// The copiers ended, so nothing writes to the sinks any more.
	var errs []error
	o.mu.Lock()
	errs = append(errs, o.err...)
	o.mu.Unlock()
	for n, s := range o.where {
		if s.err != nil {
			errs = append(errs, fmt.Errorf("writing the %s of the process where it "+
				"goes: %w", cxOutputNames[n], s.err))
		}
	}
	return errors.Join(errs...)
}

// cutOff closes the pipes that are read, and the ends that were not given
// to a process: the copiers end then.
func (o *cxOutput) cutOff() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cut = true
	o.closeEnds(o.read[:], "the pipe for the %s of the process")
	o.closeEnds(o.write[:], "the %s of the process")
}

// abandon closes everything for a process that was not started, and waits
// for the copiers: nothing is left open, and no goroutine either.
func (o *cxOutput) abandon() error {
	o.cutOff()
	o.wg.Wait()
	o.mu.Lock()
	defer o.mu.Unlock()
	return errors.Join(o.err...)
}

// closeEnds closes the ends that are still open, and keeps what could not
// be closed. what says what each is, with a %s for its name. The mutex is
// held.
func (o *cxOutput) closeEnds(ends []*os.File, what string) {
	for n, f := range ends {
		if f == nil {
			continue
		}
		if err := f.Close(); err != nil {
			o.err = append(o.err, fmt.Errorf("closing "+what+": %w",
				cxOutputNames[n], err))
		}
		ends[n] = nil
	}
}

// problem keeps an error, to be said and not dropped (rule C4).
func (o *cxOutput) problem(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = append(o.err, err)
}

// cxSink is where a pipe goes. It keeps the first error of writing: a
// later one may be only what follows from the first.
type cxSink struct {
	to   io.Writer
	pace *cxPace
	err  error // the first error of writing, when there was one
}

func (s *cxSink) Write(p []byte) (int, error) {
	n, err := s.to.Write(p)
	if err != nil && s.err == nil {
		s.err = err
	}
	s.pace.took(n)
	return n, err
}
