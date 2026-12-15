package svc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
)

// fakeStates is a service manager of the tests: it notes what it is told.
type fakeStates struct {
	mu    sync.Mutex
	told  []string
	hints []time.Duration
}

func (f *fakeStates) say(what string, hint time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.told = append(f.told, what)
	if hint != 0 {
		f.hints = append(f.hints, hint)
	}
}

func (f *fakeStates) starting(hint time.Duration) { f.say("starting", hint) }
func (f *fakeStates) running()                    { f.say("running", 0) }
func (f *fakeStates) stopping(hint time.Duration) { f.say("stopping", hint) }

// said returns what the manager was told, in order.
func (f *fakeStates) said() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.told...)
}

// events notes what goes to the event log.
type events struct {
	mu    sync.Mutex
	lines []string
}

func (e *events) log(kind uint16, id uint32, msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lines = append(e.lines, fmt.Sprintf("kind %d, id %d: %s", kind, id, msg))
}

func (e *events) text() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return fmt.Sprint(e.lines)
}

// service is a service of the tests: the loop runs until the test closes
// its stop channel.
type service struct {
	t     *testing.T
	steps *fakeStates
	log   *events
	stop  chan struct{}
	code  chan uint32
}

func startService(t *testing.T, run RunFunc, grace time.Duration) *service {
	t.Helper()
	s := &service{
		t:     t,
		steps: &fakeStates{},
		log:   &events{},
		stop:  make(chan struct{}),
		code:  make(chan uint32, 1),
	}
	go func() {
		s.code <- serviceLoop(run, s.stop, s.steps, grace, s.log.log)
	}()
	// The loop says "starting" before anything else happens.
	s.waitFor("starting")
	return s
}

// waitFor waits until the manager was told what.
func (s *service) waitFor(what string) {
	s.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		told := s.steps.said()
		for _, w := range told {
			if w == what {
				return
			}
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("the manager was not told %q; it was told %v", what, told)
		}
		time.Sleep(time.Millisecond)
	}
}

// nothingMoreFor waits a short while and says that the manager was told
// nothing after what.
func (s *service) nothingMoreFor(howLong time.Duration, what string) {
	s.t.Helper()
	time.Sleep(howLong)
	if told := s.steps.said(); len(told) == 0 || told[len(told)-1] != what {
		s.t.Fatalf("the manager was told %v; the last must be %q", told, what)
	}
}

// stopService asks the service to stop and returns its exit code.
func (s *service) stopService() uint32 {
	s.t.Helper()
	close(s.stop)
	select {
	case code := <-s.code:
		return code
	case <-time.After(3 * time.Second):
		s.t.Fatal("the service did not end when the manager asked it to stop")
		return 1 << 31
	}
}

// ends waits until the service ended by itself and returns its exit code.
func (s *service) ends() uint32 {
	s.t.Helper()
	select {
	case code := <-s.code:
		return code
	case <-time.After(3 * time.Second):
		s.t.Fatal("the service did not end")
		return 1 << 31
	}
}

var errStartup = errors.New("the state folder belongs to another account")

// TestServiceIsRunningOnlyOnceTheServerIsReady: the manager hears
// "starting", and "running" only when the server called ready.
func TestServiceIsRunningOnlyOnceTheServerIsReady(t *testing.T) {
	allowReady := make(chan struct{})
	readyCalls := 0
	s := startService(t, func(ctx context.Context, ready func()) error {
		<-allowReady
		readyCalls++
		ready()
		ready() // twice: the service must survive that
		<-ctx.Done()
		return ctx.Err()
	}, time.Second)

	// The server has not called ready: the service is not running.
	s.nothingMoreFor(30*time.Millisecond, "starting")
	close(allowReady)
	s.waitFor("running")
	if readyCalls != 1 {
		t.Errorf("ready was called %d times before it was allowed", readyCalls)
	}

	// A stop that was asked for ends the service with exit code 0, also
	// when the server gives an error then.
	if code := s.stopService(); code != 0 {
		t.Errorf("after a stop that was asked for the exit code is %d, want 0", code)
	}
	if told := s.steps.said(); fmt.Sprint(told) != "[starting running stopping]" {
		t.Errorf("the manager was told %v, want [starting running stopping]", told)
	}
	if text := s.log.text(); !strings.Contains(text, "context canceled") {
		t.Errorf("the error that the server gave when it was stopped is not in the event log: %s", text)
	}
}

// TestServiceThatFailsBeforeItIsReadyIsNeverRunning: the manager never
// hears "running", and the exit code says that the service failed.
func TestServiceThatFailsBeforeItIsReadyIsNeverRunning(t *testing.T) {
	s := startService(t, func(context.Context, func()) error {
		return errStartup
	}, time.Second)
	if code := s.ends(); code != 1 {
		t.Errorf("the exit code is %d, want 1", code)
	}
	if told := s.steps.said(); fmt.Sprint(told) != "[starting]" {
		t.Errorf("the manager was told %v; a service that failed before it was ready is never running", told)
	}
	if text := s.log.text(); !strings.Contains(text, errStartup.Error()) {
		t.Errorf("the event log does not say why: %s", text)
	}
}

// TestServiceThatEndsByItselfWithAnError: the exit code is 1, so that
// Windows starts the service again.
func TestServiceThatEndsByItselfWithAnError(t *testing.T) {
	ended := errors.New("the local socket is gone")
	s := startService(t, func(_ context.Context, ready func()) error {
		ready()
		return ended
	}, time.Second)
	if code := s.ends(); code != 1 {
		t.Errorf("the exit code is %d, want 1", code)
	}
	if text := s.log.text(); !strings.Contains(text, ended.Error()) {
		t.Errorf("the event log does not say why: %s", text)
	}
}

// TestServiceThatEndsByItselfWithoutAnError: the exit code is 0, and the
// event log stays empty.
func TestServiceThatEndsByItselfWithoutAnError(t *testing.T) {
	s := startService(t, func(_ context.Context, ready func()) error {
		ready()
		return nil
	}, time.Second)
	if code := s.ends(); code != 0 {
		t.Errorf("the exit code is %d, want 0", code)
	}
	if text := s.log.text(); text != "[]" {
		t.Errorf("the event log has %s; nothing went wrong", text)
	}
}

// TestServiceThatDoesNotStopInTime: the service ends without the server,
// and the event log says it.
func TestServiceThatDoesNotStopInTime(t *testing.T) {
	release := make(chan struct{})
	s := startService(t, func(_ context.Context, ready func()) error {
		ready()
		<-release // pays no attention to its context
		return nil
	}, 20*time.Millisecond)
	s.waitFor("running")
	begin := time.Now()
	if code := s.stopService(); code != 0 {
		t.Errorf("the exit code is %d, want 0", code)
	}
	if took := time.Since(begin); took > 2*time.Second {
		t.Errorf("the service took %v to end", took)
	}
	if text := s.log.text(); !strings.Contains(text, "did not stop in time") {
		t.Errorf("the event log does not say that the server did not stop in time: %s", text)
	}
	close(release)
}

// TestTheServiceGivesTheServerTimeToStop: the service gives the server at
// least the time in which the API lets a request that runs end by itself
// (api.ShutdownTimeout, see api.Server.Serve), and tells its manager how
// long it takes.
func TestTheServiceGivesTheServerTimeToStop(t *testing.T) {
	if stopGrace <= api.ShutdownTimeout {
		t.Errorf("the service gives the server %v to stop; the API gives a request that runs %v to end by itself",
			stopGrace, api.ShutdownTimeout)
	}
	if stopWaitHint < stopGrace {
		t.Errorf("the service says it stops in %v, and gives the server %v", stopWaitHint, stopGrace)
	}
}
