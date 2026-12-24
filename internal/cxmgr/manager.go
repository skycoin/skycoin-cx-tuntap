package cxmgr

import (
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

// The times of the manager (docs/design/M4-cx-manager.md, sections 5 and
// 6). The tests make them short.
const (
	// StopTimeout is how long a process gets to end after it was asked
	// to. Then it is killed, with every process it started.
	StopTimeout = 5 * time.Second
	// inputGrace is how long a process that reads its input, as one that
	// is told events, gets to end by itself at the end of its input
	// before it is asked to end with a signal. It is part of StopTimeout,
	// and no more than a quarter of it.
	inputGrace = 500 * time.Millisecond
	// restartMin is the first wait before an instance that ended by
	// itself is started again. It doubles each time, up to restartMax,
	// and is restartMin again for an instance that ran for restartRan.
	restartMin = time.Second
	restartMax = time.Minute
	restartRan = time.Minute
)

// What the manager says when a request cannot be done. The engine turns
// them into the errors of the API.
var (
	// ErrNotFound says that there is no instance with the name.
	ErrNotFound = errors.New("there is no instance")
	// ErrThere says that there is an instance with the name already.
	ErrThere = errors.New("there is an instance")
	// ErrRunning says that the instance runs, and that what was asked
	// for cannot be done while it does. What was asked for says the rest.
	ErrRunning = errors.New("cannot be done, as the instance runs")
	// ErrTooMany says that the manager has as many instances as it takes:
	// those of config.json and the runs of "cx run" together.
	ErrTooMany = errors.New("the manager has as many instances as it takes")
	// ErrClosed says that the manager is closed, and that nothing is
	// started any more.
	ErrClosed = errors.New("the manager is closed")
)

// Files is what the manager keeps for an instance in the state folder
// (package state): the folder it works in, and its log.
type Files interface {
	// Dir is the folder of the instances. Each of them works in a folder
	// of its own in it, with its name.
	Dir() string
	// OpenLog opens the log of the instance name, with a size limit, and
	// makes it when there is none.
	OpenLog(name string) (io.WriteCloser, error)
	// TailLog returns the last lines of the log of the instance name,
	// the last line last.
	TailLog(name string, lines int) ([]string, error)
	// RemoveLog takes the log of the instance name away, with the file
	// before it.
	RemoveLog(name string) error
}

// Options says what the manager uses.
type Options struct {
	// Program is the cx program, with its path: cx.exe next to
	// tuntap (svc.CXFiles). "" is none: an instance says then
	// that it cannot be started.
	Program string
	// Programs is the folder the .cx files come from (svc.CXFiles): the
	// only folder that an instance may run a program from.
	Programs string
	// Files keeps what an instance writes and what it keeps. It must not
	// be nil.
	Files Files
	// System starts the processes as the system needs it
	// (svc.CXProcesses). nil is none: an instance says then that it
	// cannot be started.
	System System
	// Control does what a process asked with a line of its output
	// (control.go), and returns the answer: one line that begins with
	// "ok", "refused" or "error". The engine gives it; it checks the
	// words of the instance. It is called by one goroutine for each
	// process, with no mutex of the manager held. nil answers every
	// command with an error.
	Control func(Command) string
	// OnEnd is called whenever a process of an instance ends (by itself, by
	// Stop, by Restart, or by Close), with the instance name and the process
	// identifier (Command.ProcID). It is called with no mutex of the manager
	// held and before Stop/Restart returns, so open ports of that process are
	// closed before a stop finishes or a new start runs (M-Fixing, section 5.3).
	OnEnd func(name string, procID uint64)
	// Logger is where the manager logs. nil is log.Default().
	Logger *log.Logger

	// The times, zero for those of a server: StopTimeout is 5 s, a
	// restart waits from restartMin (1 s) to restartMax (1 min), and a
	// process that ran for restartRan (1 min) begins with restartMin
	// again. A test makes them short.
	StopTimeout                        time.Duration
	RestartMin, RestartMax, RestartRan time.Duration
}

// Manager supervises the CX instances: it starts a process for each,
// looks after the process while it runs, and follows the restart policy
// when the process ended by itself (docs/design/M4-cx-manager.md).
//
// It has one mutex. A process is started under it, which takes a moment. A
// stop waits for the process outside it, which takes up to StopTimeout.
//
// Every goroutine has an owner (rule C3): for each instance that runs, or
// waits to be started again, one goroutine looks after its process. Close
// ends them all, and returns when they ended.
type Manager struct {
	opts Options
	log  *log.Logger

	stopTimeout time.Duration
	restartMin  time.Duration
	restartMax  time.Duration
	restartRan  time.Duration

	mu        sync.Mutex
	instances map[string]*instance
	nextProc  uint64
	closed    bool
	// runners counts the goroutines that look after a process
	// (lookAfter). Close waits for them.
	runners sync.WaitGroup
}

// New returns the manager of opts. No process runs until one is started.
func New(opts Options) (*Manager, error) {
	if opts.Files == nil {
		return nil, errors.New("the manager needs the folder of the state folder that keeps the instances")
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.StopTimeout == 0 {
		opts.StopTimeout = StopTimeout
	}
	if opts.RestartMin == 0 {
		opts.RestartMin = restartMin
	}
	if opts.RestartMax == 0 {
		opts.RestartMax = restartMax
	}
	if opts.RestartRan == 0 {
		opts.RestartRan = restartRan
	}
	if opts.StopTimeout < 0 || opts.RestartMin < 0 || opts.RestartRan < 0 ||
		opts.RestartMax < opts.RestartMin {
		return nil, fmt.Errorf("the times of the manager are wrong: the stop timeout is "+
			"%v, a restart waits from %v to %v, and a process runs long from %v on; "+
			"none is below 0, and the longest wait is not below the first",
			opts.StopTimeout, opts.RestartMin, opts.RestartMax, opts.RestartRan)
	}
	return &Manager{
		opts:        opts,
		log:         opts.Logger,
		stopTimeout: opts.StopTimeout,
		restartMin:  opts.RestartMin,
		restartMax:  opts.RestartMax,
		restartRan:  opts.RestartRan,
		instances:   make(map[string]*instance),
	}, nil
}

// SetInstances gives the manager the instances of config.json, in their
// order. It replaces what the manager has, so it is for the start of the
// server, before anything runs: an instance that runs, or waits to be
// started again, is refused (ErrRunning).
func (m *Manager) SetInstances(list []Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.open(); err != nil {
		return err
	}
	for _, inst := range m.instances {
		if inst.proc != nil || inst.waiting {
			return errRunning(inst.def.Name)
		}
	}
	instances := make(map[string]*instance, len(list))
	for _, def := range list {
		inst, err := newInstance(def)
		if err != nil {
			return err
		}
		instances[def.Name] = inst
	}
	m.instances = instances
	return nil
}

// Add registers the instance. The caller saves it in config.json first.
// Any leftover log and sandbox folder from a previously removed instance
// with the same name are removed so the new definition starts fresh
// (S4-09). The error is ErrThere for a name that an instance has already,
// and ErrTooMany when the manager has as many instances as it takes.
func (m *Manager) Add(def Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.open(); err != nil {
		return err
	}
	if _, found := m.instances[def.Name]; found {
		return errThere(def.Name)
	}
	inst, err := newInstance(def)
	if err != nil {
		return err
	}
	if len(m.instances) >= MaxInstances {
		return errTooMany(def.Name, len(m.instances))
	}
	if err := m.takeAway(inst); err != nil {
		return err
	}
	m.instances[def.Name] = inst
	return nil
}

// Remove takes the instance away: the manager knows it no more. Its log
// and its folder stay where they are. The caller takes it out of
// config.json after this. The error is ErrRunning while the instance
// runs: stop it first.
func (m *Manager) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, err := m.the(name)
	if err != nil {
		return err
	}
	if inst.proc != nil {
		return errRunning(name)
	}
	m.cancelRestart(inst)
	delete(m.instances, name)
	return nil
}

// Replace gives the instance of the name of def another definition: other
// arguments, or another autostart. Its log and its folder stay. The caller
// saves it in config.json first. The error is ErrRunning while the instance
// runs: stop it first.
func (m *Manager) Replace(def Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.open(); err != nil {
		return err
	}
	inst, err := m.the(def.Name)
	if err != nil {
		return err
	}
	if inst.proc != nil || inst.run {
		return errRunning(def.Name)
	}
	if _, err := newInstance(def); err != nil {
		return err
	}
	m.cancelRestart(inst)
	inst.def = def
	return nil
}

// Run starts a program once: an instance that is not in config.json,
// named after its file, with no autostart and the policy "never"
// (docs/design/M4-cx-manager.md, section 3). The caller gives it that
// form.
//
// A run of the same name that ended is replaced: its log and its folder
// go, so that the program starts as it did the first time. One that runs
// is refused (ErrRunning), and so is a saved instance with the name
// (ErrThere). A run is an instance like those of config.json, so the
// limit of MaxInstances holds for both: a new run is refused with
// ErrTooMany when the manager has as many as it takes.
func (m *Manager) Run(def Instance) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.open(); err != nil {
		return Status{}, err
	}
	// The instance is checked before the one of a run before it goes: a
	// definition that cannot be used leaves the manager as it was.
	inst, err := newInstance(def)
	if err != nil {
		return Status{}, err
	}
	if old, err := m.the(def.Name); err == nil {
		switch {
		case !old.run:
			return Status{}, errThere(def.Name)
		case old.proc != nil:
			return Status{}, errRunning(def.Name)
		}
		m.cancelRestart(old)
		if err := m.takeAway(old); err != nil {
			return Status{}, err
		}
	} else if !errors.Is(err, ErrNotFound) {
		return Status{}, err
	} else if len(m.instances) >= MaxInstances {
		return Status{}, errTooMany(def.Name, len(m.instances))
	} else if err := m.takeAway(inst); err != nil {
		return Status{}, err
	}
	inst.run = true
	m.instances[def.Name] = inst
	return m.start(inst)
}

// Start starts the process of the instance. An instance that runs already
// is refused (ErrRunning), and one that waits to be started again starts
// now: a start by hand does not wait.
//
// The error says why the process could not be started, and the instance
// keeps it: "stopped", with the error, until it is started again.
func (m *Manager) Start(name string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, err := m.the(name)
	if err != nil {
		return Status{}, err
	}
	if inst.proc != nil {
		return Status{}, errRunning(name)
	}
	m.cancelRestart(inst)
	return m.start(inst)
}

// deciderRuns says whether another instance that decides runs, while the
// one that is being started would decide too: one instance that decides
// runs at a time (M-Fixing, part 3, section 4.3). Every way to start a
// process comes through launch, which asks here: a start by hand, a run,
// the autostart of the server, and the start again after an exit.
func (m *Manager) deciderRuns(inst *instance) error {
	if !slices.Contains(inst.def.Control, ControlDecide) {
		return nil
	}
	for _, other := range m.instances {
		if other == inst {
			continue
		}
		if slices.Contains(other.def.Control, ControlDecide) &&
			other.proc != nil && !other.proc.stop {
			return fmt.Errorf("the instance %q decides already: "+
				"one instance that decides runs at a time. Stop it first, "+
				"with \"cx stop %q\"", other.def.Name, other.def.Name)
		}
	}
	return nil
}

// Stop asks the process of the instance to end, waits for it up to
// StopTimeout, and kills it then. The instance is "stopped" after it. An
// instance that does not run only loses the restart that waited for it.
func (m *Manager) Stop(name string) (Status, error) {
	m.mu.Lock()
	inst, err := m.the(name)
	if err != nil {
		m.mu.Unlock()
		return Status{}, err
	}
	proc := inst.proc
	if proc != nil {
		proc.stop = true
		inst.state = StateStopping
	} else {
		m.cancelRestart(inst)
	}
	m.mu.Unlock()
	if proc != nil {
		if err := m.endProcess(proc); err != nil {
			return Status{}, fmt.Errorf("stopping the instance: %w", err)
		}
		m.log.Printf("cx %s: the process is stopped", name)
	}
	return m.Status(name)
}

// Restart stops the instance and starts it again. One that does not run
// is only started.
func (m *Manager) Restart(name string) (Status, error) {
	m.mu.Lock()
	inst, err := m.the(name)
	if err != nil {
		m.mu.Unlock()
		return Status{}, err
	}
	proc := inst.proc
	if proc != nil {
		proc.stop = true
		inst.state = StateStopping
	} else {
		m.cancelRestart(inst)
	}
	m.mu.Unlock()
	if proc != nil {
		if err := m.endProcess(proc); err != nil {
			return Status{}, fmt.Errorf("stopping the instance: %w", err)
		}
	}
	return m.Start(name)
}

// List is what the manager says of each instance, by name. A list, also
// when there is none.
func (m *Manager) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.instances))
	for _, inst := range m.instances {
		out = append(out, inst.status())
	}
	slices.SortFunc(out, func(a, b Status) int {
		return strings.Compare(a.Instance.Name, b.Instance.Name)
	})
	return out
}

// Status is what the manager says of the instance. The error is
// ErrNotFound for a name that no instance has.
func (m *Manager) Status(name string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, err := m.the(name)
	if err != nil {
		return Status{}, err
	}
	return inst.status(), nil
}

// Logs is the last lines of what the instance printed, the last line
// last, as Files keeps them. An instance that never ran has no log, and
// the answer is no line.
func (m *Manager) Logs(name string, lines int) ([]string, error) {
	m.mu.Lock()
	_, err := m.the(name)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	log, err := m.opts.Files.TailLog(name, lines)
	if log == nil && err == nil {
		log = []string{} // a list, and not null, when there is no line
	}
	return log, err
}

// Close stops every instance, and ends every goroutine of the manager. It
// returns when every process ended and every goroutine returned. A
// process that could not be ended is said in the error: the service is
// then the one that ends, and with it what is left (stopGrace, in package
// svc). Nothing is started any more after Close.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		m.runners.Wait()
		return nil
	}
	m.closed = true
	var procs []*process
	for _, inst := range m.instances {
		m.cancelRestart(inst)
		if proc := inst.proc; proc != nil {
			proc.stop = true
			inst.state = StateStopping
			procs = append(procs, proc)
		}
	}
	m.mu.Unlock()

	// All at once, as each takes up to the stop timeout.
	errs := make([]error, len(procs))
	var wg sync.WaitGroup
	for n, proc := range procs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[n] = m.endProcess(proc)
		}()
	}
	wg.Wait()
	err := errors.Join(errs...)

	// What could not be ended is still looked after by its goroutine,
	// which ends when the process does. The others ended with their
	// process.
	m.mu.Lock()
	left := 0
	for _, inst := range m.instances {
		if inst.proc != nil {
			left++
		}
	}
	m.mu.Unlock()
	if left == 0 {
		m.runners.Wait()
	} else {
		err = errors.Join(err, fmt.Errorf("%d process or processes could not be ended", left))
	}
	if len(procs) > 0 {
		m.log.Printf("cx: every instance is stopped")
	}
	return err
}

// open says whether the manager takes requests. The mutex is held.
func (m *Manager) open() error {
	if m.closed {
		return ErrClosed
	}
	return nil
}

// the is the instance with the name. The mutex is held.
func (m *Manager) the(name string) (*instance, error) {
	if err := m.open(); err != nil {
		return nil, err
	}
	inst, found := m.instances[name]
	if !found {
		return nil, errNotFound(name)
	}
	return inst, nil
}

func errNotFound(name string) error {
	return fmt.Errorf("%w with the name %q", ErrNotFound, name)
}

func errThere(name string) error {
	return fmt.Errorf("%w with the name %q already", ErrThere, name)
}

func errRunning(name string) error {
	return fmt.Errorf("%w: %q", ErrRunning, name)
}

func errTooMany(name string, instances int) error {
	return fmt.Errorf("%w: there are %d instances, and at most %d are allowed. "+
		"Take one away first, and then run %q", ErrTooMany, instances,
		MaxInstances, name)
}
