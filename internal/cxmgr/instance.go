package cxmgr

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// State is how an instance is (docs/design/M4-cx-manager.md, section 4).
type State string

const (
	// StateStopped: the instance does not run, because it was stopped,
	// or never started, or could not be started. Error says why then.
	StateStopped State = "stopped"
	// StateRunning: its process runs.
	StateRunning State = "running"
	// StateStopping: a stop was asked for, and the process is given its
	// time to end by itself.
	StateStopping State = "stopping"
	// StateExited: the process ended by itself. Exit says how.
	StateExited State = "exited"
)

// Status is what the manager says of an instance.
type Status struct {
	// Instance is what the instance is, as config.json keeps it.
	Instance Instance
	// Run says that the instance is a run: started with Run, and not in
	// config.json.
	Run     bool
	State   State
	PID     int // of the process while it runs; 0 when it does not
	Warning string
	// Exit is how the process ended when it ended by itself.
	Exit Exit
	// Error is why the process could not be started the last time it was
	// tried, or what else went wrong. nil when nothing did.
	Error error
	// StartedAt is when the process was started last, and EndedAt when
	// it ended last. Zero when never.
	StartedAt, EndedAt time.Time
	// Restarts is how many times the manager started the process again
	// after it ended by itself.
	Restarts int
	// RestartAt is when the process is started again, while that waits.
	// Zero when nothing waits.
	RestartAt time.Time
}

// instance is one CX instance as the manager has it: what it is, and how
// it is now. What says how it is is kept by the mutex of the manager.
type instance struct {
	def Instance
	run bool // a run: not in config.json

	state     State
	pid       int
	exit      Exit
	err       error
	warning   string
	startedAt time.Time
	endedAt   time.Time
	restarts  int
	restartAt time.Time

	// proc is the process while it runs or is stopped, and nil then.
	proc *process
	// pending are the questions that wait for their answer, by their
	// number (ask.go). They are closed when the process ends: the
	// connections get the default at once. nextAsk is the number that the
	// next question takes. refusedQuestions counts what got the default
	// for a full queue of questions, since saidRefusedAt.
	pending          map[uint64]chan string
	nextAsk          uint64
	refusedQuestions int
	saidRefusedAt    time.Time
	droppedProcess   int
	saidDroppedAt    time.Time
	// waiting says that the process ended by itself, and that its runner
	// waits to start it again. wake is closed when that wait should end:
	// a start by hand came, or a stop.
	waiting bool
	wake    chan struct{}
	// gen counts the runners of the instance. A runner that wakes and
	// finds another count than its own is not needed any more: the
	// instance was started or stopped by hand meanwhile.
	gen uint64
}

// process is a process of an instance, and what the manager opened for it.
type process struct {
	id   uint64
	tree Tree
	// stdin is the end of the pipe that the process reads from. The
	// manager closes it to say that there is no more input.
	stdin     *os.File
	inputOnce sync.Once
	inputErr  error
	log       io.WriteCloser
	// input is what the process is still to be told on its standard
	// input: events (events.go) and answers (control.go); nil for an
	// instance that is told nothing. first says that it was told how
	// things are, which it is told once.
	input *input
	first bool
	// stop says that the process was asked to end: no restart follows.
	stop bool
	// gone is closed when the process has ended, before the manager
	// closes what it opened for it. done is closed after that, when how
	// the process ended is recorded.
	gone chan struct{}
	done chan struct{}
}

// goneWithin says whether the process ended within d.
func (p *process) goneWithin(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-p.gone:
		return true
	case <-timer.C:
	}
	// A process that ended in the moment in which the time was over has
	// ended: a select that has both takes one of them by chance.
	select {
	case <-p.gone:
		return true
	default:
		return false
	}
}

// closeInput closes the end of the pipe that the process reads from. It is
// closed once, however many ask for it, and the error is the same for
// each.
func (p *process) closeInput() error {
	p.inputOnce.Do(func() { p.inputErr = p.stdin.Close() })
	return p.inputErr
}

// newInstance is the instance of a definition as it is written, with
// every field set (Instance.Filled). What cannot be used is refused, as
// config.json refuses it.
func newInstance(def Instance) (*instance, error) {
	if err := def.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return &instance{def: def, state: StateStopped}, nil
}

// status is what the manager says of the instance. The mutex is held.
func (inst *instance) status() Status {
	return Status{
		Instance:  inst.def,
		Run:       inst.run,
		State:     inst.state,
		PID:       inst.pid,
		Exit:      inst.exit,
		Error:     inst.err,
		Warning:   inst.warning,
		StartedAt: inst.startedAt,
		EndedAt:   inst.endedAt,
		Restarts:  inst.restarts,
		RestartAt: inst.restartAt,
	}
}

// start launches the process of the instance and gives it to a runner. A
// process that could not be started leaves the instance "stopped", with
// the error. The mutex is held.
func (m *Manager) start(inst *instance) (Status, error) {
	proc, err := m.launch(inst)
	if err != nil {
		inst.state, inst.proc, inst.pid, inst.err = StateStopped, nil, 0, err
		m.log.Printf("cx %s: it could not be started: %v", inst.def.Name, err)
		return Status{}, err
	}
	m.running(inst, proc)
	m.runners.Add(1)
	go m.lookAfter(inst, proc, inst.gen)
	return inst.status(), nil
}

// running says that the process of the instance runs. The mutex is held.
func (m *Manager) running(inst *instance, proc *process) {
	inst.state, inst.proc, inst.pid = StateRunning, proc, proc.tree.PID()
	inst.exit, inst.err, inst.endedAt = Exit{}, nil, time.Time{}
	inst.startedAt = time.Now()
	inst.warning = proc.tree.Problem()
	m.log.Printf("cx %s: the process is started, with pid %d", inst.def.Name, inst.pid)
	if inst.warning != "" {
		m.log.Printf("cx %s: %s", inst.def.Name, inst.warning)
	}
}

// launch starts the process of the instance, and keeps what it started
// with. The mutex is held: starting takes a moment, and nothing may see
// an instance half started.
//
// When it fails, nothing of what it made stays open.
func (m *Manager) launch(inst *instance) (*process, error) {
	if m.opts.Program == "" || m.opts.System == nil {
		return nil, errors.New("this server has no cx program to start an " +
			"instance with: it was not told where cx is")
	}
	if err := m.deciderRuns(inst); err != nil {
		return nil, err
	}
	if _, err := os.Stat(m.opts.Program); err != nil {
		return nil, fmt.Errorf("the cx program is not next to the program of "+
			"the server, where the build puts it: %w", err)
	}
	prog, err := m.programFile(inst.def.File)
	if err != nil {
		return nil, err
	}
	// The file stays open until cx is started: it is what the last look
	// is held against (program.same).
	defer func() {
		// The error of the close is said and not dropped (rule C4).
		if err := prog.file.Close(); err != nil {
			m.log.Printf("cx %s: closing %s after the start: %v", inst.def.Name,
				inst.def.File, err)
		}
	}()
	dir := filepath.Join(m.opts.Files.Dir(), inst.def.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("making the folder of the instance: %w", err)
	}
	log, err := m.opts.Files.OpenLog(inst.def.Name)
	if err != nil {
		return nil, fmt.Errorf("opening the log of the instance: %w", err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		if cerr := log.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, errors.Join(fmt.Errorf("making the input of the process: %w", err))
	}
	// The last look, with nothing left to do before cx is started
	// (S4-10).
	if err := prog.same(); err != nil {
		for _, c := range []io.Closer{log, reader, writer} {
			err = errors.Join(err, c.Close())
		}
		return nil, err
	}
	// What the process is told, and what it may ask. A command is a line
	// of its output, so the output goes through the one who reads them.
	// An answer is a line of its output too, and goes through the one who
	// gives it to who waits for it (ask.go).
	var (
		in        *input
		asker     *asker
		answersOf *answering
		stdout    io.Writer = log
	)
	m.nextProc++
	procID := m.nextProc
	if len(inst.def.Events) > 0 || len(inst.def.Control) > 0 {
		in = newInput()
	}
	if len(inst.def.Control) > 0 {
		asker = newAsker(inst.def.Name, procID, inst.def.Control, in, m.log.Printf)
		answersOf = &answering{m: m, name: inst.def.Name, in: in, logf: m.log.Printf}
		stdout = &asks{log: log, asker: asker, answers: answersOf}
	}
	tree, err := m.opts.System.Start(Run{
		Name:    inst.def.Name,
		Program: m.opts.Program,
		Args:    cxArguments(inst.def, m.opts.Programs, prog.path, dir),
		Enable:  inst.def.Enable,
		Dir:     dir,
		Stdin:   reader,
		Stdout:  stdout,
		Stderr:  log,
		Memory:  inst.def.Memory,
	})
	// The read end is the process's now.
	err = errors.Join(err, reader.Close())
	if err != nil {
		for _, c := range []io.Closer{log, writer} {
			err = errors.Join(err, c.Close())
		}
		return nil, errors.Join(fmt.Errorf("starting cx: %w", err))
	}
	proc := &process{id: procID, tree: tree, stdin: writer, log: log, input: in,
		gone: make(chan struct{}), done: make(chan struct{})}
	if in != nil {
		// One goroutine writes what the process is told. It ends with the
		// process, and Close waits for it (rule C3).
		m.runners.Add(1)
		go m.tell(proc)
	}
	if asker != nil {
		// And one does what the process asks, in the same way.
		m.runners.Add(1)
		go m.serve(asker)
	}
	return proc, nil
}

// cxArguments is how cx is given the instance: where a program finds what
// it imports, the folder it may use, its output as it comes, the
// libraries it may call, the program, and the arguments of the program.
// The file comes after "--", so that a name which begins with "-" is the
// program and not a flag of cx. Each argument of the program goes with
// "++" in front, as cx reads them: nothing of them is taken for a flag of
// cx.
func cxArguments(def Instance, programs, file, dir string) []string {
	args := []string{"--cxpath=" + programs, "--sandbox=" + dir, "-output-mode", "instant"}
	if len(def.Enable) > 0 {
		args = append(args, "--enable="+strings.Join(def.Enable, ","))
	}
	args = append(args, "--", file)
	for _, arg := range def.Args {
		args = append(args, "++"+arg)
	}
	return args
}

// program is the program of an instance as the manager took it from the
// folder of the CX programs: the file, opened under the folder, and the
// path that cx is given.
//
// cx opens the path by itself, after the manager looked at the file. A
// file that is changed for a link in between would be followed, out of the
// folder (S4-10). So the manager keeps the file open, and looks once more
// immediately before it starts cx (same).
type program struct {
	name string      // as config.json names it
	path string      // what cx is given
	file *os.File    // the file, opened under the folder
	info fs.FileInfo // of the open file
}

// same looks at what the path leads to now, as cx will when it opens it:
// by the path, through every link on the way. That must be the file that
// the manager took from the folder, and no other.
//
// What is changed after this look and before cx opens the path is still
// followed. Only a program that cx is given without a path closes that:
// it is for the work on the account of CX (M10).
func (p *program) same() error {
	now, err := os.Stat(p.path)
	if err != nil {
		return fmt.Errorf("%s in the folder of the CX programs was there when "+
			"the start began and cannot be looked at now: %w", p.name, err)
	}
	if !os.SameFile(p.info, now) {
		return fmt.Errorf("%s in the folder of the CX programs was changed for "+
			"another file, or for a link, while the instance was being started. "+
			"It is not run; start the instance again", p.name)
	}
	return nil
}

// programFile takes the program of an instance: the .cx file in the folder
// of the CX programs, and nowhere else (docs/design/M4-cx-manager.md,
// section 2). The name was checked when the instance was given to the
// manager. This looks at the disk: a link in the folder that leads out of
// it is refused. The file comes back open, and the one who asked closes
// it.
func (m *Manager) programFile(name string) (_ *program, err error) {
	root, err := os.OpenRoot(m.opts.Programs)
	if err != nil {
		return nil, fmt.Errorf("opening the folder of the CX programs: %w", err)
	}
	defer func() {
		// The error of the close is said and not dropped (rule C4).
		if err := root.Close(); err != nil {
			m.log.Printf("cx: closing the folder of the CX programs: %v", err)
		}
	}()
	// What is there is looked at before it is opened: a thing that is no
	// file is not opened at all.
	info, err := root.Stat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%s is not in the folder of the CX programs", name)
	case err != nil:
		return nil, fmt.Errorf("%s cannot be taken from the folder of the CX "+
			"programs: %w", name, err)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s in the folder of the CX programs is not a file", name)
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be taken from the folder of the CX "+
			"programs: %w", name, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, file.Close())
		}
	}()
	// And the open file is looked at, as it is the one that is kept: it
	// is the file that was looked at before, and no other.
	opened, err := file.Stat()
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s cannot be taken from the folder of the CX "+
			"programs: %w", name, err)
	case !opened.Mode().IsRegular() || !os.SameFile(info, opened):
		return nil, fmt.Errorf("%s in the folder of the CX programs was changed "+
			"while it was taken, and is not run; start the instance again", name)
	}
	return &program{
		name: name,
		path: filepath.Join(m.opts.Programs, filepath.FromSlash(name)),
		file: file,
		info: opened,
	}, nil
}

// takeAway takes what a run left, its log and its folder, before the next
// run of the same name starts. The mutex is held. The name is that of an
// instance, which can only have letters in lower case, digits, "-" and
// "_": its folder is in the folder of the instances, and nowhere else.
func (m *Manager) takeAway(inst *instance) error {
	if err := m.opts.Files.RemoveLog(inst.def.Name); err != nil {
		return fmt.Errorf("taking the log of the run before away: %w", err)
	}
	dir := filepath.Join(m.opts.Files.Dir(), inst.def.Name)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("taking the folder of the run before away: %w", err)
	}
	return nil
}

// lookAfter looks after the process of an instance: it records how the
// process ended, follows the restart policy, and starts the process again
// after the wait. It is the one goroutine of an instance that runs, or
// waits to run, and it ends when nothing is started again. gen is the
// count of the instance when the goroutine began (instance.gen).
func (m *Manager) lookAfter(inst *instance, proc *process, gen uint64) {
	defer m.runners.Done()
	for {
		exit := proc.tree.Wait()
		// A stop that waits is told at once that the process is gone,
		// before anything is closed for it (endProcess).
		close(proc.gone)
		wait, wake, again := m.ended(inst, proc, exit)
		if !again {
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-wake: // a start or a stop by hand
		}
		timer.Stop()

		m.mu.Lock()
		if m.closed || !inst.waiting || inst.gen != gen {
			// Started by hand meanwhile: that process has its own
			// runner. Or stopped. Or the manager is closed.
			m.mu.Unlock()
			return
		}
		inst.waiting, inst.wake, inst.restartAt = false, nil, time.Time{}
		next, err := m.launch(inst)
		if err == nil {
			m.running(inst, next)
			m.mu.Unlock()
			proc = next
			continue
		}
		// A process that cannot be started any more is not tried again:
		// an administrator has to look, and the instance says why.
		inst.state, inst.proc, inst.pid, inst.err = StateStopped, nil, 0, err
		m.mu.Unlock()
		m.log.Printf("cx %s: it could not be started again: %v", inst.def.Name, err)
		return
	}
}

// ended records how the process of the instance ended, and says whether
// it is started again and after how long. It takes the mutex. When it
// returns, what the manager opened for the process is closed, and the stop
// of the process is over (proc.done).
func (m *Manager) ended(inst *instance, proc *process, exit Exit) (
	wait time.Duration, wake <-chan struct{}, again bool) {
	m.mu.Lock()
	name := inst.def.Name
	procID := proc.id
	onEnd := m.opts.OnEnd
	for _, c := range []struct {
		what string
		file io.Closer
	}{{"the input of the process", closerFunc(proc.closeInput)},
		{"the log of the instance", proc.log}} {
		// The error is said, and not dropped (rule C4).
		if err := c.file.Close(); err != nil {
			m.log.Printf("cx %s: after the process ended, closing %s: %v",
				name, c.what, err)
		}
	}
	if proc.input != nil {
		proc.input.end() // the goroutines that work for its input end
	}
	// The questions that wait for the answer of the process get none: the
	// connections get the default at once (section 4.4).
	m.resolvePendingAnswers(inst)
	inst.proc, inst.pid, inst.endedAt = nil, 0, time.Now()
	if proc.stop {
		inst.state = StateStopped
		m.mu.Unlock()
		if onEnd != nil {
			onEnd(name, procID)
		}
		close(proc.done)
		return 0, nil, false
	}
	inst.state, inst.exit = StateExited, exit
	if !policyRestarts(inst.def, exit) {
		m.log.Printf("cx %s: the process ended by itself %s", name, exit)
		m.mu.Unlock()
		if onEnd != nil {
			onEnd(name, procID)
		}
		close(proc.done)
		return 0, nil, false
	}
	wait = m.backoff(inst)
	inst.restartAt = time.Now().Add(wait)
	inst.waiting, inst.wake = true, make(chan struct{})
	wake = inst.wake
	m.log.Printf("cx %s: the process ended by itself %s. It is started again "+
		"in %v, as its policy says", name, exit, wait.Round(time.Millisecond))
	m.mu.Unlock()
	if onEnd != nil {
		onEnd(name, procID)
	}
	close(proc.done)
	return wait, wake, true
}

// closerFunc makes a function an io.Closer.
type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// policyRestarts says whether the restart policy of an instance wants its
// process started again after it ended like this (docs/design/M4-cx-manager.md,
// section 6).
func policyRestarts(def Instance, exit Exit) bool {
	switch def.Restart {
	case RestartAlways:
		return true
	case RestartOnFailure:
		return exit.failure()
	}
	return false
}

// backoff is how long to wait before the instance is started again: the
// first time restartMin, and each time twice as long, up to restartMax. An
// instance that ran for restartRan or longer begins with restartMin again,
// so one that runs well is not punished for ending. It counts the restart.
// The mutex is held.
func (m *Manager) backoff(inst *instance) time.Duration {
	if inst.restarts > 0 && time.Since(inst.startedAt) >= m.restartRan {
		inst.restarts = 0
	}
	wait := m.restartMin
	for n := 0; n < inst.restarts && wait < m.restartMax; n++ {
		wait *= 2
	}
	inst.restarts++
	return min(wait, m.restartMax)
}

// cancelRestart says that a restart that waits does not come. The mutex is
// held.
func (m *Manager) cancelRestart(inst *instance) {
	if !inst.waiting {
		return
	}
	inst.waiting, inst.restartAt = false, time.Time{}
	inst.gen++
	close(inst.wake)
	inst.wake = nil
}

// endProcess asks the process to end, waits for it up to the stop
// timeout, and kills it then (docs/design/M4-cx-manager.md, section 5).
//
// It returns when how the process ended is recorded (proc.done), or with
// an error when the process could not be ended: it runs on then, and the
// runner that looks after it ends when it does.
//
// The times are those of the process (proc.gone). What follows its end is
// the manager's own work, with the log of the instance to close, and has
// no time set: a close that is slow, as under a virus scanner, is not a
// process that does not end, and nothing is killed for it.
func (m *Manager) endProcess(proc *process) error {
	var errs []error
	// The input goes first: a program that reads it sees that there is
	// no more, and can end by itself.
	if err := proc.closeInput(); err != nil {
		errs = append(errs, fmt.Errorf("closing the input of the process: %w", err))
	}
	// A program that is told events, or that may ask, reads its input by
	// what it is. It gets a moment to end by itself at the end of its
	// input, before it is asked with a signal: a CX program cannot catch
	// one, so the signal ends it at once. (Windows has no such signal,
	// and the end of the input is all a process is told there.) The
	// moment is part of the time of the stop, and not added to it.
	left := m.stopTimeout
	if proc.input != nil {
		grace := min(inputGrace, m.stopTimeout/4)
		left -= grace
		if proc.goneWithin(grace) {
			<-proc.done
			return errors.Join(errs...)
		}
	}
	if err := proc.tree.Ask(); err != nil {
		errs = append(errs, fmt.Errorf("asking the process to end: %w", err))
	}
	if proc.goneWithin(left) {
		<-proc.done
		return errors.Join(errs...)
	}
	// Its time is over.
	if err := proc.tree.Kill(); err != nil {
		return errors.Join(append(errs,
			fmt.Errorf("ending the process after %v: %w", m.stopTimeout, err))...)
	}
	if proc.goneWithin(m.stopTimeout) {
		<-proc.done
		return errors.Join(errs...)
	}
	// Killed, and it did not end. Nothing more can be done from here; the
	// error says it.
	return errors.Join(append(errs, fmt.Errorf("the process did not end "+
		"in %v after it was killed", m.stopTimeout))...)
}
