//go:build !windows

package svc

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// cxProgram is the cx program in the folder of the programs: the name it
// has in the release of the CX project.
const cxProgram = "cx"

// cxPrograms is the folder that the .cx files come from, next to the
// program (cxproc.go). It is not "cx", as on Windows: the program has that
// name here, and a file and a folder cannot have one name in one folder.
const cxPrograms = "cx-files"

// cxNice is the nice value given to the process group of a CX instance on
// macOS and Linux, so CX CPU load yields to the tunnel while still using
// idle processors.
const cxNice = 10

// Start is cxmgr.System.Start on macOS and on Linux.
func (CXProcesses) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	output, err := newCXOutput(run)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(run.Program, run.Args...)
	cmd.Dir, cmd.Env = run.Dir, cxEnvironment(run.Dir)
	stdout, stderr := output.files()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = run.Stdin, stdout, stderr
	// A process group of its own, with the process as its leader: a
	// signal reaches the process and all it started, and nothing else.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(err, output.abandon())
	}
	output.given()
	t := &cxTree{cmd: cmd, output: output, done: make(chan cxmgr.Exit, 1),
		waited: make(chan struct{})}
	if err := syscall.Setpriority(syscall.PRIO_PGRP, cmd.Process.Pid, cxNice); err != nil &&
		!errors.Is(err, syscall.ESRCH) {
		t.problem = fmt.Sprintf("the process runs at normal priority (%v)", err)
	}
	go t.wait()
	return t, nil
}

// cxTree is a process of an instance on macOS and Linux, with the process
// group that holds it and all it started.
type cxTree struct {
	cmd    *exec.Cmd
	output *cxOutput
	done   chan cxmgr.Exit
	// waited is closed when the process ended and was waited for.
	waited  chan struct{}
	problem string
}

// cxWaitedGrace is how long a signal that the system refused waits to
// learn that the process ended (cxTree.signal).
const cxWaitedGrace = time.Second

func (t *cxTree) PID() int         { return t.cmd.Process.Pid }
func (t *cxTree) Wait() cxmgr.Exit { return <-t.done }
func (t *cxTree) Problem() string  { return t.problem }

// Ask sends SIGTERM to the process group: the process and all it started.
// Windows has no such signal; there the manager closes the input, which is
// all a process is told (docs/design/M4-cx-manager.md, section 5).
func (t *cxTree) Ask() error { return t.signal(syscall.SIGTERM) }

// Kill sends SIGKILL to the process group: the process and all it started.
func (t *cxTree) Kill() error { return t.signal(syscall.SIGKILL) }

// signal sends the signal to the process group of the tree.
//
// macOS says "operation not permitted" of a group in which every process
// ended and none was waited for yet; that the group is gone it says only
// after the wait. The moment is met when a program ends by itself while
// it is stopped: with the end of its input, which the manager closes
// before it asks. The wait comes at once then (wait), there is nothing
// left to send the signal to, and that is no error. When the wait does
// not come, the process is there and the signal was refused: the error.
func (t *cxTree) signal(signal syscall.Signal) error {
	err := cxSignal(t.cmd.Process.Pid, signal)
	if !errors.Is(err, syscall.EPERM) {
		return err
	}
	timer := time.NewTimer(cxWaitedGrace)
	defer timer.Stop()
	select {
	case <-t.waited:
		return nil
	case <-timer.C:
		return err
	}
}

// wait is the goroutine of the tree. It waits for the process, ends what
// the process started, reads what was printed to the last line, and says
// how the process ended. It ends then (rule C3): the manager always asks
// how (Wait).
func (t *cxTree) wait() {
	// Ends when the process ended: its input is a file and its output is
	// ours, so exec.Cmd has nothing of its own to wait for.
	exit := cxExit(t.cmd.Wait())
	close(t.waited)
	// What the process started, and that outlived it, ends now. The group
	// is there as long as a process is in it.
	if err := cxSignal(t.cmd.Process.Pid, syscall.SIGKILL); err != nil {
		exit.Err = errors.Join(exit.Err, fmt.Errorf("ending what the process started: %w", err))
	}
	if err := t.output.wait(); err != nil {
		exit.Err = errors.Join(exit.Err, err)
	}
	t.done <- exit
}

// cxSignal sends the signal to the process group whose leader was the
// process pid. A group that ended already is no error: there is nothing
// left to send it to.
func cxSignal(pid int, signal syscall.Signal) error {
	err := syscall.Kill(-pid, signal)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

// cxExit is how a process ended, from the error of exec.Cmd.Wait.
func cxExit(err error) cxmgr.Exit {
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return cxmgr.Exit{}
	case errors.As(err, &exitErr):
		return cxmgr.Exit{Code: cxExitCode(exitErr), Signal: cxExitSignal(exitErr)}
	}
	return cxmgr.Exit{Code: -1, Err: err}
}

// cxExitCode is the code the process ended with on macOS and Linux.
func cxExitCode(err *exec.ExitError) int { return err.ExitCode() }

// cxExitSignal is the signal that ended the process, from the error of
// exec.Cmd.Wait. "" when none did.
func cxExitSignal(err *exec.ExitError) string {
	if status, ok := err.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return status.Signal().String()
	}
	return ""
}

// cxEnvironment is the environment of a CX process on macOS and Linux:
// where the programs of the system are, a home, and a place for temporary
// files, the last two in the folder of the instance. Nothing of the
// environment of the server is passed on (playbook, section 8.2: "The CX
// process gets a clean environment").
func cxEnvironment(dir string) []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir}
}
