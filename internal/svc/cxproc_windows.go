//go:build windows

package svc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/cxmgr"
)

// cxProgram is the cx program in the folder of the programs.
const cxProgram = "cx.exe"

// cxKilled is the code a process ends with when a job object ends it.
const cxKilled = 1

// serverJob puts the server itself in a job object, once. Every process
// that the server starts from then on is in that job too, as a child is in
// the job of its parent, and without a moment in which it is not. The job
// ends all of them when its last handle closes (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
// That is when the server ends, also when it crashes or is ended: no CX
// process, and nothing a CX process started, outlives the server, as long
// as it is in this job (docs/design/M4-cx-manager.md, section 4).
//
// The handle is never closed on purpose. Closing it would end the server,
// which is in the job; it closes when the process ends, which is the
// point of it.
//
// When the server is in a job object already, as under a runner of CI that
// puts its steps in one, the new job is nested in it. Windows 8 and later
// take that.
var serverJob = sync.OnceValue(func() error {
	job, err := newCXJob(0, false)
	if err != nil {
		return err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		err = fmt.Errorf("putting the server in a job object: %w", err)
		return errors.Join(err, windows.CloseHandle(job))
	}
	return nil
})

// newCXJob makes a job object without a name, whose handle no other
// process inherits. Its processes end when its last handle closes. With a
// memory limit above 0, the processes in it cannot commit more memory than
// that in all. With lowerPriority set, every process in the job runs
// below normal priority so CX CPU load does not starve the tunnel. A
// process can raise its priority back to normal only until it is in the
// job: from then on the job's priority class holds.
func newCXJob(memory uint64, lowerPriority bool) (windows.Handle, error) {
	// No security attributes: the handle is not inherited. Were it, a
	// child of the server would hold the job open, and it would not end
	// when the server does.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("making a job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if lowerPriority {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_PRIORITY_CLASS
		info.BasicLimitInformation.PriorityClass = windows.BELOW_NORMAL_PRIORITY_CLASS
	}
	if memory > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		// The limit is a size of this system: at most what a uintptr holds.
		info.JobMemoryLimit = uintptr(min(memory, uint64(^uint(0))))
	}
	_, err = windows.SetInformationJobObject(job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err != nil {
		err = fmt.Errorf("saying what a job object does: %w", err)
		return 0, errors.Join(err, windows.CloseHandle(job))
	}
	return job, nil
}

// Start is cxmgr.System.Start on Windows.
func (CXProcesses) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	output, err := newCXOutput(run)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(run.Program, run.Args...)
	cmd.Dir, cmd.Env = run.Dir, cxEnvironment(run.Dir)
	stdout, stderr := output.files()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = run.Stdin, stdout, stderr
	// No window: a service has no desktop to show one on, and in a console
	// a process is not to open one of its own. Below-normal priority: CX
	// programs still use idle CPU, while the tunnel (at normal priority)
	// stays ahead when packets arrive. The process inherits the three
	// handles above, and no other of the server.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.BELOW_NORMAL_PRIORITY_CLASS,
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(err, output.abandon())
	}
	output.given()
	t := &cxTree{cmd: cmd, pid: cmd.Process.Pid, output: output,
		done: make(chan cxmgr.Exit, 1)}

	// The process runs. From here on what goes wrong is no error of Start,
	// for the process is there and has to be looked after: the tree says
	// what is not as it should be (Problem).
	var problems []string
	if err := serverJob(); err != nil {
		problems = append(problems, "the server is in no job object ("+err.Error()+
			"), so a CX process is in a job object only from the moment the "+
			"manager puts it in it")
	}
	job, err := newCXJob(run.Memory, true)
	if err == nil {
		// The handle of the process belongs to os.Process, which lends it
		// by WithHandle: it is the process's until the process is waited
		// for, which is after this.
		var inside error // what went wrong while the handle was lent
		err = cmd.Process.WithHandle(func(handle uintptr) {
			if e := windows.AssignProcessToJobObject(job, windows.Handle(handle)); e != nil {
				inside = fmt.Errorf("putting the process in a job object: %w", e)
				return
			}
			id, e := windows.GetProcessId(windows.Handle(handle))
			switch {
			case e != nil:
				inside = fmt.Errorf("reading the id of the process: %w", e)
			case int(id) != cmd.Process.Pid:
				inside = fmt.Errorf("the process has the id %d, and os.Process says %d",
					id, cmd.Process.Pid)
			}
		})
		err = errors.Join(err, inside)
		if err != nil {
			err = errors.Join(err, windows.CloseHandle(job))
		}
	}
	if err != nil {
		problems = append(problems, "the process is in no job object of its own ("+
			err.Error()+"), so its memory limit is not set, and a stop ends the "+
			"process but not what it started")
	} else {
		t.job = job
	}
	t.problem = strings.Join(problems, "; ")
	go t.wait()
	return t, nil
}

// cxTree is a process of an instance on Windows, and the job object that
// holds it and all it started.
type cxTree struct {
	cmd     *exec.Cmd
	pid     int
	output  *cxOutput
	done    chan cxmgr.Exit
	problem string

	// job is the job object of the process, and 0 when it is in none. The
	// mutex keeps the handle for the one who ends the process.
	mu  sync.Mutex
	job windows.Handle
}

func (t *cxTree) PID() int         { return t.pid }
func (t *cxTree) Wait() cxmgr.Exit { return <-t.done }
func (t *cxTree) Problem() string  { return t.problem }

// Ask does nothing: Windows has no SIGTERM. The manager closed the input,
// which is all a process is told, and ends it when its time is over
// (docs/design/M4-cx-manager.md, section 5).
func (t *cxTree) Ask() error { return nil }

// Kill ends the process and every process it started, with the job object.
func (t *cxTree) Kill() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job == 0 {
		// In no job object, only the process itself can be ended.
		return t.cmd.Process.Kill()
	}
	return windows.TerminateJobObject(t.job, cxKilled)
}

// wait is the goroutine of the tree. It waits for the process, ends what
// the process started, reads what was printed to the last line, and says
// how the process ended. It ends then (rule C3): the manager always asks
// how (Wait).
func (t *cxTree) wait() {
	// Ends when the process ended: its input is a file and its output is
	// ours, so exec.Cmd has nothing of its own to wait for. Wait closes
	// the handle of the process, so the job object is used and not that.
	exit := cxExit(t.cmd.Wait())
	t.mu.Lock()
	job := t.job
	t.job = 0
	t.mu.Unlock()
	if job != 0 {
		// Everything the process started ends with it. Processes in the
		// job that ended already are no error.
		if err := windows.TerminateJobObject(job, cxKilled); err != nil {
			exit.Err = errors.Join(exit.Err, fmt.Errorf("ending what the process started: %w", err))
		}
		if err := windows.CloseHandle(job); err != nil {
			exit.Err = errors.Join(exit.Err, fmt.Errorf("closing the job object of the process: %w", err))
		}
	}
	if err := t.output.wait(); err != nil {
		exit.Err = errors.Join(exit.Err, err)
	}
	t.done <- exit
}

// cxExitCode is the signed 32-bit exit code on Windows: TerminateProcess
// with -1 (as Stop-Process -Force uses) otherwise shows as 4294967295 on
// 64-bit Windows.
func cxExitCode(err *exec.ExitError) int { return int(int32(err.ExitCode())) }

// cxExitSignal is "": Windows says no signal.
func cxExitSignal(*exec.ExitError) string { return "" }

// cxEnvironment is the environment of a CX process on Windows: what a
// program needs from the system, and a place for temporary files. Nothing
// of the environment of the server is passed on (playbook, section 8.2:
// "The CX process gets a clean environment").
func cxEnvironment(dir string) []string {
	env := []string{"TEMP=" + dir, "TMP=" + dir}
	if root := os.Getenv("SYSTEMROOT"); root != "" {
		env = append(env, "SYSTEMROOT="+root)
	}
	return env
}
