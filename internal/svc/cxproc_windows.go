//go:build windows

package svc

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// cxProgram is the cx program in the folder of the programs.
const cxProgram = "cx.exe"

// cxPrograms is the folder that the .cx files come from, next to the
// program (cxproc.go).
const cxPrograms = "cx"

// cxKilled is the code a process ends with when a job object ends it.
const cxKilled = 1

// assignProcessToJob puts a process in a job object. Tests replace it to
// inject an assignment failure.
var assignProcessToJob = windows.AssignProcessToJobObject

var (
	serverJobMu    sync.Mutex
	serverJobReady bool
)

// ensureServerJob puts the server itself in a job object before any CX
// process is started. Every process that the server starts from then on
// inherits that job at creation time, without a window in which it is
// outside it. The job ends all of them when its last handle closes
// (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE), which happens when the server
// exits or crashes (docs/design/M4-cx-manager.md, section 4).
//
// The handle is never closed on purpose: closing it would end the server.
// A failure is never cached, so a failed attempt does not hide subsequent
// errors or block later recovery.
//
// When the server is in a job object already, as under a CI runner that
// puts its steps in one, the new job is nested in it (Windows 8+).
func ensureServerJob() error {
	serverJobMu.Lock()
	defer serverJobMu.Unlock()
	if serverJobReady {
		return nil
	}
	job, err := newCXJob(0, false)
	if err != nil {
		return err
	}
	if err := assignProcessToJob(job, windows.CurrentProcess()); err != nil {
		err = fmt.Errorf("putting the server in a job object: %w", err)
		return errors.Join(err, windows.CloseHandle(job))
	}
	serverJobReady = true
	return nil
}

// newCXJob makes a job object without a name, whose handle no other
// process inherits. Its processes end when its last handle closes. With a
// memory limit above 0, the processes in it cannot commit more memory than
// that in all. With lowerPriority set, every process in the job runs
// below normal priority so CX CPU load does not starve the tunnel.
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
//
// The process does not get the token of the server, which is SYSTEM: a
// token is made for it, of an account that may do next to nothing, and its
// folder is given to that token (S4-01; cxtoken_windows.go). When the
// token cannot be made, no process is started.
//
// The server-wide job is established first, and the per-instance job is
// created before launching the child. The child is created suspended
// (CREATE_SUSPENDED) with only stdin, stdout and stderr inherited, then
// assigned to its per-instance job before its main thread is resumed. If
// any step fails, the child is terminated and Start returns an error so
// no CX process ever runs outside its job (R4-01, S4-02).
func (CXProcesses) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	if err := ensureServerJob(); err != nil {
		return nil, err
	}
	account, err := newCXAccount(run.Name)
	if err != nil {
		return nil, err
	}
	if err := state.GiveCXFolder(run.Dir, account.sids()); err != nil {
		return nil, errors.Join(fmt.Errorf("giving the folder of the instance to its "+
			"process: %w", err), account.Close())
	}
	job, err := newCXJob(run.Memory, true)
	if err != nil {
		return nil, errors.Join(err, account.Close())
	}
	output, err := newCXOutput(run)
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(job), account.Close())
	}
	stdout, stderr := output.files()
	pi, err := startSuspended(run, account.token, stdout, stderr)
	// The process has a token of its own once it is started, and the one
	// of the server is closed whether it was started or not.
	tokenErr := account.Close()
	if err != nil {
		return nil, errors.Join(err, tokenErr, windows.CloseHandle(job), output.abandon())
	}
	if err := assignProcessToJob(job, pi.Process); err != nil {
		return nil, abortSuspended(pi, job, output, errors.Join(
			fmt.Errorf("putting the process in a job object: %w", err), tokenErr))
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return nil, abortSuspended(pi, job, output, errors.Join(
			fmt.Errorf("resuming the process in its job object: %w", err), tokenErr))
	}
	// The process runs. What could not be closed is said with its end, and
	// does not make of a start that worked one that failed (rule C4).
	var startErr error
	if tokenErr != nil {
		startErr = fmt.Errorf("closing the token of the CX process: %w", tokenErr)
	}
	if err := windows.CloseHandle(pi.Thread); err != nil {
		startErr = errors.Join(startErr, fmt.Errorf("closing the thread handle: %w", err))
	}
	output.given()
	t := &cxTree{
		proc:     pi.Process,
		pid:      int(pi.ProcessId),
		job:      job,
		output:   output,
		startErr: startErr,
		done:     make(chan cxmgr.Exit, 1),
	}
	go t.wait()
	return t, nil
}

// startSuspended starts run.Program suspended with the token of its
// account, a clean environment, hidden window, below-normal priority, and
// only stdin, stdout and stderr inherited via
// PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
func startSuspended(run cxmgr.Run, token windows.Token, stdout, stderr *os.File) (windows.ProcessInformation, error) {
	appName, err := windows.UTF16PtrFromString(run.Program)
	if err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("encoding program path: %w", err)
	}
	argv := make([]string, 0, 1+len(run.Args))
	argv = append(argv, run.Program)
	argv = append(argv, run.Args...)
	cmdLine, err := windows.UTF16FromString(windows.ComposeCommandLine(argv))
	if err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("encoding command line: %w", err)
	}
	dir, err := windows.UTF16PtrFromString(run.Dir)
	if err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("encoding working directory: %w", err)
	}
	env, err := utf16EnvBlock(cxEnvironment(run.Dir))
	if err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("encoding environment: %w", err)
	}

	stdFiles := [3]*os.File{run.Stdin, stdout, stderr}
	for n, f := range stdFiles {
		if f == nil {
			return windows.ProcessInformation{}, fmt.Errorf("standard handle %d is nil", n)
		}
	}

	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("making the attribute list of the process: %w", err)
	}
	defer attrs.Delete()

	// Hold ForkLock while temporary inheritable duplicates exist so no
	// concurrent process launch in the server can inherit them.
	syscall.ForkLock.Lock()
	defer syscall.ForkLock.Unlock()

	self := windows.CurrentProcess()
	var dup [3]windows.Handle
	defer func() {
		for _, h := range dup {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
		}
	}()
	for n, f := range stdFiles {
		err := windows.DuplicateHandle(self, windows.Handle(f.Fd()), self, &dup[n],
			0, true, windows.DUPLICATE_SAME_ACCESS)
		runtime.KeepAlive(f)
		if err != nil {
			return windows.ProcessInformation{}, fmt.Errorf("duplicating standard handle %d: %w", n, err)
		}
	}

	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&dup[0]), unsafe.Sizeof(dup)); err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("saying which handles the process inherits: %w", err)
	}

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	si.StdInput = dup[0]
	si.StdOutput = dup[1]
	si.StdErr = dup[2]
	si.ProcThreadAttributeList = attrs.List()

	const flags = windows.CREATE_SUSPENDED |
		windows.CREATE_NO_WINDOW |
		windows.BELOW_NORMAL_PRIORITY_CLASS |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.EXTENDED_STARTUPINFO_PRESENT

	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(token, appName, &cmdLine[0], nil, nil, true, flags,
		&env[0], dir, &si.StartupInfo, &pi)
	runtime.KeepAlive(dup)
	if err != nil {
		return windows.ProcessInformation{}, fmt.Errorf("starting the process with the "+
			"token of its account: %w", err)
	}
	return pi, nil
}

// utf16EnvBlock encodes env as a Windows Unicode environment block:
// NUL-terminated UTF-16 entries followed by an extra NUL.
func utf16EnvBlock(env []string) ([]uint16, error) {
	if len(env) == 0 {
		return []uint16{0, 0}, nil
	}
	var block []uint16
	for _, entry := range env {
		u, err := windows.UTF16FromString(entry)
		if err != nil {
			return nil, err
		}
		block = append(block, u...)
	}
	block = append(block, 0)
	return block, nil
}

// abortSuspended terminates a suspended child that could not be assigned
// to its job or resumed, waits for it to exit, closes all handles and
// abandons its output pipes.
func abortSuspended(pi windows.ProcessInformation, job windows.Handle, output *cxOutput, cause error) error {
	errs := []error{cause}
	if err := windows.TerminateProcess(pi.Process, cxKilled); err != nil {
		errs = append(errs, fmt.Errorf("ending the process that could not be started: %w", err))
	} else {
		_, _ = windows.WaitForSingleObject(pi.Process, 5000)
	}
	if err := windows.CloseHandle(pi.Thread); err != nil {
		errs = append(errs, fmt.Errorf("closing the thread handle: %w", err))
	}
	if err := windows.CloseHandle(pi.Process); err != nil {
		errs = append(errs, fmt.Errorf("closing the process handle: %w", err))
	}
	if err := windows.CloseHandle(job); err != nil {
		errs = append(errs, fmt.Errorf("closing the job object: %w", err))
	}
	if err := output.abandon(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// cxTree is a process of an instance on Windows, and the job object that
// holds it and all it started.
type cxTree struct {
	proc     windows.Handle
	pid      int
	output   *cxOutput
	startErr error
	done     chan cxmgr.Exit

	// job is the job object of the process, and 0 once wait closed it. The
	// mutex keeps the handle for the one who ends the process.
	mu  sync.Mutex
	job windows.Handle
}

func (t *cxTree) PID() int         { return t.pid }
func (t *cxTree) Wait() cxmgr.Exit { return <-t.done }
func (t *cxTree) Problem() string  { return "" }

// Ask does nothing: Windows has no SIGTERM. The manager closed the input,
// which is all a process is told, and ends it when its time is over
// (docs/design/M4-cx-manager.md, section 4).
func (t *cxTree) Ask() error { return nil }

// Kill ends the process and every process it started, with the job object.
func (t *cxTree) Kill() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job == 0 {
		return nil // the process ended already and wait closed its job
	}
	return windows.TerminateJobObject(t.job, cxKilled)
}

// wait is the goroutine of the tree. It waits for the process, ends what
// the process started, reads what was printed to the last line, and says
// how the process ended. It ends then (rule C3): the manager always asks
// how (Wait).
func (t *cxTree) wait() {
	var exit cxmgr.Exit
	state, err := windows.WaitForSingleObject(t.proc, windows.INFINITE)
	switch {
	case err != nil:
		exit = cxmgr.Exit{Code: -1, Err: fmt.Errorf("waiting for the process: %w", err)}
	case state != windows.WAIT_OBJECT_0:
		exit = cxmgr.Exit{Code: -1, Err: fmt.Errorf("waiting for the process returned %d", state)}
	default:
		var code uint32
		if err := windows.GetExitCodeProcess(t.proc, &code); err != nil {
			exit = cxmgr.Exit{Code: -1, Err: fmt.Errorf("reading the exit code of the process: %w", err)}
		} else {
			// Signed 32-bit exit code: TerminateProcess with -1 (as
			// Stop-Process -Force uses) otherwise shows as 4294967295 on
			// 64-bit Windows.
			exit = cxmgr.Exit{Code: int(int32(code))}
		}
	}
	if t.startErr != nil {
		exit.Err = errors.Join(exit.Err, t.startErr)
	}
	if err := windows.CloseHandle(t.proc); err != nil {
		exit.Err = errors.Join(exit.Err, fmt.Errorf("closing the process handle: %w", err))
	}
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
