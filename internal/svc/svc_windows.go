//go:build windows

package svc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/skycoin/tuntap/internal/device"
	"github.com/skycoin/tuntap/internal/lock"
	"github.com/skycoin/tuntap/internal/state"
)

// ProgramFolder is the one folder where the program files may be: "tuntap"
// in Program Files. Only administrators can change what is in it, so no
// other account can give the service (it runs as SYSTEM) another program
// to run (playbook, M1 and section 8.2).
const ProgramFolder = "tuntap"

// ErrNotInProgramFolder says that the program files are not in the folder
// that only administrators can change.
var ErrNotInProgramFolder = errors.New(
	"the program files are not in Program Files")

// requiredFiles must be in the program folder. wintun.dll sits next to
// tuntap.exe: the Go binding loads it only from there and from
// System32.
var requiredFiles = []string{
	"tuntap.exe", "wintun.dll",
}

// The protection that install gives the program folder and its files:
// SYSTEM and Administrators can do everything, normal users can read and
// run (playbook, section 8.2: "Program files are in a folder only
// administrators can write").
const (
	programDirSDDL  = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"
	programFileSDDL = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)"
)

// How long install and uninstall wait for the service. How long the
// service gives the server to stop is stopGrace, in svc.go.
const (
	startTimeout = 30 * time.Second
	stopTimeout  = 60 * time.Second
)

// When the service ends without being stopped, or ends with an error,
// Windows starts it again: after 5 seconds twice, then after a minute
// every time. A day without a failure starts the count again.
//
// By default Windows counts only a crash as a failure. install makes it
// count an orderly end with an exit code too
// (SetRecoveryActionsOnNonCrashFailures). A stop that was asked for
// ends with exit code 0, so that Windows does not start the service
// again after "net stop" (serviceLoop, in svc.go).
var (
	recoveryActions = []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}
	failureResetPeriod uint32 = 24 * 60 * 60 // seconds
)

// eventLogSourcesKey is where Windows keeps the sources of the
// Application log. Install makes the key of our source once; made twice,
// it fails.
const eventLogSourcesKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application`

func requireAdmin() error {
	if !state.IsAdmin() {
		return state.ErrNotAdmin
	}
	return nil
}

func install(opts InstallOptions) (err error) {
	if err := requireAdmin(); err != nil {
		return err
	}
	exe := opts.ExePath
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return fmt.Errorf("finding the path of this program: %w", err)
		}
	}
	if err := protectProgramFolder(exe); err != nil {
		return err
	}

	// The state folder and config.json are made now, so that the
	// administrator finds them, and nothing has to be made when the
	// service starts.
	store, err := state.Open(state.DefaultDir())
	if err != nil {
		return err
	}
	configFile := filepath.Join(store.Dir(), state.ConfigFile)
	if _, err := os.Stat(configFile); errors.Is(err, fs.ErrNotExist) {
		if err := store.Save(state.DefaultConfig()); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	// What is there must be usable, or the service starts with the
	// adapter down. Say it now.
	cfg, err := store.Load()
	if err != nil {
		return err
	}
	// The firewall rule of a hub goes with the config: a hub needs one
	// for its UDP port, and a client needs none. Made here, before the
	// service is: when it cannot be made, nothing is installed. The rule
	// of the tunnel is made by the engine when the adapter comes up.
	if err := firewallFor(cfg); err != nil {
		return err
	}
	// When the install fails from here on and no server of tuntap runs,
	// the rules go again: no port stays open with nothing listening behind
	// it, and no rule lets what nothing filtered come in (S4-12). A server
	// of before, which the failure left running, keeps them: it listens.
	defer func() {
		if err != nil {
			err = errors.Join(err, rulesUnlessServerRuns())
		}
	}()

	// A service has no console: what goes wrong before there is a log
	// file goes to the event log. The source is made once: a second
	// install keeps it.
	known, err := eventSourceKnown(Name)
	if err != nil {
		return fmt.Errorf("asking the event log whether it knows %s: %w",
			Name, err)
	}
	if !known {
		events := uint32(eventlog.Error | eventlog.Warning | eventlog.Info)
		if err := eventlog.InstallAsEventCreate(Name, events); err != nil {
			return fmt.Errorf(
				"registering %s as a source of the event log: %w", Name, err)
		}
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("reaching the service control manager: %w", err)
	}
	defer func() {
		err = closeError(err, "the connection to the service control manager",
			m.Disconnect())
	}()

	config := mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic, // the service runs again after a reboot
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  Name,
		Description:  "tuntap: the virtual network adapter and its control API",
	}
	var wasRunning bool
	s, err := m.OpenService(Name)
	switch {
	case err == nil:
		defer func() { err = closeError(err, "the service", s.Close()) }()
		wasRunning = serviceRuns(mustQuery(s))
		config.BinaryPathName = syscall.EscapeArg(exe) + " " + ServiceCommand
		config.ServiceStartName = "LocalSystem"
		if err := s.UpdateConfig(config); err != nil {
			return fmt.Errorf("updating the service: %w", err)
		}
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		// mgr quotes the path of the program (playbook, section 8.2:
		// "the service path is quoted").
		if s, err = m.CreateService(Name, exe, config, ServiceCommand); err != nil {
			return fmt.Errorf("making the service: %w", err)
		}
		defer func() { err = closeError(err, "the service", s.Close()) }()
	default:
		return fmt.Errorf("opening the service: %w", err)
	}

	if err := s.SetRecoveryActions(recoveryActions,
		failureResetPeriod); err != nil {
		return fmt.Errorf(
			"setting what Windows does when the service fails: %w", err)
	}
	// The service also ends in an orderly way with an error. That must
	// start it again too.
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf(
			"making Windows start the service again after an error: %w", err)
	}
	// A service that ran is started anew: what it ran is a version before
	// this one (another program, as tuntap-server.exe, or these files before
	// they were replaced), and after the install the program of the install
	// is to answer. It is stopped after the settings took, so that a
	// service that refuses the change keeps running.
	if wasRunning {
		if err := stopService(s, stopTimeout); err != nil {
			return fmt.Errorf("the service is installed, but the one that "+
				"ran, of the version before, could not be stopped: %w", err)
		}
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	if err := waitService(s, svc.Running, startTimeout); err != nil {
		return fmt.Errorf("the service did not come up: %w", err)
	}

	// The task that starts the program at sign-in is made anew for this
	// program when a version before the one program made it, for
	// tuntap-gui.exe. What goes wrong there is said, and does not keep the
	// install from going well: "tuntap sign-in on" makes the task.
	if err := bringSignInTo(exe); err != nil {
		logPrintf("install: the task that starts tuntap at sign-in starts "+
			"another program, and could not be made anew: %v", err)
	}

	// The PATH of the machine comes at the end, when everything else is
	// there: a PATH to a folder with no program in it would be a way to
	// nowhere. It is changed only when the folder is not in it (M6).
	folder := filepath.Dir(exe)
	if _, err := addToPath(folder); err != nil {
		return fmt.Errorf("the service is installed, but the PATH of the "+
			"machine could not be changed to hold %s: %w", folder, err)
	}
	return nil
}

// What install and uninstall do with the PATH, what install does for the
// sign-in task, whether a server of tuntap runs (for the rules of the
// firewall when an install fails), and how the adapter is taken away at an
// uninstall. Tests stand in for them.
var (
	addToPath       = AddProgramFolderToPath
	removeFromPath  = RemoveProgramFolderFromPath
	runsHere        = serverRunsHere
	removeTheDevice = device.Remove
	// bringSignInTo makes the task of the sign-in anew for this program when
	// it starts another program of the folder (an older tuntap-gui.exe).
	bringSignInTo = moveSignInTaskTo
)

// serverRunsHere says whether a server of tuntap runs on this machine: the
// service has a process.
func serverRunsHere() (runs bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, fmt.Errorf("reaching the service control manager: %w", err)
	}
	defer func() {
		err = closeError(err, "the connection to the service control manager",
			m.Disconnect())
	}()
	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("opening the service: %w", err)
	}
	defer func() { err = closeError(err, "the service", s.Close()) }()
	st, err := s.Query()
	if err != nil {
		return false, err
	}
	return serviceRuns(st), nil
}

// rulesUnlessServerRuns takes both rules of the firewall away when no
// server of tuntap runs: a rule is for a server that listens behind it.
// When that cannot be said, they go all the same: a rule too few is made at
// the next start, and one with nothing behind it stays until then.
func rulesUnlessServerRuns() error {
	runs, err := runsHere()
	if err == nil && runs {
		return nil
	}
	return errors.Join(err, (Firewall{}).RemoveRules())
}

// moveSignInTaskTo makes the task of the sign-in anew for exe when it starts
// another program from the folder of the programs: that is what the task of
// a version before the one program says (tuntap-gui.exe). A task that starts
// another program is not ours, and is left. A task for exe already is left
// as it is.
func moveSignInTaskTo(exe string) error {
	task, there, err := signInTask()
	if err != nil || !there {
		return err
	}
	if taskStarts(task, exe) {
		return nil
	}
	folder, err := programFolder()
	if err != nil {
		return err
	}
	if !taskStarts(task, folder+string(filepath.Separator)) {
		return nil // not ours to change
	}
	return setSignIn(true)
}

// protectProgramFolder checks that the program files are where only
// administrators can change them, and gives the folder its protection.
func protectProgramFolder(exe string) error {
	programFiles, err := windows.KnownFolderPath(
		windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil || programFiles == "" {
		if err == nil {
			err = errors.New("the path is empty")
		}
		return fmt.Errorf("finding where Program Files is: %w", err)
	}
	folder := filepath.Join(programFiles, ProgramFolder)
	dir := filepath.Dir(exe)
	if !strings.EqualFold(dir, folder) {
		return fmt.Errorf("%w: they are in %s, and must be in %s "+
			"(the folder %q in Program Files), where only administrators "+
			"can change them. Copy them there and run install from there",
			ErrNotInProgramFolder, dir, folder, ProgramFolder)
	}
	for _, name := range requiredFiles {
		if _, err := os.Stat(filepath.Join(folder, name)); err != nil {
			return fmt.Errorf("%s is not in %s: %w", name, folder, err)
		}
	}
	// The folder of the .cx files is made now, so that an administrator
	// finds it (playbook, M4). It is made before the folder around it
	// gets its protection, and gets the same: only administrators can
	// change what is in it.
	cx := filepath.Join(folder, cxPrograms)
	if err := os.MkdirAll(cx, 0o755); err != nil {
		return fmt.Errorf("making the folder %s of the CX programs: %w", cx, err)
	}
	if err := state.SecureTree(folder, programDirSDDL,
		programFileSDDL); err != nil {
		return fmt.Errorf("giving %s its protection: %w", folder, err)
	}
	return nil
}

func uninstall() (err error) {
	if err := requireAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("reaching the service control manager: %w", err)
	}
	defer func() {
		err = closeError(err, "the connection to the service control manager",
			m.Disconnect())
	}()

	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s = nil // it is not installed
	} else if err != nil {
		return fmt.Errorf("opening the service: %w", err)
	}
	if s != nil {
		defer func() { err = closeError(err, "the service", s.Close()) }()
		if err := stopService(s, stopTimeout); err != nil {
			return fmt.Errorf("the service did not stop: %w", err)
		}
		if err := s.Delete(); err != nil {
			return fmt.Errorf("removing the service: %w", err)
		}
	}

	// The rules go with the service, and first of what is left. The ones
	// of the firewall: no port stays open for a program that is not there,
	// and no rule lets what it let pass come in. The ones of the network
	// lock that stay (the kill switch on) (M6): no rule of ours is left in
	// the system. Each goes although the other cannot, and although the
	// adapter cannot be taken away (S4-12).
	var errs []error
	errs = append(errs, (Firewall{}).RemoveRules())
	if _, err := (lock.Locker{}).Disable(); err != nil {
		errs = append(errs, fmt.Errorf("the service is gone, but the rules of "+
			"the network lock could not all be taken off: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	// With the service gone the adapter is gone too: it exists only
	// while the server runs. One that a crash left is removed now.
	if err := removeTheDevice(device.Name); err != nil {
		return err
	}
	if err := eventlog.Remove(Name); err != nil &&
		!errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("removing %s as a source of the event log: %w", Name, err)
	}
	// And the task that starts tuntap at sign-in goes with the service:
	// there is nothing left for it to control.
	if err := removeSignInWithService(); err != nil {
		return fmt.Errorf("the service is gone, but the task that starts "+
			"tuntap at sign-in could not be taken away: %w", err)
	}
	// And the folder of the programs goes out of the PATH of the machine
	// (M6). It stays in when the service was not installed from it.
	folder, err := programFolder()
	if err != nil {
		return err
	}
	if _, err := removeFromPath(folder); err != nil {
		return fmt.Errorf("the service is gone, but the folder %s could not "+
			"be taken out of the PATH of the machine: %w", folder, err)
	}
	return nil
}

// serviceRuns says whether the service has a process: it is starting,
// running, pausing or paused. Stopping and stopped it has none to speak of.
func serviceRuns(st svc.Status) bool {
	switch st.State {
	case svc.Stopped, svc.StopPending:
		return false
	}
	return true
}

// mustQuery is the state of the service; install has just opened it.
func mustQuery(s *mgr.Service) svc.Status {
	st, err := s.Query()
	if err != nil {
		return svc.Status{State: svc.Stopped}
	}
	return st
}

// stopService asks the service to stop, unless it is stopped or stopping,
// and waits until it has.
func stopService(s *mgr.Service, timeout time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("checking whether the service is running: %w", err)
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil &&
			!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) &&
			!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("asking the service to stop: %w", err)
		}
	}
	if err := waitService(s, svc.Stopped, timeout); err != nil {
		return fmt.Errorf("it did not stop: %w", err)
	}
	return nil
}

// waitService waits until the service has the state want.
func waitService(s *mgr.Service, want svc.State,
	timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			// The service is "running" only once the server is ready
			// (serviceLoop). So it failed before that, and said why.
			return fmt.Errorf("it stopped again with exit code %d, "+
				"before the server was ready. The event log says why "+
				"(Event Viewer, Windows Logs, Application)",
				st.Win32ExitCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after %v it is still %s", timeout, stateName(st.State))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// stateName is a state of the service in words.
func stateName(st svc.State) string {
	switch st {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continuing"
	case svc.PausePending:
		return "pausing"
	case svc.Paused:
		return "paused"
	}
	return fmt.Sprintf("in state %d", st)
}

func runService(run RunFunc) error {
	inService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf(
			"finding out whether Windows started this program as a "+
				"service: %w", err)
	}
	if !inService {
		return errors.New(
			`this program was not started by Windows as a service. ` +
				`To run the server in a console, use "tuntap run"`)
	}
	return svc.Run(Name, &handler{run: run})
}

// handler is the service for golang.org/x/sys/windows/svc.
type handler struct {
	run      RunFunc
	eventLog *eventlog.Log // nil when it could not be opened
	// noEventLog is for the tests. They must not write to the event log
	// of the machine: report goes to the standard logger then.
	noEventLog bool
}

// Execute is the service, as golang.org/x/sys/windows/svc calls it. It
// returns when the service ends. The life of the server is in
// serviceLoop (svc.go); this adds what is Windows: the states as the
// service control manager takes them, its requests, and the event log.
//
// The service is "running" for Windows only once the server called ready
// (serviceLoop). So "install" cannot say that all went well while the
// server is about to fail.
func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest,
	s chan<- svc.Status) (bool, uint32) {
	if !h.noEventLog {
		if el, err := eventlog.Open(Name); err == nil {
			h.eventLog = el
			defer logClose("the event log", el)
		} else {
			// report sends the messages to the log of the server
			// instead.
			log.Printf("the event log of Windows cannot be opened: %v", err)
		}
	}

	// What the manager asks. A stop goes to the loop as a closed
	// channel; a question about the state is answered here. done ends
	// this when the loop has returned.
	stop, done := make(chan struct{}), make(chan struct{})
	defer close(done)
	go func() {
		for {
			var c svc.ChangeRequest
			select {
			case <-done:
				return
			case c = <-r:
			}
			switch c.Cmd {
			case svc.Interrogate:
				select {
				case s <- c.CurrentStatus:
				case <-done:
					return
				}
			case svc.Stop, svc.Shutdown:
				close(stop)
				return
			}
		}
	}()
	return false, serviceLoop(h.run, stop, toSCM{s}, stopGrace, h.report)
}

// toSCM reports the states of the service to the service control manager.
type toSCM struct{ s chan<- svc.Status }

func (t toSCM) starting(waitHint time.Duration) {
	t.s <- svc.Status{State: svc.StartPending,
		Accepts:  svc.AcceptStop | svc.AcceptShutdown,
		WaitHint: uint32(waitHint.Milliseconds())}
}

func (t toSCM) running() {
	t.s <- svc.Status{State: svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown}
}

func (t toSCM) stopping(waitHint time.Duration) {
	t.s <- svc.Status{State: svc.StopPending, CheckPoint: 1,
		WaitHint: uint32(waitHint.Milliseconds())}
}

// report writes msg to the event log. When the event log is not open, or
// does not take the message, it goes to the standard logger instead:
// the server has sent that to its log file (rule C4: an error is never
// dropped).
func (h *handler) report(kind uint16, id uint32, msg string) {
	if h.eventLog == nil {
		log.Printf("the event log is not open. The message for it: %s", msg)
		return
	}
	var err error
	switch kind {
	case eventErrorKind:
		err = h.eventLog.Error(id, msg)
	case eventWarningKind:
		err = h.eventLog.Warning(id, msg)
	default:
		err = h.eventLog.Info(id, msg)
	}
	if err != nil {
		log.Printf("the event log did not take a message: %v. "+
			"The message: %s", err, msg)
	}
}

// eventSourceKnown says whether the event log has a source with this
// name.
func eventSourceKnown(name string) (bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		eventLogSourcesKey+`\`+name, registry.QUERY_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, key.Close()
}

// closeError is for the end of a function that holds something open
// (rule C4: an error is never dropped). It gives err, with the error of
// the close added. Use it in a defer, with a named result:
//
//	defer func() { err = closeError(err, "the service", s.Close()) }()
func closeError(err error, what string, closeErr error) error {
	if closeErr == nil {
		return err
	}
	return errors.Join(err, fmt.Errorf("closing %s: %w", what, closeErr))
}

// logClose closes c when the function ends. An error of the close goes
// to the standard logger, as report does.
func logClose(what string, c io.Closer) {
	if err := c.Close(); err != nil {
		log.Printf("closing %s: %v", what, err)
	}
}

func runConsole(to io.Writer, run RunFunc) error {
	if to == nil {
		to = os.Stderr
	}
	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(to,
		"the service of tuntap runs in this console until Ctrl+C is pressed.")
	return run(ctx, func() {
		fmt.Fprintln(to,
			"the service of tuntap is ready: commands can connect now.")
	})
}
