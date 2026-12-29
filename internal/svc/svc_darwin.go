//go:build darwin

package svc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The service on macOS is a daemon of launchd (playbook, M7). Install
// writes how launchd is to run it in a plist in /Library/LaunchDaemons and
// hands it to launchd with launchctl; uninstall takes it out of launchd
// and the plist away. The service runs as root, as launchd runs a daemon
// that names no UserName.
//
// launchd starts the service at every boot (RunAtLoad) and starts it
// again when it ends with an error (KeepAlive with SuccessfulExit false):
// the exit code is what serviceLoop gives (svc.go), 0 after a stop that
// was asked for and 1 after an error. launchd keeps a job from starting
// twice within ten seconds (its ThrottleInterval), so a service that
// fails at once is not started in a loop.
//
// launchd has no state to be told, as the service control manager of
// Windows has: it sees a process, or none. That the server is ready is
// seen here on its socket (waitReady).
//
// What goes wrong before the server has a log file goes to the standard
// logger, and so to the file that launchd keeps for what the service
// prints (output.log in the state folder). What goes wrong after is in
// the log of the server (tuntap.log there).

// ProgramFolder is the one folder where the program files may be on macOS:
// "tuntap" below /Library/PrivilegedHelperTools, where the tools are that
// launchd runs as root. Only root can change what is in it, so no other
// account can give the service another program to run (playbook, M1 and
// section 8.2).
const ProgramFolder = "/Library/PrivilegedHelperTools/tuntap"

// Label is how launchd names the service, and how its plist is named in
// /Library/LaunchDaemons.
const Label = "com.skycoin.tuntap"

// launchctlTool is launchctl, by its full path: no folder of a normal
// account is asked for it.
const launchctlTool = "/bin/launchctl"

// pathsFile is the file in /etc/paths.d that puts the program folder in
// the PATH of the machine (M6): path_helper reads every file there into
// the PATH of a new terminal.
const pathsFile = "tuntap"

// launchctlTimeout is how long launchctl may take: longer than launchd waits
// for a service to go at a bootout (ExitTimeOut in the plist).
const launchctlTimeout = 2 * time.Minute

// Where the service keeps its files. A test points them at a folder of its
// own.
var (
	launchDaemonsFolder = "/Library/LaunchDaemons"
	pathsFolder         = "/etc/paths.d"
)

// plistFile is the plist of the service.
func plistFile() string {
	return filepath.Join(launchDaemonsFolder, Label+".plist")
}

// pathsFileName is the file in /etc/paths.d.
func pathsFileName() string { return filepath.Join(pathsFolder, pathsFile) }

// serviceOutput is where launchd keeps what the service prints.
func serviceOutput() string {
	return filepath.Join(serviceOutputFolder(), "output.log")
}

// serviceOutputFolder is the folder of what the service prints: the state
// folder of the machine. A test points it at a folder of its own.
var serviceOutputFolder = state.DefaultDir

// What install, uninstall and "service start" ask of macOS alone (what they
// ask of every system is in svc_unix.go). Tests stand in for them, so that
// nothing is installed and nothing is asked of launchd in a test that is not
// run by root (svc_darwin_root_test.go).
var (
	installLock    = func() error { return (lock.Locker{}).Install() }
	uninstallLock  = func() error { return (lock.Locker{}).Uninstall() }
	launchctl      = runLaunchctl
	addToPath      = addFolderToPath
	removeFromPath = removeFolderFromPath
	// makeTheGroup and deleteTheGroup do so with the group of the service.
	makeTheGroup   = func() error { _, err := ensureOwnGroup(); return err }
	deleteTheGroup = deleteOwnGroup
)

func install(opts InstallOptions) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	exe, err := programToInstall(opts)
	if err != nil {
		return err
	}
	if err := protectProgramFolder(exe); err != nil {
		return err
	}
	if err := makeState(); err != nil {
		return err
	}

	// There is no rule of a firewall to make or to take away on macOS.
	// The network lock keeps its rules in its own anchor of pf, which
	// install makes known to pf, with its file: the rules come with the
	// engine (package lock).
	if err := installLock(); err != nil {
		return err
	}
	// The account the CX processes run as is made now too. The service
	// makes it when it is not there, but it is a thing of the machine, and
	// the administrator is to learn now that it could not be made.
	if err := makeTheAccount(); err != nil {
		return err
	}
	if err := makeTheGroup(); err != nil {
		return err
	}

	// The plist comes before the service that may run is taken out of
	// launchd: when it cannot be written, that one keeps running.
	if err := writePlist(exe); err != nil {
		return err
	}
	// A service that launchd knows is taken out first, after it ended: what
	// it ran is a version before this one (these files before they were
	// replaced, or another plist), and after the install the program of
	// the install is to answer.
	if err := bootout(); err != nil {
		return fmt.Errorf("the service that ran, of the version before, "+
			"could not be stopped: %w", err)
	}
	if err := bootstrap(); err != nil {
		return err
	}
	if err := waitReady(startTimeout); err != nil {
		return fmt.Errorf("the service did not come up: %w", err)
	}

	// The PATH of the machine comes at the end, when everything else is
	// there: a PATH to a folder with no program in it would be a way to
	// nowhere. It is changed only when the folder is not in it (M6).
	if err := addToPath(programFolder); err != nil {
		return fmt.Errorf("the service is installed, but the PATH of the "+
			"machine could not be changed to hold %s: %w", programFolder, err)
	}
	return nil
}

// launchdPlist is what launchd reads about the service: the program with
// the argument that says it is the service; started at every boot and
// again after an error; given stopGrace and five seconds to stop, then
// killed; and what it prints kept in output.log.
func launchdPlist(exe string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlText(exe) + `</string>
		<string>` + ServiceCommand + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ExitTimeOut</key>
	<integer>` + strconv.Itoa(exitTimeOut()) + `</integer>
	<key>StandardOutPath</key>
	<string>` + xmlText(serviceOutput()) + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlText(serviceOutput()) + `</string>
</dict>
</plist>
`
}

// exitTimeOut is how many seconds launchd waits after it asks the service
// to stop before it kills it: what the service gives the server to stop,
// and five more.
func exitTimeOut() int {
	return int((stopGrace + 5*time.Second) / time.Second)
}

// writePlist writes the plist of the service where launchd reads it, for
// root alone to change.
func writePlist(exe string) (err error) {
	if err := os.MkdirAll(launchDaemonsFolder, 0o755); err != nil {
		return fmt.Errorf("making %s: %w", launchDaemonsFolder, err)
	}
	if err := writeSystemFile(plistFile(), []byte(launchdPlist(exe))); err != nil {
		return fmt.Errorf("writing the plist of the service: %w", err)
	}
	return nil
}

// noService is the code launchctl ends with when there is no such service
// ("Could not find service").
const noService = 113

// runLaunchctl runs launchctl with args and returns what it printed.
func runLaunchctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), launchctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, launchctlTool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("launchctl %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// job is what launchd says of the service.
type job struct {
	// loaded says whether launchd knows the service.
	loaded bool
	// pid is the process of the service; 0 when none runs.
	pid int
	// runs is how many times launchd started the service since it was
	// loaded.
	runs int
	// ended says whether the service is ended now: no process of it runs,
	// and how launchd says the run before ended. A service that launchd
	// started again is not ended, whatever it says of that run.
	ended    bool
	exitText string
}

// askJob asks launchd about the service. One that launchd does not know is
// a job that is not loaded, and no error.
func askJob() (job, error) {
	out, err := launchctl("print", "system/"+Label)
	if exitCodeOf(err) == noService {
		return job{}, nil
	}
	if err != nil {
		return job{}, err
	}
	return parseJob(out), nil
}

// parseJob reads what "launchctl print system/<label>" says of a service.
// Only what is asked for here is read; the rest of what launchd says is
// its own.
func parseJob(out string) job {
	j := job{loaded: true}
	// How the run before ended, as launchd keeps it. It stays in what
	// launchctl prints after it started the service again.
	var exitCode, signal string
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		var value string
		switch {
		case taken(line, "pid = ", &value):
			j.pid, _ = strconv.Atoi(value)
		case taken(line, "runs = ", &value):
			j.runs, _ = strconv.Atoi(value)
		case taken(line, "last exit code = ", &value):
			exitCode = value
		case taken(line, "last terminating signal = ", &value):
			signal = value
		}
	}
	switch {
	case signal != "":
		j.exitText = "the signal " + signal
	case exitCode != "" && exitCode != "(never exited)":
		j.exitText = "exit code " + exitCode
	}
	// A service that runs is not ended, whatever launchd says of how the
	// run before ended. Read as ended, a service that launchd started
	// again after a crash was waited on for good (the root test of
	// 21 December 2026).
	j.ended = j.pid == 0 && j.exitText != ""
	return j
}

// taken says whether line begins with prefix, and gives what follows.
func taken(line, prefix string, value *string) bool {
	rest, ok := strings.CutPrefix(line, prefix)
	*value = strings.TrimSpace(rest)
	return ok
}

// bootoutWait is how long bootout waits for launchd to have forgotten the
// service: the time launchd may take to end it (ExitTimeOut), and five
// seconds more. A test makes it short.
var bootoutWait = time.Duration(exitTimeOut()+5) * time.Second

// bootout takes the service out of launchd, after ending it: launchd asks
// it to stop and waits for it (ExitTimeOut). A service that launchd does
// not know is no error.
//
// launchctl does not wait for what it asked: it returns at once, and
// launchd forgets the service only when its process ended, which is when
// the service has stopped, or when ExitTimeOut is over. Until then
// "launchctl print" names the service, with its process (the root test of
// 21 December 2026: taken out, it was still there with a pid). So it is
// waited for, as long as launchd may take and a little more.
func bootout() error {
	j, err := askJob()
	if err != nil {
		return err
	}
	if !j.loaded {
		return nil
	}
	if _, err := launchctl("bootout", "system/"+Label); err != nil &&
		exitCodeOf(err) != noService {
		return err
	}
	deadline := time.Now().Add(bootoutWait)
	for {
		j, err := askJob()
		if err != nil {
			return err
		}
		if !j.loaded {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after %v launchd still knows the service: %+v",
				bootoutWait.Round(time.Second), j)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// bootstrap hands the service to launchd, which starts it (RunAtLoad).
// The service may have been turned off with "launchctl disable": it is
// turned on again, as an install says that it is to run.
func bootstrap() error {
	if _, err := launchctl("enable", "system/"+Label); err != nil {
		return fmt.Errorf("turning the service on for launchd: %w", err)
	}
	if _, err := launchctl("bootstrap", "system", plistFile()); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	return nil
}

// waitReady waits until the server of the service answers on its socket,
// or says why it does not: a service that ended before the server was
// ready, or one that is not ready in time.
//
// The process that answers must be the one of the service, and it must
// still run a moment later: a server that is not ours may hold the socket
// ("tuntap run" in a console, or one a crash left), and the service then
// ends with an error in a moment.
func waitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		j, err := askJob()
		if err != nil {
			return err
		}
		if !j.loaded {
			return errors.New("launchd does not know the service")
		}
		if j.pid != 0 {
			if serverAnswers() {
				time.Sleep(500 * time.Millisecond)
				again, err := askJob()
				if err != nil {
					return err
				}
				if again.pid == j.pid && !again.ended {
					return nil
				}
			}
		} else if j.ended {
			return fmt.Errorf("it stopped again, with %s, before the server "+
				"was ready. The logs in %s say why", j.exitText, state.DefaultDir())
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after %v the server is not ready. The logs in "+
				"%s say why", timeout, state.DefaultDir())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// addFolderToPath puts folder in the PATH of the machine with a file in
// /etc/paths.d (pathsFile): every line of it is a folder that path_helper
// puts in the PATH of a new terminal.
func addFolderToPath(folder string) error {
	name := pathsFileName()
	if old, err := os.ReadFile(name); err == nil && pathsFileLists(old, folder) {
		return nil // it is in already, and nothing of it is changed
	}
	if err := os.MkdirAll(pathsFolder, 0o755); err != nil {
		return fmt.Errorf("making %s: %w", pathsFolder, err)
	}
	if err := writeSystemFile(name, []byte(folder+"\n")); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}

// removeFolderFromPath takes the file in /etc/paths.d away when it is
// ours: when it names the folder of the programs. A file that names
// another folder is not ours to change, and stays.
func removeFolderFromPath(folder string) error {
	name := pathsFileName()
	old, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // it is not in
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", name, err)
	}
	if !pathsFileIsOnly(old, folder) {
		return nil
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("taking %s away: %w", name, err)
	}
	return nil
}

// pathsFileLists says whether the file in /etc/paths.d names folder.
func pathsFileLists(content []byte, folder string) bool {
	return slices.Contains(pathsOf(content), folder)
}

// pathsFileIsOnly says whether the file in /etc/paths.d names folder, and
// nothing else.
func pathsFileIsOnly(content []byte, folder string) bool {
	folders := pathsOf(content)
	return len(folders) > 0 && !slices.ContainsFunc(folders,
		func(f string) bool { return f != folder })
}

// pathsOf is the folders a file in /etc/paths.d names: its lines.
func pathsOf(content []byte) []string {
	var folders []string
	for line := range strings.Lines(string(content)) {
		if line = strings.TrimSpace(line); line != "" {
			folders = append(folders, line)
		}
	}
	return folders
}

func uninstall() (err error) {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := bootout(); err != nil {
		return fmt.Errorf("the service did not stop: %w", err)
	}
	// The service does not run any more. From here on each step is made
	// although another failed: what can go goes, and what stays is said.
	var errs []error
	step := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}
	if err := os.Remove(plistFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		step("removing "+plistFile(), err)
	}
	done, err := waitForGuard()
	step("the guard", err)

	// The rules go first of what is left, also those of the network lock
	// that stay (the kill switch on) (M6). There is no rule of a firewall
	// on macOS, and no event log.
	_, err = disableLock()
	step("the rules of the network lock could not all be taken off", err)
	// And the anchor of the lock goes out of pf with them (package lock).
	step("the network lock could not be taken out of pf", uninstallLock())
	step("the DNS servers of the adapter could not be taken off", takeDNSAway())
	// The account of the CX processes goes, after its processes and its
	// folders, and the group of the service.
	step("the CX processes that a service before left could not be ended", endCXLeft())
	step("the folders of the CX instances could not be given back to root", takeCXFoldersBack())
	step("the account of the CX processes could not be taken away", deleteTheAccount())
	step("the group of the service could not be taken away", deleteTheGroup())
	// With the service gone the adapter is gone too: a utun ends with the
	// process that opened it. removeTheDevice does nothing, and says so.
	step("the adapter", removeTheDevice(device.Name))
	// And the folder of the programs goes out of the PATH of the machine
	// (M6). It stays in when the service was not installed from it.
	step(fmt.Sprintf("the folder %s could not be taken out of the PATH of the machine", programFolder),
		removeFromPath(programFolder))
	step("the files that a process which was killed left", cleanFiles())
	step("the file of the guard", done())
	if len(errs) > 0 {
		return fmt.Errorf("the service is gone, but not all of it. \"tuntap uninstall\" may be "+
			"asked again: %w", errors.Join(errs...))
	}
	return nil
}

// startTheService starts the service, as "launchctl kickstart" does, and
// returns when the server is ready: at once when it runs already.
func startTheService() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	j, err := askJob()
	if err != nil {
		return fmt.Errorf("asking launchd about the service: %w", err)
	}
	if !j.loaded {
		return ErrNotInstalled
	}
	if j.pid == 0 {
		if _, err := launchctl("kickstart", "system/"+Label); err != nil {
			return fmt.Errorf("starting the service: %w", err)
		}
	}
	if err := waitReady(startTimeout); err != nil {
		return fmt.Errorf("the service did not come up: %w", err)
	}
	return nil
}

// noNewPrivileges does nothing: macOS has no such setting, in the service
// neither.
func noNewPrivileges() error { return nil }

// runService runs the server as the service of launchd. launchd must have
// started the program for that: it gives each service it starts its name
// in the environment (XPC_SERVICE_NAME). It returns when launchd stops
// it, and the program ends with the exit code of the service.
func runService(run RunFunc) error {
	if os.Getenv("XPC_SERVICE_NAME") != Label {
		return errors.New(
			`this program was not started by launchd as a service. ` +
				`To run the server in a console, use "tuntap run"`)
	}
	return serveUntilAsked(run, launchd{})
}

// launchd is serviceStates for launchd: it is told nothing, as it has no
// states to be told. The life of the server is the same as on Windows
// (serviceLoop, in svc.go).
type launchd struct{}

func (launchd) starting(time.Duration) {}
func (launchd) running()               {}
func (launchd) stopping(time.Duration) {}

// exitCodeOf is the code a program ended with when it failed, or -1 when
// it did not end with a code.
func exitCodeOf(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}
