//go:build darwin || (linux && !android)

package svc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What the service is on macOS and on Linux alike. The files svc_darwin.go
// (launchd) and svc_linux.go (systemd) have the rest.

// ErrNotInProgramFolder says that the program files are not in the folder
// that only root can change.
var ErrNotInProgramFolder = errors.New(
	"the program files are not in the folder where only root can change them")

// requiredFiles must be in the program folder: tuntap, which the service
// runs, and cx, which the CX manager starts.
var requiredFiles = []string{"tuntap", "cx"}

// programFolder is ProgramFolder. A test points it at a folder of its own.
var programFolder = ProgramFolder

// startTimeout is how long install and "service start" wait for the server.
// How long the service gives the server to stop is stopGrace, in svc.go.
const startTimeout = 30 * time.Second

// What install, uninstall and "service start" ask of the system. Tests
// stand in for them, so that nothing is installed in a test that is not run
// by root.
var (
	admin           = state.IsAdmin
	openState       = func(dir string) (stateStore, error) { return state.Open(dir) }
	secureProgram   = state.SecureProgramTree
	disableLock     = func() (bool, error) { return (lock.Locker{}).Disable() }
	serverAnswers   = serverAnswersOnSocket
	removeTheDevice = device.Remove
	// makeTheAccount makes the account the CX processes run as, and
	// deleteTheAccount takes it away (cxaccount_*.go).
	makeTheAccount   = func() error { _, err := ensureCXUser(); return err }
	deleteTheAccount = deleteCXUser
)

// programToInstall is the program that the system is to start: the path as it
// is on the disk, with no link in it. That one is compared with the folder of
// the programs.
func programToInstall(opts InstallOptions) (string, error) {
	exe := opts.ExePath
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return "", fmt.Errorf("finding the path of this program: %w", err)
		}
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return exe, nil
}

// makeState makes the state folder and config.json, so that the
// administrator finds them, and nothing has to be made when the service
// starts. A file that is there must be usable, or the service starts with the
// adapter down: that is said now.
func makeState() error {
	store, err := openState(state.DefaultDir())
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
	_, err = store.Load()
	return err
}

func requireAdmin() error {
	if !admin() {
		return state.ErrNotAdmin
	}
	return nil
}

// stateStore is what install needs of the state folder (package state).
type stateStore interface {
	Dir() string
	Save(state.Config) error
	Load() (state.Config, error)
}

// protectProgramFolder checks that the program files are where only root
// can change them, and gives the folder its rights.
func protectProgramFolder(exe string) error {
	dir := filepath.Dir(exe)
	if dir != programFolder {
		return fmt.Errorf("%w: they are in %s, and must be in %s, where "+
			"only root can change them. Copy them there and run install "+
			"from there with sudo", ErrNotInProgramFolder, dir, programFolder)
	}
	for _, name := range requiredFiles {
		if _, err := os.Stat(filepath.Join(programFolder, name)); err != nil {
			return fmt.Errorf("%s is not in %s: %w", name, programFolder, err)
		}
	}
	// The folder of the .cx files is made now, so that an administrator
	// finds it (playbook, M4). It gets the rights of the folder around it:
	// only root can change what is in it.
	cx := filepath.Join(programFolder, cxPrograms)
	if err := os.MkdirAll(cx, 0o755); err != nil {
		return fmt.Errorf("making the folder %s of the CX programs: %w", cx, err)
	}
	if err := secureProgram(programFolder); err != nil {
		return fmt.Errorf("giving %s its rights: %w", programFolder, err)
	}
	return nil
}

// writeSystemFile writes data to name as a file of the system: made by
// root, with the rights 0644, whole at once (a new file takes the place
// of the old one) or not at all.
func writeSystemFile(name string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+"-*")
	if err != nil {
		return err
	}
	from := tmp.Name()
	if err := tmp.Close(); err != nil {
		return errors.Join(err, os.Remove(from))
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(from))
		}
	}()
	// CreateTemp made the file for us alone; the system reads it.
	if err := os.WriteFile(from, data, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", from, err)
	}
	if err := os.Chmod(from, 0o644); err != nil {
		return err
	}
	if err := os.Rename(from, name); err != nil {
		return fmt.Errorf("putting %s in the place of the old one: %w", name, err)
	}
	return nil
}

// serverAnswersOnSocket is serverAnswers: it opens the socket of the
// server and closes it again.
func serverAnswersOnSocket() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := ipc.DialContext(ctx)
	if err != nil {
		return false
	}
	return conn.Close() == nil
}

// serveUntilAsked runs the server until the system asks it to stop, with
// SIGTERM. Ctrl+C ends it too. states is what is told of it.
func serveUntilAsked(run RunFunc, states serviceStates) error {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	stop, done := make(chan struct{}), make(chan struct{})
	defer close(done)
	go func() {
		// Ends when the service ended (done), or asks for the stop.
		select {
		case <-signals:
			close(stop)
		case <-done:
		}
	}()
	code := serviceLoop(guarded(run), stop, states, stopGrace, serviceLog)
	if code != 0 {
		return fmt.Errorf("the service ended with exit code %d; the logs in "+
			"%s say why", code, state.DefaultDir())
	}
	return nil
}

// serviceLog gets the messages that go to the event log on Windows: why the
// service ended. They go to the standard error, which launchd keeps in
// output.log, and systemd in the journal: the server closed its log file when
// it ended, and what the standard logger writes after that is lost.
func serviceLog(_ uint16, _ uint32, msg string) {
	fmt.Fprintf(serviceErrors, "%s tuntap: %s\n", time.Now().UTC().Format("2006/01/02 15:04:05"), msg)
}

// serviceErrors is where serviceLog writes. A test stands in for it.
var serviceErrors io.Writer = os.Stderr

// runConsole is RunConsole.
func runConsole(to io.Writer, run RunFunc) error {
	if to == nil {
		to = os.Stderr
	}
	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := noNewPrivileges(); err != nil {
		fmt.Fprintln(to, "note: a CX program may get other rights here than in the service:", err)
	}
	fmt.Fprintln(to,
		"the service of tuntap runs in this console until Ctrl+C is pressed.")
	return guarded(run)(ctx, func() {
		fmt.Fprintln(to,
			"the service of tuntap is ready: commands can connect now.")
	})
}
