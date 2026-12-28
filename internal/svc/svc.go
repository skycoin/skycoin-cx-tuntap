package svc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Name is the name of the service: "tuntap". The event log of Windows
// uses it too.
const Name = "tuntap"

// ServiceCommand is the argument that the system gives tuntap when it
// starts the service: the service control manager of Windows, launchd on
// macOS, and systemd on Linux. The service is installed with it.
const ServiceCommand = "service"

// ErrUnsupported says that this system has no service: Android.
var ErrUnsupported = errors.New(
	"the service is not supported on this system")

// RunFunc is the server. It runs until ctx ends, stops everything it
// started, and only then returns.
//
// It calls ready once, when clients can connect. Until then the service is
// starting. A server that fails before calls no ready and returns its
// error.
type RunFunc func(ctx context.Context, ready func()) error

// stopGrace is how long the service gives the server to stop. The API gives
// a request that runs when it stops api.ShutdownTimeout to end by itself.
// After that it waits until the request has returned, however long that
// takes, since a call into the adapter cannot be ended from outside
// (api.Server.Serve). So the service is the one that bounds the stop: when
// the server has not stopped in stopGrace, the service ends, and with it
// what still runs (serviceLoop).
const stopGrace = 30 * time.Second

// What the service tells its manager about how long it takes.
const (
	startWaitHint = 5 * time.Second
	stopWaitHint  = stopGrace + 5*time.Second
)

// Kinds of messages for the event log, as Windows numbers them.
const (
	eventErrorKind   uint16 = 1
	eventWarningKind uint16 = 2
)

// Event identifiers, as EventCreate.exe numbers them.
const (
	eventWarning uint32 = 2
	eventError   uint32 = 3
)

// exitCode is 0 for no error and 1 for an error. With the exit code 1
// Windows starts the service again (see recoveryActions on Windows).
func exitCode(err error) uint32 {
	if err != nil {
		return 1
	}
	return 0
}

// serviceStates is what a service manager is told about its service. The
// service control manager of Windows stands behind it in the service,
// systemd on Linux, and launchd on macOS, which has no states to be told; a
// fake stands behind it in the tests.
type serviceStates interface {
	// starting says that the service starts, and how long that takes at
	// most. The service can be stopped from then on.
	starting(waitHint time.Duration)
	// running says that the service runs: clients can connect.
	running()
	// stopping says that the service stops, and how long that takes at
	// most.
	stopping(waitHint time.Duration)
}

// serviceLoop is the life of the server in a service, from the start to
// the end. It returns the exit code of the service.
//
// stop is closed when the manager asks the service to stop. event gets
// what goes to the event log. grace is how long the server gets to stop.
//
// "running" is said once the server called ready, and never when the
// server ended before.
//
// The exit code is 0 when the manager asked for the stop, also when the
// server gave an error then: that goes to the event log, and the manager
// must not start the service again after a stop that was asked for. It is
// 1 when the server ended by itself with an error.
//
// When the server does not stop in grace, the service ends without it.
func serviceLoop(run RunFunc, stop <-chan struct{}, states serviceStates,
	grace time.Duration, event func(kind uint16, id uint32, msg string),
) uint32 {
	states.starting(startWaitHint)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		// ready may be called once. A server that calls it twice does
		// not end the service with a panic.
		var once sync.Once
		serverDone <- run(ctx, func() { once.Do(func() { close(ready) }) })
	}()
	var readyNow <-chan struct{} = ready // nil once "running" was said

	for {
		select {
		case <-stop:
			states.stopping(stopWaitHint)
			cancel()
			var err error
			select {
			case err = <-serverDone:
			case <-time.After(grace):
				event(eventWarningKind, eventWarning,
					"tuntap did not stop in time. It is ended.")
			}
			if err != nil {
				event(eventErrorKind, eventError, fmt.Sprintf(
					"tuntap ended with an error when it was stopped: %v",
					err))
			}
			return 0
		case <-readyNow:
			states.running()
			readyNow = nil
		case err := <-serverDone:
			// The server ended although nobody asked.
			if err != nil {
				event(eventErrorKind, eventError, fmt.Sprintf(
					"tuntap ended with an error: %v", err))
			}
			return exitCode(err)
		}
	}
}

// InstallOptions says what Install uses.
type InstallOptions struct {
	// ExePath is the program that the system starts: tuntap.exe on Windows,
	// tuntap on macOS and Linux. "" is the program that runs now.
	ExePath string
}

// Install installs the service and starts it. Installed again, it brings
// the configuration of the service up to date and starts it anew. It
// returns when the server is ready, or when it did not come up. It needs
// administrator rights.
func Install(opts InstallOptions) error { return install(opts) }

// Uninstall stops the service and removes it, and removes the adapter. It
// needs administrator rights.
func Uninstall() error { return uninstall() }

// RunService runs the server as the service of the system: the service of
// Windows, the daemon of launchd on macOS, or the service of systemd on
// Linux. The system must have
// started the program for that; it returns when the system stops it.
func RunService(run RunFunc) error { return runService(run) }

// RunConsole runs the server in this console, for debugging. It returns
// when the user presses Ctrl+C or closes the console. to is where it says
// that it runs: the console of the program that started tuntap, which a
// program without a console takes itself (internal/program). nil is the
// standard error.
func RunConsole(to io.Writer, run RunFunc) error { return runConsole(to, run) }
