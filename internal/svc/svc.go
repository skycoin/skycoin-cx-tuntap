package svc

import (
	"context"
	"errors"
)

// Name is the name of the service: "tuntap". The event log of Windows
// uses it too.
const Name = "tuntap"

// ServiceCommand is the argument that Windows gives tuntap-server when it
// starts the service. The service is installed with it.
const ServiceCommand = "service"

// ErrUnsupported says that this system has no service yet: it comes with
// M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New(
	"the service is not supported on this system yet")

// RunFunc is the server. It runs until ctx ends, stops everything it
// started, and only then returns.
type RunFunc func(ctx context.Context) error

// InstallOptions says what Install uses.
type InstallOptions struct {
	// ExePath is tuntap-server.exe, the program that Windows starts. ""
	// is the program that runs now.
	ExePath string
}

// Install installs the service and starts it. Installed again, it brings
// the configuration of the service up to date and starts it when it does
// not run. It needs administrator rights.
func Install(opts InstallOptions) error { return install(opts) }

// Uninstall stops the service and removes it, and removes the adapter. It
// needs administrator rights.
func Uninstall() error { return uninstall() }

// RunService runs the server as the service of Windows. Windows must have
// started the program for that; it returns when Windows stops it.
func RunService(run RunFunc) error { return runService(run) }

// RunConsole runs the server in this console, for debugging. It returns
// when the user presses Ctrl+C or closes the console.
func RunConsole(run RunFunc) error { return runConsole(run) }
