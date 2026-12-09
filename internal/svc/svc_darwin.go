//go:build darwin

package svc

import "io"

// The service of macOS (launchd) comes with M7. Until then every part
// fails with ErrUnsupported.

func install(InstallOptions) error { return ErrUnsupported }

func uninstall() error { return ErrUnsupported }

func runService(RunFunc) error { return ErrUnsupported }

func runConsole(io.Writer, RunFunc) error { return ErrUnsupported }
