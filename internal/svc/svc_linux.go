//go:build linux

package svc

import "io"

// The service of Linux (systemd) comes with M9. Until then every part
// fails with ErrUnsupported.

func install(InstallOptions) error { return ErrUnsupported }

func uninstall() error { return ErrUnsupported }

func runService(RunFunc) error { return ErrUnsupported }

func runConsole(io.Writer, RunFunc) error { return ErrUnsupported }
