package svc

import "io"

// Android has no service of the machine: the server is part of an app
// (docs/design/M8-android.md). So every part here fails with ErrUnsupported.

func install(InstallOptions) error { return ErrUnsupported }

func uninstall() error { return ErrUnsupported }

func runService(RunFunc) error { return ErrUnsupported }

func runConsole(io.Writer, RunFunc) error { return ErrUnsupported }

func startTheService() error { return ErrUnsupported }
