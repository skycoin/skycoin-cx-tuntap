package svc

import (
	"fmt"
	"os"
	"path/filepath"
)

// CXProcesses starts the processes of the CX manager as this system needs
// them, and says how they are ended (package cxmgr). It keeps nothing:
// what is kept is in each Tree it returns.
//
// On Windows (cxproc_windows.go) the server puts itself in a job object
// before launching any CX process, and starts each instance process
// suspended so it is put in its own job object (with its memory limit and
// below-normal priority) before its first instruction runs. If either job
// cannot be set up or assigned, the process is ended and Start fails. A
// job ends its processes when its last handle closes, so nothing that the
// server started outlives the server, and a stop ends the process with
// all it started.
//
// On macOS and Linux (cxproc_other.go) a process is in a process group of
// its own. Asking it to end is SIGTERM to the group, and killing it is
// SIGKILL to the group.
//
// On both (cxproc_darwin.go, cxproc_linux.go) the process does not run as
// root, the account of the service, but as the account of the CX processes
// (cxaccount_unix.go), with the folder of its instance as its own.
//
// Neither system is asked for a limit on its memory: the tree watches it and ends
// it when it uses more than it may (cxmemory_other.go). And there is no job
// object: what the process started outlives a server that dies. On Linux the
// process itself does not (cxproc_linux.go).
//
// The manager itself is the same code on every system (package cxmgr).
type CXProcesses struct{}

// cxPrograms is the folder in the folder of the programs that the .cx
// files come from: the only folder that a CX instance may run a program
// from, and one that only administrators can change, as the folder around
// it. It is named in the files of each system (cxproc_*.go): "cx" on
// Windows, where the program is cx.exe; and "cx-files" on macOS and on
// Linux, where the program has its official name, cx.

// CXPlace says where the cx program is and where the .cx files come from.
type CXPlace struct {
	// Program is the cx program, next to the program that runs.
	Program string
	// Programs is the folder that the .cx files come from.
	Programs string
}

// CXFiles says where the cx program is and where the .cx files come from:
// both in the folder of the program that runs, tuntap. The build
// puts cx next to the programs, and install makes the folder.
func CXFiles() (CXPlace, error) {
	exe, err := os.Executable()
	if err != nil {
		return CXPlace{}, fmt.Errorf("finding the folder of the programs: %w", err)
	}
	dir := filepath.Dir(exe)
	return CXPlace{Program: filepath.Join(dir, cxProgram),
		Programs: filepath.Join(dir, cxPrograms)}, nil
}
