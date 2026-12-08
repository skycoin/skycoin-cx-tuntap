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
// On Windows (cxproc_windows.go) the server puts itself in a job object,
// and each process of an instance in a job object of its own, with the
// memory limit of the instance. A job ends its processes when its last
// handle closes, so nothing that the server started outlives the server,
// and a stop ends the process with all it started: as long as the job
// could be made and the process is in it (R4-01, S4-02).
//
// On macOS and Linux (cxproc_other.go) a process is in a process group of
// its own. Asking it to end is SIGTERM to the group, and killing it is
// SIGKILL to the group.
//
// The manager itself is the same code on every system (package cxmgr).
type CXProcesses struct{}

// cxPrograms is the folder in the folder of the programs that the .cx
// files come from: the only folder that a CX instance may run a program
// from, and one that only administrators can change, as the folder around
// it.
const cxPrograms = "cx"

// CXPlace says where the cx program is and where the .cx files come from.
type CXPlace struct {
	// Program is the cx program, next to the program that runs.
	Program string
	// Programs is the folder that the .cx files come from.
	Programs string
}

// CXFiles says where the cx program is and where the .cx files come from:
// both in the folder of the program that runs, tuntap-server. The build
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
