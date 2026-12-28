//go:build linux && !android && !purego

package desktop

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// windowProgram is the program of the window on Linux (cmd/tuntap-window). It is
// in the folder of tuntap.
const windowProgram = "tuntap-window"

// start is the window for tuntap itself, which has none in it on Linux: the
// program of the window takes the place of this one.
func start(opts Options) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding the folder of tuntap: %w", err)
	}
	return launch(filepath.Join(filepath.Dir(exe), windowProgram), opts.Args)
}

// launch returns only when the program could not be started.
func launch(program string, args []string) error {
	err := syscall.Exec(program, append([]string{program}, args...), os.Environ())
	return fmt.Errorf("the window of tuntap cannot be started: %w", &os.PathError{Op: "exec", Path: program, Err: err})
}
