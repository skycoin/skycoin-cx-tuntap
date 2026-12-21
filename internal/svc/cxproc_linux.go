//go:build linux

package svc

import (
	"errors"
	"os/exec"
	"syscall"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// Start is cxmgr.System.Start on Linux, where the CX manager is not there
// yet (M9): it starts the process as the server, in a process group of
// its own.

func (CXProcesses) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	output, err := newCXOutput(run)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(run.Program, run.Args...)
	cmd.Dir, cmd.Env = run.Dir, cxEnvironment(run.Dir)
	stdout, stderr := output.files()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = run.Stdin, stdout, stderr
	// A process group of its own, with the process as its leader: a
	// signal reaches the process and all it started, and nothing else.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(err, output.abandon())
	}
	output.given()
	t := &cxTree{cmd: cmd, output: output, done: make(chan cxmgr.Exit, 1),
		waited: make(chan struct{})}
	go t.wait()
	return t, nil
}
