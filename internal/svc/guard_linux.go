//go:build !android

package svc

import (
	"context"
	"errors"
	"io"
	"log"
)

// The guard of the service on Linux. When a server dies, its adapter goes with
// it, and so do its CX processes (cxproc_linux.go). The rules of the network
// lock stay in the kernel, the DNS servers may be in /etc/resolv.conf, and what
// a CX program started may still run.
//
// systemd runs "tuntap guard" after the service ended, in whatever way
// (ExecStopPost, svc_linux.go). It takes away what was left, and ends. With the
// kill switch on the rules stay: that is what it is for. A server in a console
// ("tuntap run") has nobody who does that when it is killed: the next server
// does it, before it starts.

// errServerRuns says that the guard has nothing to do yet.
var errServerRuns = errors.New("the server of tuntap runs, and what it made is in use")

func runGuard(io.Reader, io.Writer) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if serverAnswers() {
		return errServerRuns
	}
	return cleanAfterServer()
}

// guarded is run, after what a server that was killed left is gone. A server
// that is not root, or not alone, fails in run, which says why: nothing is done
// for it.
func guarded(run RunFunc) RunFunc {
	return func(ctx context.Context, ready func()) error {
		if euid() == 0 && !serverAnswers() {
			// No other server runs, so nobody uses these any more.
			if err := errors.Join(cleanAfterServer(), cleanFiles()); err != nil {
				log.Printf("what a service before this one left: %v", err)
			}
		}
		return run(ctx, ready)
	}
}
