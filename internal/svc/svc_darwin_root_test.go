//go:build darwin

package svc

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
)

// What only root can do, for real (roottest): the service is handed to
// launchd of this machine and taken out of it again, with the tools of
// the system. A machine with the service of tuntap on it is left alone
// (the test would take it out). The program of the service is a script
// that stands in for tuntap. The plist is written where launchd reads
// it, and taken away at the end, with the service.

// serviceScript is the stand-in for "tuntap service": it says that it
// runs, under which account and with which name of a service, and stays
// until launchd asks it to stop. It prints a line, as the service does:
// what it prints goes to the file launchd keeps for it.
const serviceScript = `#!/bin/sh
echo "XPC_SERVICE_NAME=$XPC_SERVICE_NAME uid=$(id -u)" > __ALIVE__
echo "the service runs as $(id -u)"
trap 'exit 0' TERM
while :; do sleep 1; done
`

// TestTheServiceRunsUnderLaunchdAsRoot: launchd starts the program as
// root with the name of the service, starts it again when it ends with an
// error, and ends it when the service is taken out.
func TestTheServiceRunsUnderLaunchdAsRoot(t *testing.T) {
	roottest.Asked(t)
	if j, err := askJob(); err != nil {
		t.Fatal(err)
	} else if j.loaded {
		t.Skipf("the service %s is installed on this machine (%+v): the test would take it out",
			Label, j)
	}
	if _, err := os.Stat(plistFile()); err == nil {
		t.Skipf("%s is on this machine; the test would take its place", plistFile())
	}
	t.Cleanup(func() {
		if err := bootout(); err != nil {
			t.Error(err)
		}
		if err := os.Remove(plistFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Error(err)
		}
	})
	folder := t.TempDir()
	// As install sees it, with no link in it.
	if real, err := filepath.EvalSymlinks(folder); err == nil {
		folder = real
	}
	oldFolder := serviceOutputFolder
	serviceOutputFolder = func() string { return folder }
	t.Cleanup(func() { serviceOutputFolder = oldFolder })
	alive := filepath.Join(folder, "alive.txt")
	exe := filepath.Join(folder, "tuntap")
	if err := os.WriteFile(exe, []byte(strings.ReplaceAll(serviceScript, "__ALIVE__", alive)), 0o755); err != nil {
		t.Fatal(err)
	}
	theServerAnswers(t, func() bool {
		_, err := os.Stat(alive)
		return err == nil
	})

	if err := writePlist(exe); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(plistFile())
	if st, ok := info.Sys().(*syscall.Stat_t); err != nil || !ok || st.Uid != 0 || info.Mode().Perm() != 0o644 {
		t.Errorf("the plist of the service: %v, %v; want root's with 0644", err, info)
	}
	if err := bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := waitReady(startTimeout); err != nil {
		t.Fatal(err)
	}
	j, err := askJob()
	if err != nil || !j.loaded || j.pid == 0 || j.runs != 1 {
		t.Fatalf("launchd says %+v, %v; want the service running, started once", j, err)
	}
	say, err := os.ReadFile(alive)
	if err != nil || !strings.Contains(string(say), "XPC_SERVICE_NAME="+Label) ||
		!strings.Contains(string(say), "uid=0") {
		t.Errorf("the service says %q, %v; want that launchd started it as root, with the name "+
			"of the service", say, err)
	}

	// A service that ends with an error is started again (KeepAlive).
	if err := syscall.Kill(j.pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	again := j
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		if again, err = askJob(); err != nil {
			t.Fatal(err)
		}
		if again.pid != 0 && again.pid != j.pid {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if again.pid == 0 || again.pid == j.pid || again.runs != 2 {
		t.Errorf("launchd says %+v after the service was killed; want it running again with another process, started twice", again)
	}
	if err := waitReady(startTimeout); err != nil {
		t.Fatal(err)
	}

	// Taken out, the process is gone.
	if err := bootout(); err != nil {
		t.Fatal(err)
	}
	if j, err := askJob(); err != nil || j.loaded {
		t.Errorf("launchd says %+v, %v; want the service gone", j, err)
	}
	if !goneIn(again.pid, 10*time.Second) {
		t.Errorf("the process %d of the service runs still", again.pid)
	}
	if _, err := os.Stat(serviceOutput()); err != nil {
		t.Errorf("launchd keeps what the service prints in %s: %v", serviceOutput(), err)
	}
}

// goneIn says whether no process has the pid any more in time.
func goneIn(pid int, howLong time.Duration) bool {
	for deadline := time.Now().Add(howLong); time.Now().Before(deadline); {
		if processGone(pid) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return processGone(pid)
}
