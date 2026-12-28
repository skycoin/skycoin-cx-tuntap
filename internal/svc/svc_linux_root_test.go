//go:build linux && !android

package svc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What only root can do, for real (roottest).

// TestTheAccountIsMadeAndTakenAwayAsRoot: useradd of the machine makes the
// account as asMadeCXUser wants it, and userdel takes it away. The files of the
// accounts are copies.
func TestTheAccountIsMadeAndTakenAwayAsRoot(t *testing.T) {
	if !roottest.Apart(t) {
		return
	}
	withoutTheAccount(t)
	user, err := ensureCXUser()
	if err != nil {
		t.Fatalf("making the account: %v", err)
	}
	again, err := ensureCXUser()
	if err != nil || again != user {
		t.Errorf("asked again, the account is %+v, %v; want %+v", again, err, user)
	}
	// A process of it is found, and ended.
	cmd := exec.Command("/usr/bin/sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: user.uid, Gid: user.gid}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if pids, err := processesOf(user.uid); err != nil || len(pids) != 1 || pids[0] != cmd.Process.Pid {
		t.Errorf("the processes of the account are %v, %v; want %d", pids, err, cmd.Process.Pid)
	}
	if err := endLeftCX(); err != nil {
		t.Errorf("ending the processes of the account: %v", err)
	}
	if err := cmd.Wait(); err == nil {
		t.Error("the process of the account ended by itself")
	}
	if err := deleteCXUser(); err != nil {
		t.Errorf("taking the account away: %v", err)
	}
	if _, there, err := findCXUser(); err != nil || there {
		t.Errorf("the account is still there: %v, %v", there, err)
	}
	if group, err := recordOf("group", cxUserName, 1); err != nil || group != nil {
		t.Errorf("the group is still there: %v, %v", group, err)
	}
}

// TestWhosePortItIsAsRoot: the processes of an instance have another account
// than the server, and their ports are found and the shared ones are refused.
func TestWhosePortItIsAsRoot(t *testing.T) {
	if !roottest.Apart(t) {
		return
	}
	user := theAccount(t)
	if _, _, err := cxCredential(); err != nil {
		t.Fatal(err)
	}
	// A listener of the account that asked to share its port, and one that did
	// not: the descriptor is given to a process of the account.
	hold := func(option int, network string) (*cxProcess, uint16) {
		var file *os.File
		var port uint16
		lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			return errors.Join(c.Control(func(fd uintptr) {
				err = unix.Fchown(int(fd), int(user.uid), -1)
				if option != 0 {
					err = errors.Join(err, unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, option, 1))
				}
			}), err)
		}}
		var err error
		if network == "tcp" {
			var ln net.Listener
			if ln, err = lc.Listen(context.Background(), "tcp4", "127.0.0.1:0"); err == nil {
				port = uint16(ln.Addr().(*net.TCPAddr).Port)
				file, err = ln.(*net.TCPListener).File()
				_ = ln.Close() // the copy is what counts
			}
		} else {
			var pc net.PacketConn
			if pc, err = lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0"); err == nil {
				port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
				file, err = pc.(*net.UDPConn).File()
				_ = pc.Close() // the copy is what counts
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/usr/bin/sleep", "60")
		cmd.ExtraFiles = []*os.File{file}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true,
			Credential: &syscall.Credential{Uid: user.uid, Gid: user.gid}}
		if err := errors.Join(cmd.Start(), file.Close()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return &cxProcess{cxTree: cxTree{cmd: cmd}}, port
	}
	for _, c := range []struct {
		what, network string
		option        int
		owned         bool
	}{
		{"a listener", "tcp", 0, true},
		{"a listener that shares its port", "tcp", unix.SO_REUSEPORT, false},
		{"a socket of UDP", "udp", 0, true},
		{"a socket of UDP that shares its port", "udp", unix.SO_REUSEPORT, false},
		{"a socket of UDP that shares its address", "udp", unix.SO_REUSEADDR, false},
	} {
		tree, port := hold(c.option, c.network)
		if owned, err := tree.OwnsListener(c.network, port); err != nil || owned != c.owned {
			t.Errorf("%s of the account: own port %v, %v; want %v", c.what, owned, err, c.owned)
		}
		if owned, err := treeOf(syscall.Getpgrp()).OwnsListener(c.network, port); err != nil || owned {
			t.Errorf("%s is said to be of the server: %v, %v", c.what, owned, err)
		}
	}
}

// serviceScript is the program of the unit: the test binary, told what it was
// started as.
const serviceScript = `#!/bin/sh
TUNTAP_TEST_SERVICE="$1" exec "$(dirname "$0")/cx-stand-in" '-test.run=^TestServiceHelperChild$'
`

// TestServiceHelperChild stands in for tuntap under systemd; it does nothing when
// run normally. As the service it says who it is, and starts a process that
// would outlive it; as the guard it says how the service ended.
func TestServiceHelperChild(t *testing.T) {
	as := os.Getenv("TUNTAP_TEST_SERVICE")
	if as == "" {
		return
	}
	dir := filepath.Dir(os.Args[0])
	if as == GuardCommand {
		if err := os.WriteFile(filepath.Join(dir, "guard"), []byte(os.Getenv("SERVICE_RESULT")), 0o600); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	serverAnswers = func() bool { return true } // nothing of the machine is cleaned
	if err := runService(func(ctx context.Context, ready func()) error {
		child := exec.Command("/usr/bin/sleep", "300")
		if err := child.Start(); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "alive"),
			fmt.Appendf(nil, "uid=%d child=%d", os.Geteuid(), child.Process.Pid), 0o600); err != nil {
			return err
		}
		ready()
		<-ctx.Done()
		return nil
	}); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// TestTheServiceRunsUnderSystemdAsRoot, with the units of install, of the
// systemd of this machine: started as root, and ready when systemctl returns;
// started again when it is killed, with nothing of it left, and the guard run;
// and gone when it is stopped. A machine with the service of tuntap on it is left
// alone.
func TestTheServiceRunsUnderSystemdAsRoot(t *testing.T) {
	roottest.Asked(t)
	if roottest.ServiceInstalled() {
		t.Skip("the service of tuntap is installed on this machine: the test would take it out")
	}
	// Not in /tmp: the service has one of its own.
	dir, err := os.MkdirTemp("/opt", "tuntap-as-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := systemctl("stop", serviceUnit); err != nil && !strings.Contains(err.Error(), "not loaded") {
			t.Error(err)
		}
		if err := os.Remove(unitFile(serviceUnit)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Error(err)
		}
		if _, err := systemctl("daemon-reload"); err != nil {
			t.Error(err)
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	standInCopy(t, dir)
	exe := filepath.Join(dir, "tuntap")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte(serviceScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeSystemFile(unitFile(serviceUnit), []byte(serviceUnitText(exe))); err != nil {
		t.Fatal(err)
	}
	if _, err := systemctl("daemon-reload"); err != nil {
		t.Fatal(err)
	}
	theServerAnswers(t, func() bool { return isFile(filepath.Join(dir, "alive")) })
	if err := start("start"); err != nil {
		t.Fatal(err)
	}
	pid := func() int {
		out, err := systemctl("show", "--property=MainPID", "--value", serviceUnit)
		n, nerr := strconv.Atoi(strings.TrimSpace(out))
		if err := errors.Join(err, nerr); err != nil {
			t.Fatal(err)
		}
		return n
	}
	child := func() (n int) {
		text, _ := os.ReadFile(filepath.Join(dir, "alive")) // what is read says it
		if _, err := fmt.Sscanf(string(text), "uid=0 child=%d", &n); err != nil {
			t.Fatalf("the service says %q; want that it is root", text)
		}
		return n
	}
	first, firstChild := pid(), child()
	if first == 0 {
		t.Fatal("systemd says that no process of the service runs")
	}

	// Killed: the guard runs, what it started is gone, and it is started again.
	if err := errors.Join(os.Remove(filepath.Join(dir, "alive")), syscall.Kill(first, syscall.SIGKILL)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(15 * time.Second); !serverAnswers() || pid() == 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the service that was killed was not started again")
		}
	}
	if again := pid(); again == first {
		t.Error("the service runs with the process that was killed")
	}
	if !processGone(firstChild) {
		t.Error("what the service had started outlived it")
	}
	roottest.OfFile(filepath.Join(dir, "guard")).Has(t, "how the service ended that was killed", "signal")

	// Stopped, it is gone, and the guard ran again.
	second := pid()
	if _, err := systemctl("stop", serviceUnit); err != nil {
		t.Fatal(err)
	}
	if !processGone(second) || pid() != 0 {
		t.Error("the service runs after the stop")
	}
	roottest.OfFile(filepath.Join(dir, "guard")).Has(t, "how the service ended that was stopped", "success")
}

// TestTheFoldersOfTheInstancesGoBackToRootAsRoot: the number of the account is
// free after an uninstall, and whoever gets it does not come to what a CX
// program wrote, also when that program opened its folder to everybody.
func TestTheFoldersOfTheInstancesGoBackToRootAsRoot(t *testing.T) {
	if !roottest.Apart(t) {
		return
	}
	const number = 990
	folder := filepath.Join(state.DefaultDir(), state.CXFolder)
	one := filepath.Join(folder, "one")
	if err := errors.Join(takeCXFoldersBack(), // there is none yet
		os.MkdirAll(one, 0o755), os.WriteFile(filepath.Join(folder, "one.log"), nil, 0o600),
		os.WriteFile(filepath.Join(one, "data"), []byte("x"), 0o644),
		os.Chown(one, number, number), os.Chmod(one, 0o777)); err != nil {
		t.Fatal(err)
	}
	if err := takeCXFoldersBack(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/cat", filepath.Join(one, "data"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: number, Gid: number}}
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "Permission denied") {
		t.Errorf("the next account with the number read the file: %q, %v", out, err)
	}
}
