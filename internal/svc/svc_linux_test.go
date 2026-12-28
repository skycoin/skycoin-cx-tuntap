//go:build !android

package svc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The tests of this file need no rights: systemd is stood in for, the files of
// the system are written in a folder of the test, and what only root may do is
// stood in for too. The units are read by systemd-analyze, the tool of the
// system, for real, where there is one. What root alone can do is in
// svc_linux_root_test.go.

// places points the files of the service at folders of the test: the units,
// the link in the PATH, and the folder of the programs.
func places(t *testing.T) (units, link, program string) {
	t.Helper()
	root := t.TempDir()
	units, link, program = filepath.Join(root, "system"), filepath.Join(root, "bin", "tuntap"), filepath.Join(root, "tuntap")
	runs := filepath.Join(root, "systemd")
	for _, dir := range []string{units, runs} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldU, oldL, oldP, oldR, oldN, oldS := unitFolder, programLink, programFolder, systemdRuns, networkManager, sharedFiles
	unitFolder, programLink, programFolder, systemdRuns = units, link, program, runs
	networkManager = filepath.Join(root, "NetworkManager") // not there
	sharedFiles = filepath.Join(root, "share")
	t.Cleanup(func() {
		unitFolder, programLink, programFolder, systemdRuns, networkManager, sharedFiles = oldU, oldL, oldP, oldR, oldN, oldS
	})
	return units, link, program
}

// systemStandingIn stands in for what only root may do, and keeps what it was
// asked. It returns the state folder.
func systemStandingIn(t *testing.T) (store *fakeStore, secured *[]string, did *[]string) {
	t.Helper()
	store = &fakeStore{dir: filepath.Join(t.TempDir(), "state")}
	if err := os.MkdirAll(store.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	secured, did = &[]string{}, &[]string{}
	oldOpen, oldSecure, oldLock, oldRest, oldDevice := openState, secureProgram, disableLock, restLock, removeTheDevice
	oldMake, oldDelete, oldDNS, oldCX := makeTheAccount, deleteTheAccount, takeDNSAway, endCXLeft
	oldTool, oldClean, oldBack := lockTool, cleanLock, takeCXFoldersBack
	t.Cleanup(func() {
		openState, secureProgram, disableLock, restLock, removeTheDevice = oldOpen, oldSecure, oldLock, oldRest, oldDevice
		makeTheAccount, deleteTheAccount, takeDNSAway, endCXLeft = oldMake, oldDelete, oldDNS, oldCX
		lockTool, cleanLock, takeCXFoldersBack = oldTool, oldClean, oldBack
	})
	note := func(what string) func() error {
		return func() error { *did = append(*did, what); return nil }
	}
	makeTheAccount, deleteTheAccount = note("account made"), note("account gone")
	takeDNSAway, endCXLeft, restLock = note("DNS gone"), note("CX ended"), note("rules rest")
	cleanLock, takeCXFoldersBack = func() error { return nil }, note("folders back")
	lockTool = func() (string, error) { return "/usr/sbin/nft", nil }
	openState = func(string) (stateStore, error) { return store, nil }
	secureProgram = func(dir string) error { *secured = append(*secured, dir); return nil }
	disableLock = func() (bool, error) { *did = append(*did, "lock"); return false, nil }
	removeTheDevice = func(name string) error { *did = append(*did, "adapter "+name); return nil }
	return store, secured, did
}

// systemdStandingIn stands in for systemctl. It keeps what it was asked, and
// fail says what it answers with an error.
func systemdStandingIn(t *testing.T) (asked *[]string, fail map[string]error) {
	t.Helper()
	asked, fail = &[]string{}, map[string]error{}
	old := systemctl
	t.Cleanup(func() { systemctl = old })
	systemctl = func(args ...string) (string, error) {
		*asked = append(*asked, strings.Join(args, " "))
		return "", fail[args[0]]
	}
	return asked, fail
}

// TestTheUnitsAreWhatSystemdReads: systemd is told to run tuntap as the service
// at every start and again after an error, to run the guard after it, and to
// put the rules of the kill switch in the kernel before the network. systemd
// itself reads the units, and finds nothing wrong with them.
func TestTheUnitsAreWhatSystemdReads(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "tuntap")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	service, lockText := serviceUnitText(exe), lockUnitText(exe, filepath.Join(dir, "lock.nft"))
	for _, want := range []string{"\nExecStart=" + exe + " " + ServiceCommand + "\n", "\nExecStopPost=" + exe + " " + GuardCommand + "\n",
		"\nType=notify\n", "\nRestart=on-failure\n", "\nKillMode=mixed\n",
		"\nTimeoutStopSec=35\n", "\nWantedBy=multi-user.target\n", "\nStartLimitIntervalSec=0\n"} {
		if !strings.Contains(service, want) {
			t.Errorf("the unit of the service has no %q", want)
		}
	}
	for _, want := range []string{"\nExecStart=" + exe + " -f " + dir + "/lock.nft\n", "\nRemainAfterExit=yes\n", "\nBefore=network-pre.target ", "\nAfter=nftables.service\n", "\nPartOf=nftables.service\n", "\nReloadPropagatedFrom=nftables.service\n",
		"\nWantedBy=sysinit.target nftables.service\n", "\nCapabilityBoundingSet=CAP_NET_ADMIN\n",
		"\nConditionPathExists=" + dir + "/lock.nft\n"} {
		if !strings.Contains(lockText, want) {
			t.Errorf("the unit of the lock has no %q", want)
		}
	}
	if strings.Contains(lockText, "NoNewPrivileges=") {
		t.Error("the unit of the lock has NoNewPrivileges, with which SELinux lets nft not start")
	}
	tool, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("there is no systemd-analyze here to read the units with")
	}
	for name, text := range map[string]string{serviceUnit: service, lockUnit: lockText} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(tool, "verify", "--man=no", filepath.Join(dir, serviceUnit),
		filepath.Join(dir, lockUnit)).CombinedOutput()
	// What it says of other units of the machine is not ours.
	for line := range strings.Lines(string(out)) {
		if strings.Contains(line, Name) {
			t.Errorf("systemd says of the units: %s", line)
		}
	}
	if err != nil && !t.Failed() {
		t.Logf("systemd-analyze ended with %v and said nothing of our units:\n%s", err, out)
	}
}

// TestInstallAndUninstall: what they do, in order, with systemd and what only
// root may do standing in.
func TestInstallAndUninstall(t *testing.T) {
	units, link, program := places(t)
	exe := programFiles(t, program)
	store, secured, did := systemStandingIn(t)
	asked, fail := systemdStandingIn(t)
	theServerAnswers(t, func() bool { return true })

	// Without the rights of root nothing is done.
	old := admin
	admin = func() bool { return false }
	if err := install(InstallOptions{ExePath: exe}); !errors.Is(err, state.ErrNotAdmin) || len(*asked) != 0 {
		t.Errorf("install without the rights of root: %v, %v; want ErrNotAdmin, and nothing asked", err, *asked)
	}
	if err := uninstall(); !errors.Is(err, state.ErrNotAdmin) || len(*asked) != 0 {
		t.Errorf("uninstall without the rights of root: %v, %v; want ErrNotAdmin, and nothing asked", err, *asked)
	}
	admin = old
	asRoot(t)

	// On a machine that has not what is needed, nothing is changed.
	oldRuns := systemdRuns
	systemdRuns = filepath.Join(t.TempDir(), "none")
	if err := install(InstallOptions{ExePath: exe}); !errors.Is(err, ErrNoSystemd) {
		t.Errorf("install without systemd: %v; want ErrNoSystemd", err)
	}
	systemdRuns = oldRuns
	lockTool = func() (string, error) { return "", lock.ErrNoNFT }
	if err := install(InstallOptions{ExePath: exe}); !errors.Is(err, lock.ErrNoNFT) {
		t.Errorf("install without nft: %v; want ErrNoNFT", err)
	}
	if len(*asked) != 0 || len(*did) != 0 || len(store.saved) != 0 || isFile(unitFile(serviceUnit)) {
		t.Errorf("an install that is refused did %v and %v", *asked, *did)
	}
	lockTool = func() (string, error) { return "/usr/sbin/nft", nil }

	if err := os.WriteFile(filepath.Join(program, WindowProgram), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	want := []string{"daemon-reload", "enable tuntap.service tuntap-lock.service", "restart tuntap.service"}
	for _, when := range []string{"the first time", "again"} {
		*asked, *did, *secured = nil, nil, nil
		if err := install(InstallOptions{ExePath: exe}); err != nil {
			t.Fatalf("install %s: %v", when, err)
		}
		if !slices.Equal(*asked, want) || !slices.Equal(*did, []string{"account made"}) || !slices.Equal(*secured, []string{program}) {
			t.Errorf("install %s asked systemd %q, did %q and gave the rights to %q", when, *asked, *did, *secured)
		}
		if to, err := os.Readlink(link); err != nil || to != exe {
			t.Errorf("install %s: the link in the PATH is to %q, %v; want %s", when, to, err, exe)
		}
	}
	if !isFile(launcherFile()) || !isFile(iconFile()) {
		t.Error("tuntap is not among the programs of the desktop")
	}
	if unit, err := os.ReadFile(filepath.Join(units, serviceUnit)); err != nil || string(unit) != serviceUnitText(exe) {
		t.Errorf("the unit of the service: %v\n%s", err, unit)
	}
	if unit, err := os.ReadFile(filepath.Join(units, lockUnit)); err != nil || string(unit) != lockUnitText("/usr/sbin/nft", lock.BootFile()) {
		t.Errorf("the unit of the lock: %v\n%s", err, unit)
	}
	if len(store.saved) == 0 || store.loads != 2 {
		t.Errorf("config.json: saved %d times, read %d times; want it made, and read at each install", len(store.saved), store.loads)
	}

	// A service that does not come up is said, with where to look.
	fail["restart"] = errors.New("job failed")
	if err := install(InstallOptions{ExePath: exe}); err == nil || !strings.Contains(err.Error(), "did not come up") ||
		!strings.Contains(err.Error(), "journalctl -u tuntap") {
		t.Errorf("install of a service that fails: %v; want it said", err)
	}
	delete(fail, "restart")

	// Uninstall.
	*asked, *did = nil, nil
	if err := uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !slices.Equal(*asked, []string{"disable --now tuntap.service", "disable --now tuntap-lock.service", "daemon-reload"}) {
		t.Errorf("uninstall asked systemd %q", *asked)
	}
	gone := []string{"lock", "DNS gone", "CX ended", "folders back", "account gone", "adapter " + device.Name}
	if !slices.Equal(*did, gone) {
		t.Errorf("uninstall did %q; want %q", *did, gone)
	}
	if left, err := os.ReadDir(units); err != nil || len(left) != 0 {
		t.Errorf("after the uninstall the folder of the units has %v, %v", left, err)
	}
	if _, err := os.Lstat(link); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the link is still there: %v", err)
	}
	if isFile(launcherFile()) || isFile(iconFile()) {
		t.Error("tuntap is still among the programs of the desktop")
	}

	// Again: it is not installed, and no error; and what fails does not keep
	// the rest.
	*asked, *did = nil, nil
	if err := uninstall(); err != nil || len(*asked) != 0 || !slices.Equal(*did, gone) {
		t.Errorf("uninstall of what is not installed: %v, asked %q, did %q", err, *asked, *did)
	}
	*did = nil
	disableLock = func() (bool, error) { return true, errors.New("nft is stuck") }
	if err := uninstall(); err == nil || !strings.Contains(err.Error(), "nft is stuck") || !slices.Equal(*did, gone[1:]) {
		t.Errorf("uninstall with a step that fails: %v, did %q; want it said, and the rest done", err, *did)
	}
}

// TestUninstallGoesOnWithoutSystemd: when systemd turns a unit off with an error, the
// rest goes all the same, and the error is said. A server that goes on keeps
// everything.
func TestUninstallGoesOnWithoutSystemd(t *testing.T) {
	units, link, program := places(t)
	exe := programFiles(t, program)
	_, _, did := systemStandingIn(t)
	asked, fail := systemdStandingIn(t)
	runs := true
	theServerAnswers(t, func() bool { return runs })
	asRoot(t)
	if err := os.WriteFile(filepath.Join(program, WindowProgram), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := install(InstallOptions{ExePath: exe}); err != nil {
		t.Fatal(err)
	}
	// What "systemctl enable" makes, and what an install that was killed left.
	left := []string{filepath.Join(units, "multi-user.target.wants", serviceUnit),
		filepath.Join(units, "sysinit.target.wants", lockUnit),
		filepath.Join(units, "nftables.service.wants", lockUnit),
		filepath.Join(filepath.Dir(launcherFile()), "."+filepath.Base(launcherFile())+"-12"),
		filepath.Join(filepath.Dir(iconFile()), "."+filepath.Base(iconFile())+"-34"),
		filepath.Join(units, "."+serviceUnit+"-56")}
	for _, file := range left {
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, nil, 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	files := append(left, unitFile(serviceUnit), unitFile(lockUnit), link, launcherFile(), iconFile())
	fail["disable"] = errors.New("no answer from systemd")

	*asked, *did = nil, nil
	if err := uninstall(); err == nil || !strings.Contains(err.Error(), "did not stop") || len(*asked) != 1 || len(*did) != 0 {
		t.Errorf("uninstall of a service that goes on: %v, asked %q, did %q; want it said, and nothing done", err, *asked, *did)
	}
	for _, file := range files {
		if !isFile(file) {
			t.Errorf("%s is gone while the service runs", file)
		}
	}

	runs, *asked = false, nil
	err := uninstall()
	for _, unit := range []string{serviceUnit, lockUnit} {
		if err == nil || !strings.Contains(err.Error(), "turning "+unit+" off: no answer from systemd") {
			t.Errorf("uninstall: %v; want what systemd said of %s", err, unit)
		}
	}
	want := []string{"lock", "DNS gone", "CX ended", "folders back", "account gone", "adapter " + device.Name}
	if !slices.Equal(*did, want) || !slices.Contains(*asked, "daemon-reload") {
		t.Errorf("uninstall did %q, and asked systemd %q; want all of it", *did, *asked)
	}
	for _, file := range files {
		if isFile(file) {
			t.Errorf("%s is left", file)
		}
	}
}

// TestNetworkManagerLeavesTheAdapterAlone: its file is written once, where the
// machine has NetworkManager, and taken away; and it reads its settings again
// when it runs.
func TestNetworkManagerLeavesTheAdapterAlone(t *testing.T) {
	places(t)
	asked, fail := systemdStandingIn(t)
	if err := errors.Join(keepNetworkManagerOff(), forgetNetworkManager()); err != nil || len(*asked) != 0 || isFile(networkManager) {
		t.Errorf("without NetworkManager: %v, asked %q; want nothing done", err, *asked)
	}
	if err := os.Mkdir(networkManager, 0o755); err != nil {
		t.Fatal(err)
	}
	reload := []string{"is-active NetworkManager.service", "reload NetworkManager.service"}
	for range 2 { // the second time it is there, and nothing is asked
		if err := keepNetworkManagerOff(); err != nil || !slices.Equal(*asked, reload) {
			t.Errorf("telling it: %v, asked %q; want %q", err, *asked, reload)
		}
	}
	if text, err := os.ReadFile(networkManagerFile()); err != nil || !strings.Contains(string(text), "interface-name:=tuntap\nmanaged=0\n") {
		t.Errorf("the file is %q, %v", text, err)
	}
	*asked = nil
	fail["is-active"] = errors.New("inactive")
	if err := forgetNetworkManager(); err != nil || isFile(networkManagerFile()) || !slices.Equal(*asked, reload[:1]) {
		t.Errorf("forgetting it while it does not run: %v, asked %q", err, *asked)
	}
}

func isFile(name string) bool { _, err := os.Lstat(name); return err == nil }

// TestALinkOfSomebodyElseStays: it is not made ours, and not taken away.
func TestALinkOfSomebodyElseStays(t *testing.T) {
	_, link, program := places(t)
	exe := programFiles(t, program)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	for what, make := range map[string]func() error{
		"a program": func() error { return os.WriteFile(link, []byte("#!/bin/sh\n"), 0o755) },
		"a link":    func() error { return os.Symlink("/bin/true", link) },
	} {
		if err := make(); err != nil {
			t.Fatal(err)
		}
		if err := linkProgram(exe); err == nil {
			t.Errorf("%s of somebody else was taken for ours", what)
		}
		if err := unlinkProgram(); err != nil || !isFile(link) {
			t.Errorf("%s of somebody else: %v, and it is there: %v; want it left", what, err, isFile(link))
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

func TestServiceStart(t *testing.T) {
	places(t)
	asked, fail := systemdStandingIn(t)
	theServerAnswers(t, func() bool { return true })
	if err := startTheService(); os.Geteuid() != 0 && !errors.Is(err, state.ErrNotAdmin) {
		t.Errorf("service start without the rights of root: %v; want ErrNotAdmin", err)
	}
	asRoot(t)
	if err := startTheService(); !errors.Is(err, ErrNotInstalled) || len(*asked) != 0 {
		t.Errorf("service start without a service: %v, asked %q; want ErrNotInstalled", err, *asked)
	}
	if err := os.WriteFile(unitFile(serviceUnit), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := startTheService(); err != nil || !slices.Equal(*asked, []string{"start tuntap.service"}) {
		t.Errorf("service start: %v, asked %q", err, *asked)
	}
	fail["start"] = errors.New("job failed")
	if err := startTheService(); err == nil || !strings.Contains(err.Error(), "did not come up") {
		t.Errorf("service start of a service that fails: %v; want it said", err)
	}
	delete(fail, "start")
	theServerAnswers(t, func() bool { return false })
	if err := startTheService(); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("service start of a server that does not answer: %v; want it said", err)
	}
}

// TestSystemdIsToldTheStates of the service, and a program that systemd did not
// start says so.
func TestSystemdIsToldTheStates(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := runService(func(context.Context, func()) error { t.Error("the server ran"); return nil }); err == nil ||
		!strings.Contains(err.Error(), `"tuntap run"`) {
		t.Errorf("runService without systemd: %v; want it to say to use tuntap run", err)
	}
	oldErrors := serviceErrors
	serviceErrors = io.Discard
	t.Cleanup(func() { serviceErrors = oldErrors })
	for _, name := range []string{filepath.Join(t.TempDir(), "notify"), "@tuntap-test-" + filepath.Base(t.TempDir())} {
		socket, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		hears := func() string {
			buf := make([]byte, 128)
			_ = socket.SetReadDeadline(time.Now().Add(5 * time.Second)) // the read says it
			n, err := socket.Read(buf)
			if err != nil {
				return err.Error()
			}
			return string(buf[:n])
		}
		t.Setenv("NOTIFY_SOCKET", name)
		if err := runService(func(context.Context, func()) error { return errors.New("it failed") }); err == nil ||
			!strings.Contains(err.Error(), "exit code 1") {
			t.Errorf("runService of a server that fails: %v; want exit code 1", err)
		}
		if err := runService(func(ctx context.Context, ready func()) error {
			ready()
			if said := hears(); said != "READY=1" {
				t.Errorf("a server that is ready: systemd hears %q", said)
			}
			if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
				return err
			}
			<-ctx.Done()
			return nil
		}); err != nil {
			t.Errorf("runService after a stop that was asked for: %v; want no error", err)
		}
		if said := hears(); said != "STOPPING=1" {
			t.Errorf("a server that is asked to stop: systemd hears %q", said)
		}
	}
}

// TestTheGuardWorksOnlyWithoutAServer: while one runs, what it made is in use.
func TestTheGuardWorksOnlyWithoutAServer(t *testing.T) {
	_, _, did := systemStandingIn(t)
	asRoot(t)
	old := readLock
	readLock = func() (lock.State, error) { return lock.State{}, nil }
	t.Cleanup(func() { readLock = old })
	runs := true
	theServerAnswers(t, func() bool { return runs })
	if err := runGuard(nil, nil); !errors.Is(err, errServerRuns) || len(*did) != 0 {
		t.Errorf("the guard beside a server: %v, did %q; want errServerRuns, and nothing done", err, *did)
	}
	runs = false
	want := []string{"lock", "DNS gone", "CX ended"}
	if err := runGuard(nil, nil); err != nil || !slices.Equal(*did, want) {
		t.Errorf("the guard after a server: %v, did %q; want %q", err, *did, want)
	}

	// A server takes away what one before it left, when it is alone and root.
	places(t)
	oldEuid := euid
	t.Cleanup(func() { euid = oldEuid })
	for _, c := range []struct {
		uid    int
		runs   bool
		cleans bool
	}{{uid: 0, cleans: true}, {uid: 0, runs: true}, {uid: 1000}} {
		*did, runs = nil, c.runs
		euid = func() int { return c.uid }
		ran := false
		if err := guarded(func(context.Context, func()) error { ran = true; return nil })(t.Context(), nil); err != nil || !ran {
			t.Errorf("the server ran: %v, %v", ran, err)
		}
		if cleaned := slices.Equal(*did, want); cleaned != c.cleans {
			t.Errorf("a server of the account %d beside another %v did %q", c.uid, c.runs, *did)
		}
	}
}

// lookInto asks for what only the account of the process pid may have: its
// memory. How much that is, Linux says to everybody.
func lookInto(pid int) error {
	file, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return err
	}
	return file.Close()
}
